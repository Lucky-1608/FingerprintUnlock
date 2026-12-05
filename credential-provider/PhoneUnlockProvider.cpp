#include "PhoneUnlockProvider.h"
#include <new>
#include <sddl.h>
#include <shlwapi.h>
#include <vector>

extern void DllAddRef();
extern void DllRelease();

static constexpr wchar_t PIPE_NAME[] = L"\\\\.\\pipe\\PhoneUnlock";

static const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR s_fieldDescriptors[] = {
    { 0, CPFT_LARGE_TEXT, const_cast<LPWSTR>(L"Phone Fingerprint Unlock"), {} },
    { 1, CPFT_SMALL_TEXT, const_cast<LPWSTR>(L"Status"), {} },
};

PhoneUnlockProvider::PhoneUnlockProvider() { DllAddRef(); }

PhoneUnlockProvider::~PhoneUnlockProvider()
{
    StopListener();
    if (_cred) { _cred->Release(); _cred = nullptr; }
    if (_events) { _events->Release(); _events = nullptr; }
    DllRelease();
}

IFACEMETHODIMP_(ULONG) PhoneUnlockProvider::AddRef() { return InterlockedIncrement(&_cRef); }

IFACEMETHODIMP_(ULONG) PhoneUnlockProvider::Release()
{
    LONG c = InterlockedDecrement(&_cRef);
    if (c == 0) delete this;
    return c;
}

IFACEMETHODIMP PhoneUnlockProvider::QueryInterface(REFIID riid, void** ppv)
{
    static const QITAB qit[] = {
        QITABENT(PhoneUnlockProvider, ICredentialProvider),
        QITABENT(PhoneUnlockProvider, ICredentialProviderSetUserArray),
        { 0 }
    };
    return QISearch(this, qit, riid, ppv);
}

IFACEMETHODIMP PhoneUnlockProvider::SetUserArray(ICredentialProviderUserArray* users)
{
    if (!users) return E_INVALIDARG;
    DWORD count = 0;
    HRESULT hr = users->GetCount(&count);
    if (FAILED(hr)) return hr;

    std::vector<std::wstring> sids;
    sids.reserve(count);
    for (DWORD i = 0; i < count; ++i)
    {
        ICredentialProviderUser* user = nullptr;
        if (SUCCEEDED(users->GetAt(i, &user)) && user)
        {
            LPWSTR pszSid = nullptr;
            if (SUCCEEDED(user->GetSid(&pszSid)) && pszSid)
            {
                sids.emplace_back(pszSid);
                CoTaskMemFree(pszSid);
            }
            user->Release();
        }
    }

    std::lock_guard<std::mutex> lk(_mu);
    _userSids = std::move(sids);
    if (_cred && !_autoLogon)
    {
        const std::wstring defaultSid = (_userSids.size() == 1) ? _userSids[0] : L"";
        _cred->Initialize(_cpus, L"", L"", L"", defaultSid);
    }
    return S_OK;
}

IFACEMETHODIMP PhoneUnlockProvider::SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD)
{
    if (cpus != CPUS_LOGON && cpus != CPUS_UNLOCK_WORKSTATION)
        return E_NOTIMPL;
    _cpus = cpus;
    std::lock_guard<std::mutex> lk(_mu);
    if (!_cred)
    {
        _cred = new (std::nothrow) PhoneUnlockCredential();
        if (!_cred) return E_OUTOFMEMORY;
        const std::wstring defaultSid = (_userSids.size() == 1) ? _userSids[0] : L"";
        _cred->Initialize(_cpus, L"", L"", L"", defaultSid);
    }
    return S_OK;
}

IFACEMETHODIMP PhoneUnlockProvider::SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*)
{
    return E_NOTIMPL;
}

IFACEMETHODIMP PhoneUnlockProvider::Advise(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext)
{
    std::lock_guard<std::mutex> lk(_mu);
    if (_events) _events->Release();
    _events = pcpe;
    if (_events) _events->AddRef();
    _adviseContext = upAdviseContext;

    if (!_pipeThread.joinable())
    {
        _stop.store(false);
        _pipeThread = std::thread(&PhoneUnlockProvider::PipeListenerLoop, this);
    }
    return S_OK;
}

IFACEMETHODIMP PhoneUnlockProvider::UnAdvise()
{
    StopListener();
    std::lock_guard<std::mutex> lk(_mu);
    if (_events) { _events->Release(); _events = nullptr; }
    return S_OK;
}

void PhoneUnlockProvider::StopListener()
{
    _stop.store(true);
    // Poke the named pipe so ConnectNamedPipe unblocks promptly
    HANDLE h = CreateFileW(PIPE_NAME, GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    if (_pipeThread.joinable()) _pipeThread.join();
}

static std::wstring Utf8ToWide(const std::string& s)
{
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

static std::wstring ResolveUserSid(const std::wstring& domain, const std::wstring& username)
{
    if (username.empty()) return L"";
    const std::wstring account = domain.empty() ? username : (domain + L"\\" + username);

    DWORD sidSize = 0;
    DWORD domSize = 0;
    SID_NAME_USE use = SidTypeUnknown;
    LookupAccountNameW(nullptr, account.c_str(), nullptr, &sidSize, nullptr, &domSize, &use);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || sidSize == 0) return L"";

    std::vector<BYTE> sidBuf(sidSize);
    std::wstring refDom(domSize, L'\0');
    if (!LookupAccountNameW(nullptr, account.c_str(), sidBuf.data(), &sidSize, refDom.data(), &domSize, &use))
        return L"";

    LPWSTR strSid = nullptr;
    if (!ConvertSidToStringSidW(sidBuf.data(), &strSid) || !strSid) return L"";
    std::wstring result(strSid);
    LocalFree(strSid);
    return result;
}

void PhoneUnlockProvider::PipeListenerLoop()
{
    // Strict DACL: allow ONLY LocalSystem (SY) and Builtin Administrators (BA)
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &sd, nullptr))
        return;
    sa.lpSecurityDescriptor = sd;

    while (!_stop.load())
    {
        HANDLE pipe = CreateNamedPipeW(
            PIPE_NAME,
            PIPE_ACCESS_INBOUND,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            1, 0, 4096, 0, &sa);

        if (pipe == INVALID_HANDLE_VALUE)
        {
            Sleep(500);
            continue;
        }

        BOOL connected = ConnectNamedPipe(pipe, nullptr) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
        if (connected && !_stop.load())
        {
            // Protocol: UTF-8 lines "domain\nusername\npassword"
            std::vector<char> buf(4096, 0);
            DWORD read = 0;
            if (ReadFile(pipe, buf.data(), static_cast<DWORD>(buf.size() - 1), &read, nullptr) && read > 0)
            {
                std::string payload(buf.data(), read);
                SecureZeroMemory(buf.data(), buf.size());

                auto p1 = payload.find('\n');
                auto p2 = (p1 != std::string::npos) ? payload.find('\n', p1 + 1) : std::string::npos;
                if (p1 != std::string::npos && p2 != std::string::npos)
                {
                    std::wstring dom = Utf8ToWide(payload.substr(0, p1));
                    std::wstring usr = Utf8ToWide(payload.substr(p1 + 1, p2 - p1 - 1));
                    std::wstring pwd = Utf8ToWide(payload.substr(p2 + 1));
                    SecureZeroMemory(payload.data(), payload.size());

                    const std::wstring resolvedSid = ResolveUserSid(dom, usr);

                    ICredentialProviderEvents* ev = nullptr;
                    UINT_PTR ctx = 0;
                    {
                        std::lock_guard<std::mutex> lk(_mu);
                        const std::wstring targetSid = !resolvedSid.empty()
                            ? resolvedSid
                            : (_userSids.size() == 1 ? _userSids[0] : L"");
                        if (_cred) _cred->Release();
                        _cred = new (std::nothrow) PhoneUnlockCredential();
                        if (_cred)
                        {
                            _cred->Initialize(_cpus, dom, usr, pwd, targetSid);
                            _autoLogon = true;
                        }
                        ev = _events;
                        if (ev) ev->AddRef();
                        ctx = _adviseContext;
                    }
                    SecureZeroMemory(pwd.data(), pwd.size() * sizeof(wchar_t));
                    if (ev)
                    {
                        ev->CredentialsChanged(ctx);
                        ev->Release();
                    }
                }
                else
                {
                    SecureZeroMemory(payload.data(), payload.size());
                }
            }
        }

        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    }

    LocalFree(sd);
}

IFACEMETHODIMP PhoneUnlockProvider::GetFieldDescriptorCount(DWORD* pdwCount)
{
    if (!pdwCount) return E_INVALIDARG;
    *pdwCount = ARRAYSIZE(s_fieldDescriptors);
    return S_OK;
}

IFACEMETHODIMP PhoneUnlockProvider::GetFieldDescriptorAt(DWORD dwIndex, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd)
{
    if (!ppcpfd || dwIndex >= ARRAYSIZE(s_fieldDescriptors)) return E_INVALIDARG;
    auto* desc = static_cast<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*>(CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR)));
    if (!desc) return E_OUTOFMEMORY;
    *desc = s_fieldDescriptors[dwIndex];
    HRESULT hr = SHStrDupW(s_fieldDescriptors[dwIndex].pszLabel, &desc->pszLabel);
    if (FAILED(hr)) { CoTaskMemFree(desc); return hr; }
    *ppcpfd = desc;
    return S_OK;
}

IFACEMETHODIMP PhoneUnlockProvider::GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault)
{
    if (!pdwCount || !pdwDefault || !pbAutoLogonWithDefault) return E_INVALIDARG;
    std::lock_guard<std::mutex> lk(_mu);
    *pdwCount = _cred ? 1 : 0;
    *pdwDefault = _autoLogon ? 0 : CREDENTIAL_PROVIDER_NO_DEFAULT;
    *pbAutoLogonWithDefault = _autoLogon ? TRUE : FALSE;
    _autoLogon = false;
    return S_OK;
}

IFACEMETHODIMP PhoneUnlockProvider::GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc)
{
    if (!ppcpc || dwIndex != 0) return E_INVALIDARG;
    std::lock_guard<std::mutex> lk(_mu);
    if (!_cred) return E_UNEXPECTED;
    return _cred->QueryInterface(IID_PPV_ARGS(ppcpc));
}
