#include "PhoneUnlockCredential.h"
#include "Guid.h"
#define SECURITY_WIN32
#include <security.h>
#include <ntsecapi.h>
#include <wincred.h>
#include <shlwapi.h>
#include <strsafe.h>
#include <vector>

extern void DllAddRef();
extern void DllRelease();

enum FIELD_ID
{
    FID_LABEL = 0,
    FID_STATUS = 1,
    FID_COUNT = 2
};

PhoneUnlockCredential::PhoneUnlockCredential() { DllAddRef(); }

PhoneUnlockCredential::~PhoneUnlockCredential()
{
    ClearSecrets();
    DllRelease();
}

void PhoneUnlockCredential::ClearSecrets()
{
    if (!_password.empty())
    {
        SecureZeroMemory(_password.data(), _password.size() * sizeof(wchar_t));
        _password.clear();
    }
    _ready = false;
}

HRESULT PhoneUnlockCredential::Initialize(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
                                          const std::wstring& domain,
                                          const std::wstring& username,
                                          const std::wstring& password,
                                          const std::wstring& userSid)
{
    _cpus = cpus;
    _domain = domain;
    _username = username;
    _password = password;
    _userSid = userSid;
    _ready = !_username.empty() && !_password.empty();
    return S_OK;
}

IFACEMETHODIMP_(ULONG) PhoneUnlockCredential::AddRef() { return InterlockedIncrement(&_cRef); }

IFACEMETHODIMP_(ULONG) PhoneUnlockCredential::Release()
{
    LONG c = InterlockedDecrement(&_cRef);
    if (c == 0) delete this;
    return c;
}

IFACEMETHODIMP PhoneUnlockCredential::QueryInterface(REFIID riid, void** ppv)
{
    static const QITAB qit[] = {
        QITABENT(PhoneUnlockCredential, ICredentialProviderCredential2),
        QITABENT(PhoneUnlockCredential, ICredentialProviderCredential),
        { 0 }
    };
    return QISearch(this, qit, riid, ppv);
}

IFACEMETHODIMP PhoneUnlockCredential::Advise(ICredentialProviderCredentialEvents*) { return S_OK; }
IFACEMETHODIMP PhoneUnlockCredential::UnAdvise() { return S_OK; }

IFACEMETHODIMP PhoneUnlockCredential::SetSelected(BOOL* pbAutoLogon)
{
    if (pbAutoLogon) *pbAutoLogon = _ready ? TRUE : FALSE;
    return S_OK;
}

IFACEMETHODIMP PhoneUnlockCredential::SetDeselected() { return S_OK; }

IFACEMETHODIMP PhoneUnlockCredential::GetFieldState(DWORD dwFieldID,
                                                    CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
                                                    CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis)
{
    if (!pcpfs || !pcpfis) return E_INVALIDARG;
    *pcpfis = CPFIS_NONE;
    if (dwFieldID == FID_LABEL || dwFieldID == FID_STATUS)
    {
        *pcpfs = CPFS_DISPLAY_IN_BOTH;
        return S_OK;
    }
    return E_INVALIDARG;
}

IFACEMETHODIMP PhoneUnlockCredential::GetStringValue(DWORD dwFieldID, PWSTR* ppwsz)
{
    if (!ppwsz) return E_INVALIDARG;
    if (dwFieldID == FID_LABEL) return SHStrDupW(L"Phone Fingerprint Unlock", ppwsz);
    if (dwFieldID == FID_STATUS)
        return SHStrDupW(_ready ? L"Verified by phone fingerprint. Unlocking..." : L"Scan fingerprint on paired phone to unlock", ppwsz);
    return E_INVALIDARG;
}

IFACEMETHODIMP PhoneUnlockCredential::GetBitmapValue(DWORD, HBITMAP*) { return E_NOTIMPL; }
IFACEMETHODIMP PhoneUnlockCredential::GetCheckboxValue(DWORD, BOOL*, PWSTR*) { return E_NOTIMPL; }
IFACEMETHODIMP PhoneUnlockCredential::GetSubmitButtonValue(DWORD, DWORD*) { return E_NOTIMPL; }
IFACEMETHODIMP PhoneUnlockCredential::GetComboBoxValueCount(DWORD, DWORD*, DWORD*) { return E_NOTIMPL; }
IFACEMETHODIMP PhoneUnlockCredential::GetComboBoxValueAt(DWORD, DWORD, PWSTR*) { return E_NOTIMPL; }
IFACEMETHODIMP PhoneUnlockCredential::SetStringValue(DWORD, PCWSTR) { return E_NOTIMPL; }
IFACEMETHODIMP PhoneUnlockCredential::SetCheckboxValue(DWORD, BOOL) { return E_NOTIMPL; }
IFACEMETHODIMP PhoneUnlockCredential::SetComboBoxSelectedValue(DWORD, DWORD) { return E_NOTIMPL; }
IFACEMETHODIMP PhoneUnlockCredential::CommandLinkClicked(DWORD) { return E_NOTIMPL; }

static HRESULT RetrieveNegotiateAuthPackage(ULONG* pulAuthPackage)
{
    HANDLE hLsa = nullptr;
    NTSTATUS status = LsaConnectUntrusted(&hLsa);
    if (status != 0) return HRESULT_FROM_NT(status);
    LSA_STRING name{};
    name.Buffer = const_cast<PCHAR>(NEGOSSP_NAME_A);
    name.Length = static_cast<USHORT>(strlen(NEGOSSP_NAME_A));
    name.MaximumLength = name.Length;
    status = LsaLookupAuthenticationPackage(hLsa, &name, pulAuthPackage);
    LsaDeregisterLogonProcess(hLsa);
    return status == 0 ? S_OK : HRESULT_FROM_NT(status);
}

static std::wstring BuildQualifiedUserName(const std::wstring& domain, const std::wstring& username)
{
    if (!domain.empty())
        return domain + L"\\" + username;
    if (username.find(L'\\') != std::wstring::npos)
        return username;
    if (username.find(L'@') != std::wstring::npos)
        return L"MicrosoftAccount\\" + username;

    wchar_t comp[MAX_COMPUTERNAME_LENGTH + 1]{};
    DWORD len = ARRAYSIZE(comp);
    if (GetComputerNameW(comp, &len) && len > 0)
        return std::wstring(comp, len) + L"\\" + username;
    return username;
}

IFACEMETHODIMP PhoneUnlockCredential::GetSerialization(
    CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
    PWSTR* ppwszOptionalStatusText,
    CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon)
{
    if (!pcpgsr || !pcpcs) return E_INVALIDARG;
    *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
    if (ppwszOptionalStatusText) *ppwszOptionalStatusText = nullptr;
    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;

    if (!_ready) return S_OK;

    ULONG authPkg = 0;
    HRESULT hr = RetrieveNegotiateAuthPackage(&authPkg);
    if (FAILED(hr)) return hr;

    std::wstring qualifiedUser = BuildQualifiedUserName(_domain, _username);
    std::wstring passwordCopy = _password;

    DWORD cbPacked = 0;
    CredPackAuthenticationBufferW(0, qualifiedUser.data(), passwordCopy.data(), nullptr, &cbPacked);
    if (cbPacked == 0)
    {
        SecureZeroMemory(passwordCopy.data(), passwordCopy.size() * sizeof(wchar_t));
        return HRESULT_FROM_WIN32(GetLastError());
    }

    BYTE* buf = static_cast<BYTE*>(CoTaskMemAlloc(cbPacked));
    if (!buf)
    {
        SecureZeroMemory(passwordCopy.data(), passwordCopy.size() * sizeof(wchar_t));
        return E_OUTOFMEMORY;
    }

    BOOL ok = CredPackAuthenticationBufferW(0, qualifiedUser.data(), passwordCopy.data(), buf, &cbPacked);
    SecureZeroMemory(passwordCopy.data(), passwordCopy.size() * sizeof(wchar_t));
    if (!ok)
    {
        DWORD err = GetLastError();
        SecureZeroMemory(buf, cbPacked);
        CoTaskMemFree(buf);
        return HRESULT_FROM_WIN32(err);
    }

    pcpcs->ulAuthenticationPackage = authPkg;
    pcpcs->clsidCredentialProvider = CLSID_PhoneUnlockProvider;
    pcpcs->cbSerialization = cbPacked;
    pcpcs->rgbSerialization = buf;
    *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;

    ClearSecrets();
    return S_OK;
}

IFACEMETHODIMP PhoneUnlockCredential::ReportResult(NTSTATUS, NTSTATUS, PWSTR* ppwszOptionalStatusText, CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon)
{
    if (ppwszOptionalStatusText) *ppwszOptionalStatusText = nullptr;
    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;
    return S_OK;
}

IFACEMETHODIMP PhoneUnlockCredential::GetUserSid(PWSTR* sid)
{
    if (!sid) return E_INVALIDARG;
    *sid = nullptr;
    if (_userSid.empty()) return S_FALSE;
    return SHStrDupW(_userSid.c_str(), sid);
}
