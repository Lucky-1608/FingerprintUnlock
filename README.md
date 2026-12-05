# FingerprintUnlock (Standalone)

Unlock your Windows 10/11 PC using your Android phone's hardware fingerprint sensor over local Wi-Fi — no cloud service, no account, and your normal Windows Password/PIN remains active as a fallback.

## Architecture

1. **`credential-provider/` (C++ Win32 COM DLL):** Official Windows Credential Provider v2 (`ICredentialProvider` + `ICredentialProviderSetUserArray` + `ICredentialProviderCredential2`) (`PhoneUnlockProvider.dll`) loaded by `LogonUI.exe` on the Lock Screen. Listens on `\\.\pipe\PhoneUnlock` with a strict `SYSTEM`/`Administrators`-only DACL and zeroes credentials from memory immediately after submitting `KERB_INTERACTIVE_UNLOCK_LOGON`.
2. **`service/` (.NET Windows Service):** Runs continuously (including while Windows is locked), serves pinned-TLS HTTPS on TCP `9842`, stores your Windows credentials with **LocalMachine DPAPI**, issues single-use 20-second random nonces, verifies Android Keystore **ECDSA P-256** signatures, and signals the Credential Provider over the Named Pipe.
3. **`android/` (Standalone Kotlin App):** Generates a hardware-backed ECDSA P-256 key in `AndroidKeyStore` (`setUserAuthenticationRequired(true)`), authenticates with `BiometricPrompt.CryptoObject` on every unlock, pins the PC's exact SHA-256 TLS fingerprint, and includes an Android **Quick Settings Tile** (`Unlock PC`).

---

## Build Instructions

### 1. Build the Windows Credential Provider DLL (requires Visual Studio C++ Build Tools & CMake)
```powershell
cd credential-provider
cmake -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release
```
Output: `credential-provider\build\Release\PhoneUnlockProvider.dll`

### 2. Build the Windows Unlock Service (requires .NET 8+ SDK)
```powershell
cd service
dotnet publish -c Release -r win-x64 --self-contained true
```
Output: `service\bin\Release\net8.0-windows\win-x64\publish\FingerprintUnlockService.exe`

### 3. Build the Standalone Android App (requires JDK 17 + Android SDK)
```powershell
cd android
.\gradlew.bat assembleDebug
```
Install `android\app\build\outputs\apk\debug\app-debug.apk` on your Android phone.

---

## Install & Pair (Run PowerShell as Administrator)

```powershell
# 1. Register the Credential Provider DLL & start the Windows Service
.\scripts\install.ps1

# 2. Enroll your Windows username & password (encrypted via LocalMachine DPAPI)
& "$env:ProgramFiles\FingerprintUnlock\FingerprintUnlockService.exe" --enroll-windows

# 3. Pair your phone (works while the service is running; displays Host, Port, TLS Fingerprint, Code, and URI)
& "$env:ProgramFiles\FingerprintUnlock\FingerprintUnlockService.exe" --pair
```

Enter the displayed Host, Port, Fingerprint, and Code (or tap **Paste Pairing URI from Clipboard**) in the **FingerprintUnlock** Android app and tap **Pair PC & Enroll Fingerprint Key**. Lock your PC (`Win+L`), tap **Unlock PC with Fingerprint** (or use the Quick Settings tile), and scan your finger!

## Manage Paired Phones (Administrator)
```powershell
# List paired phones
& "$env:ProgramFiles\FingerprintUnlock\FingerprintUnlockService.exe" --list-phones

# Revoke a specific phone or all phones
& "$env:ProgramFiles\FingerprintUnlock\FingerprintUnlockService.exe" --revoke <phoneId>
& "$env:ProgramFiles\FingerprintUnlock\FingerprintUnlockService.exe" --revoke --all
```

## Uninstall (Administrator)
```powershell
.\scripts\uninstall.ps1
```
