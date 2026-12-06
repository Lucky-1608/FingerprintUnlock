# FingerprintUnlock (Standalone)

Unlock your Windows 10/11 PC using your Android phone's hardware fingerprint sensor over local Wi-Fi — no cloud service, no account, and your normal Windows Password/PIN remains active as a fallback.

## Architecture

1. **`credential-provider/` (C++ Win32 COM DLL):** Official Windows Credential Provider v2 (`ICredentialProvider` + `ICredentialProviderSetUserArray` + `ICredentialProviderCredential2`) (`PhoneUnlockProvider.dll`) loaded by `LogonUI.exe` on the Lock Screen. Listens on `\\.\pipe\PhoneUnlock` with a strict `SYSTEM`/`Administrators`-only DACL and zeroes credentials from memory immediately after submitting `KERB_INTERACTIVE_UNLOCK_LOGON`.
2. **`service/` (.NET Windows Service):** Runs continuously (including while Windows is locked), serves pinned-TLS HTTPS on TCP `9842`, advertises `_fingerprintunlock._tcp.local.` over **mDNS** (UDP `5353`) for zero-config IP discovery, stores your Windows credentials with **LocalMachine DPAPI**, issues single-use 20-second random nonces, verifies Android Keystore **ECDSA P-256** signatures, prints a scannable **QR code** during `--pair`, supports remote **Lock PC**, and signals the Credential Provider over the Named Pipe.
3. **`desktop/` (.NET WPF Desktop App & System Tray):** Clean GUI control panel (`FingerprintUnlock.exe`) with one-click Install/Repair/Uninstall, Start/Stop Service, encrypted Windows login enrollment, crisp graphical QR code pairing with a 5-minute countdown, paired phone management/revocation, and a System Tray icon—no PowerShell required.
4. **`android/` (Standalone Kotlin App):** Generates a hardware-backed ECDSA P-256 key in `AndroidKeyStore` (`setUserAuthenticationRequired(true)`), authenticates with `BiometricPrompt.CryptoObject` on every unlock/lock, pins the PC's exact SHA-256 TLS fingerprint, supports **QR code pairing**, **mDNS auto-discovery**, and includes Android **Quick Settings Tiles** (`Unlock PC` and `Lock PC`).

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

### 3. Build the Windows Desktop App (requires .NET 8+ SDK)
```powershell
cd desktop
dotnet publish -c Release -r win-x64 --self-contained true
```
Output: `desktop\bin\Release\net8.0-windows\win-x64\publish\FingerprintUnlock.exe`

### 4. Build the Standalone Android App (requires JDK 17 + Android SDK)
```powershell
cd android
.\gradlew.bat assembleDebug
```
Install `android\app\build\outputs\apk\debug\app-debug.apk` on your Android phone.

---

## Quick Setup (GUI Desktop App — Recommended)

Launch **`desktop\bin\Release\net8.0-windows\win-x64\publish\FingerprintUnlock.exe`** (accept the UAC prompt):
1. Click **Install / Repair** to register `PhoneUnlockProvider.dll`, start `FingerprintUnlockService`, and open Firewall rules.
2. Enter your **Windows Username (or Microsoft Email)** + **Password** and click **Save Credentials**.
3. Click **Generate Pairing QR** and scan it with **Scan QR Code** in the Android app.
4. Closing the window keeps the app handy in your **System Tray** while `FingerprintUnlockService` runs automatically in the background on every boot.

---

## Install & Pair via PowerShell CLI (Alternative, Run as Administrator)

```powershell
# 1. Register the Credential Provider DLL & start the Windows Service
.\scripts\install.ps1

# 2. Enroll your Windows username & password (encrypted via LocalMachine DPAPI)
& "$env:ProgramFiles\FingerprintUnlock\FingerprintUnlockService.exe" --enroll-windows

# 3. Pair your phone (works while the service is running; displays a scannable QR code plus Host, Port, TLS Fingerprint, Code, and URI)
& "$env:ProgramFiles\FingerprintUnlock\FingerprintUnlockService.exe" --pair
```

Tap **Scan QR Code** (or paste the URI / enter the details) in the **FingerprintUnlock** Android app to pair. Lock your PC (`Win+L` or tap **Lock PC** on your phone), then tap **Unlock PC with Fingerprint** (or use the Quick Settings tiles) and scan your finger! If your PC's Wi-Fi IP changes, the app automatically rediscovers it via mDNS.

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
