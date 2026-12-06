#Requires -RunAsAdministrator
param(
    [string]$DllPath = "$PSScriptRoot\..\credential-provider\build\Release\PhoneUnlockProvider.dll",
    [string]$ServiceExe = "$PSScriptRoot\..\service\bin\Release\net8.0-windows\win-x64\publish\FingerprintUnlockService.exe"
)

$ErrorActionPreference = 'Stop'
$Clsid = '{7E4B9C2A-5F14-4D83-9A2E-8C1B6D0F3E51}'
$SystemDll = "$env:SystemRoot\System32\PhoneUnlockProvider.dll"
$InstallDir = "$env:ProgramFiles\FingerprintUnlock"
$ServiceName = 'FingerprintUnlockService'

if (-not (Test-Path $DllPath)) {
    throw "Credential Provider DLL not found at: $DllPath (build credential-provider with CMake first)"
}
if (-not (Test-Path $ServiceExe)) {
    throw "Service executable not found at: $ServiceExe (publish service with dotnet publish first)"
}

Write-Host "[1/4] Installing PhoneUnlockProvider.dll to System32..."
Copy-Item -Path $DllPath -Destination $SystemDll -Force

Write-Host "[2/4] Registering Windows Credential Provider COM CLSID..."
New-Item -Path "HKLM:\SOFTWARE\Classes\CLSID\$Clsid" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Classes\CLSID\$Clsid" -Name '(Default)' -Value 'PhoneUnlockProvider'
New-Item -Path "HKLM:\SOFTWARE\Classes\CLSID\$Clsid\InprocServer32" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Classes\CLSID\$Clsid\InprocServer32" -Name '(Default)' -Value 'PhoneUnlockProvider.dll'
Set-ItemProperty -Path "HKLM:\SOFTWARE\Classes\CLSID\$Clsid\InprocServer32" -Name 'ThreadingModel' -Value 'Apartment'

New-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$Clsid" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$Clsid" -Name '(Default)' -Value 'PhoneUnlockProvider'

Write-Host "[3/4] Installing $ServiceName Windows Service..."
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 1
}
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Path (Join-Path (Split-Path $ServiceExe -Parent) '*') -Destination $InstallDir -Recurse -Force
$TargetExe = Join-Path $InstallDir 'FingerprintUnlockService.exe'
New-Service -Name $ServiceName -BinaryPathName "`"$TargetExe`"" -DisplayName 'FingerprintUnlock Service' -StartupType Automatic | Out-Null
sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/5000/restart/5000 | Out-Null

Write-Host "[4/4] Opening Private firewall rules for TCP 9842 (HTTPS) and UDP 5353 (mDNS)..."
if (-not (Get-NetFirewallRule -DisplayName 'FingerprintUnlock HTTPS (9842)' -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName 'FingerprintUnlock HTTPS (9842)' -Direction Inbound -Protocol TCP -LocalPort 9842 -Profile Private -Action Allow | Out-Null
}
if (-not (Get-NetFirewallRule -DisplayName 'FingerprintUnlock mDNS (5353)' -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName 'FingerprintUnlock mDNS (5353)' -Direction Inbound -Protocol UDP -LocalPort 5353 -Profile Private -Action Allow | Out-Null
}

Start-Service -Name $ServiceName
Write-Host "`nInstalled successfully!"
Write-Host "Next steps:"
Write-Host "  1. Enroll your Windows login: `"$TargetExe`" --enroll-windows"
Write-Host "  2. Pair your phone:           `"$TargetExe`" --pair"
