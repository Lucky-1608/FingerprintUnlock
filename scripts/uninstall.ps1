#Requires -RunAsAdministrator
$ErrorActionPreference = 'Continue'
$Clsid = '{7E4B9C2A-5F14-4D83-9A2E-8C1B6D0F3E51}'
$SystemDll = "$env:SystemRoot\System32\PhoneUnlockProvider.dll"
$InstallDir = "$env:ProgramFiles\FingerprintUnlock"
$DataDir = "$env:ProgramData\FingerprintUnlock"
$ServiceName = 'FingerprintUnlockService'

Write-Host "[1/4] Stopping and removing $ServiceName..."
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
    Stop-Service -Name $ServiceName -Force
    sc.exe delete $ServiceName | Out-Null
}

Write-Host "[2/4] Unregistering Windows Credential Provider registry keys..."
Remove-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$Clsid" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -Path "HKLM:\SOFTWARE\Classes\CLSID\$Clsid" -Recurse -Force -ErrorAction SilentlyContinue

Write-Host "[3/4] Removing firewall rules and program files..."
Remove-NetFirewallRule -DisplayName 'FingerprintUnlock HTTPS (9842)' -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName 'FingerprintUnlock mDNS (5353)' -ErrorAction SilentlyContinue
Remove-Item -Path $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -Path $DataDir -Recurse -Force -ErrorAction SilentlyContinue

Write-Host "[4/4] Removing PhoneUnlockProvider.dll..."
if (Test-Path $SystemDll) {
    try { Remove-Item -Path $SystemDll -Force }
    catch { Write-Warning "DLL is locked by LogonUI until reboot; it is already unregistered and will not load again." }
}

Write-Host "`nFingerprintUnlock has been cleanly uninstalled."
