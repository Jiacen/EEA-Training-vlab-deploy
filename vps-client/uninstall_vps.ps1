# Uninstall SiemensVLabSessionHelper and clean C:\ProgramData\SiemensVLabHelper
$ErrorActionPreference = "SilentlyContinue"
$taskName = "SiemensVLabSessionHelper"
$installDir = "C:\ProgramData\SiemensVLabHelper"

Get-Process -Name "svlhelper" | Stop-Process -Force
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
if (Test-Path $installDir) {
    Remove-Item -Path $installDir -Recurse -Force
}
Write-Host "[OK] Uninstalled $taskName and cleaned $installDir" -ForegroundColor Green
