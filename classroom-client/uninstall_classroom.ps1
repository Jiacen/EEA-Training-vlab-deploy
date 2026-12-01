$ErrorActionPreference = "SilentlyContinue"
$taskName = "SiemensClassroomSessionHelper"
$installDir = "C:\ProgramData\SiemensClassroomHelper"

Get-Process -Name "schhelper" | Stop-Process -Force
Start-Sleep -Milliseconds 300
Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
if (Test-Path $installDir) {
    Remove-Item -Path $installDir -Recurse -Force
}
Write-Host "[OK] Uninstalled SiemensClassroomHelper." -ForegroundColor Green
