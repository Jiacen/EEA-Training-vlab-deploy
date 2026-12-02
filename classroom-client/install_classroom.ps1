# Unified Silent Installer for Local Classroom VMware Golden Image (v3.4)
# Uses the EXACT same AWS ServerUrl & MasterToken as Aliyun RemoteLab!
# Usage:
#   powershell -ExecutionPolicy Bypass -File .\install_classroom.ps1 -ServerUrl "https://otp.your-domain.com" -MasterToken "<vps_master_token>"
# Or on an existing VMware image to upgrade schhelper.exe in-place while preserving existing config.json:
#   powershell -ExecutionPolicy Bypass -File .\install_classroom.ps1 -UpgradeInPlace
param(
    [string]$ServerUrl = "",
    [string]$MasterToken = "",
    [switch]$UpgradeInPlace
)

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$srcExe = $null
foreach ($candidate in @("EigenClassroomHelper_v3.4.exe", "EigenClassroomHelper_v3.3.exe", "EigenClassroomHelper.exe")) {
    $p = Join-Path $scriptDir $candidate
    if (Test-Path $p) { $srcExe = $p; break }
}
if (-not $srcExe) {
    throw "Cannot find EigenClassroomHelper_v3.4.exe in $scriptDir."
}

$installDir = "C:\ProgramData\SiemensClassroomHelper"
$dstExe = Join-Path $installDir "schhelper.exe"
$dstCfg = Join-Path $installDir "config.json"
$taskName = "SiemensClassroomSessionHelper"

if ($UpgradeInPlace) {
    if (-not (Test-Path $dstCfg)) {
        throw "Existing config not found at $dstCfg. Run with -ServerUrl and -MasterToken instead."
    }
    Get-Process -Name "schhelper" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 300
    Copy-Item -Path $srcExe -Destination $dstExe -Force
    Start-Process -FilePath $dstExe -WorkingDirectory $installDir
    Start-Sleep -Seconds 2

    $proc = Get-Process -Name "schhelper" -ErrorAction SilentlyContinue
    if ($proc) {
        Write-Host ""
        Write-Host "[OK] Upgraded and started successfully! (PID=$($proc.Id))" -ForegroundColor Green
        Write-Host "     Hidden Path : $installDir"
        Write-Host "     Task Name   : $taskName (AtLogOn auto-start)"
        Write-Host "     Config      : Preserved existing config.json"
        Write-Host ""
        Write-Host "Next verification steps inside this VMware image:" -ForegroundColor Cyan
        Write-Host "  1. Press Ctrl + Alt + E to summon the minimal password card."
        Write-Host "  2. Open EigenEngineeringAgent -> enter email -> click [自动填密] on the password screen."
        Write-Host "  3. Delete this temporary installer folder from the VM BEFORE saving the VMware golden image!" -ForegroundColor Yellow
    } else {
        Write-Host "[WARN] Upgraded binary, but schhelper process was not found. Check $installDir\helper.log" -ForegroundColor Yellow
    }
    exit 0
}

if ([string]::IsNullOrWhiteSpace($ServerUrl) -and (Test-Path $dstCfg)) {
    try {
        $existingCfg = Get-Content -Path $dstCfg -Raw -Force -Encoding UTF8 | ConvertFrom-Json
        if ($existingCfg.server_url) {
            $ServerUrl = [string]$existingCfg.server_url
            Write-Host "[INFO] Auto-reused existing ServerUrl from $dstCfg : $ServerUrl" -ForegroundColor Cyan
        }
    } catch {}
}

if ([string]::IsNullOrWhiteSpace($ServerUrl) -or [string]::IsNullOrWhiteSpace($MasterToken)) {
    throw "Please provide -ServerUrl 'https://otp.your-domain.com' and -MasterToken '<vps_master_token>' (or pass -UpgradeInPlace)."
}

# 1. Stop existing process
Get-Process -Name "schhelper" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300

# 2. Copy binary into hidden system directory
if (-not (Test-Path $installDir)) {
    New-Item -ItemType Directory -Path $installDir -Force | Out-Null
}
Copy-Item -Path $srcExe -Destination $dstExe -Force

# 3. Write hidden config.json (contains ONLY server_url + master_token; NO Eigen password on disk)
if (Test-Path $dstCfg) {
    try { (Get-Item $dstCfg -Force).Attributes = [IO.FileAttributes]::Normal } catch {}
    Remove-Item -Path $dstCfg -Force -ErrorAction SilentlyContinue
}
$cfgObj = [ordered]@{
    server_url        = $ServerUrl.TrimEnd("/")
    master_token      = $MasterToken.Trim()
    watch_processes   = @("EigenEngineeringAgent")
    auto_hide_seconds = 0
}
$cfgJson = $cfgObj | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText($dstCfg, $cfgJson, (New-Object System.Text.UTF8Encoding($false)))

try {
    (Get-Item $installDir -Force).Attributes = (Get-Item $installDir -Force).Attributes -bor [IO.FileAttributes]::Hidden
    (Get-Item $dstCfg -Force).Attributes = (Get-Item $dstCfg -Force).Attributes -bor [IO.FileAttributes]::Hidden
} catch {}

# 4. Register AtLogOn scheduled task
$action = New-ScheduledTaskAction -Execute $dstExe -WorkingDirectory $installDir
$trigger = New-ScheduledTaskTrigger -AtLogOn
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Days 365)
$principal = New-ScheduledTaskPrincipal -GroupId "BUILTIN\Users" -RunLevel Limited

Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Description "Siemens Classroom Eigen Password Helper" | Out-Null

# 5. Launch immediately
Start-Process -FilePath $dstExe -WorkingDirectory $installDir
Start-Sleep -Seconds 2

$proc = Get-Process -Name "schhelper" -ErrorAction SilentlyContinue
if ($proc) {
    Write-Host ""
    Write-Host "[OK] Installed and started successfully! (PID=$($proc.Id))" -ForegroundColor Green
    Write-Host "     Hidden Path : $installDir"
    Write-Host "     Task Name   : $taskName (AtLogOn auto-start)"
    Write-Host ""
    Write-Host "Next verification steps inside this VMware image:" -ForegroundColor Cyan
    Write-Host "  1. Press Ctrl + Alt + E to summon the minimal password card."
    Write-Host "  2. Open EigenEngineeringAgent -> enter email -> click [自动填密] on the password screen."
    Write-Host "  3. Delete this temporary installer folder from the VM BEFORE saving the VMware golden image!" -ForegroundColor Yellow
} else {
    Write-Host "[WARN] Task registered, but schhelper process was not found. Check $installDir\helper.log" -ForegroundColor Yellow
}
