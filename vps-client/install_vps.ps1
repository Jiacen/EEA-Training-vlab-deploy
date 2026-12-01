# Unified Silent Installer for Alibaba Cloud Windows VPS (v3.3 Zero-Clipboard Auto-Fill)
# Usage (EXACT SAME command on vlab01..vlab04 or on base golden image):
#   powershell -ExecutionPolicy Bypass -File .\install_vps.ps1 -ServerUrl "https://otp.your-domain.com" -MasterToken "<vps_master_token>"
# Or on an existing v3.2 VPS to upgrade svlhelper.exe in-place while preserving existing config.json:
#   powershell -ExecutionPolicy Bypass -File .\install_vps.ps1 -UpgradeInPlace
param(
    [string]$ServerUrl = "",
    [string]$MasterToken = "",
    [string]$AccountId = "",
    [string]$Token = "",
    [string]$RemoteLabUserInfoUrl = "https://www.ad.siemens.com.cn/Remotelab/api/services/app/VideoPlatformService/GetUserInfo",
    [switch]$UpgradeInPlace
)

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$srcExe = $null
foreach ($candidate in @("EigenVLabHelper_v3.3.exe", "EigenVLabHelper_v3.2.exe", "EigenVLabHelper_v3.1.exe", "EigenVLabHelper.exe")) {
    $p = Join-Path $scriptDir $candidate
    if (Test-Path $p) { $srcExe = $p; break }
}
if (-not $srcExe) {
    throw "Cannot find EigenVLabHelper_v3.3.exe (or EigenVLabHelper.exe) in $scriptDir."
}

$installDir = "C:\ProgramData\SiemensVLabHelper"
$dstExe = Join-Path $installDir "svlhelper.exe"
$dstCfg = Join-Path $installDir "config.json"
$taskName = "SiemensVLabSessionHelper"

if ($UpgradeInPlace) {
    if (-not (Test-Path $dstCfg)) {
        throw "Existing config not found at $dstCfg. Run with -ServerUrl and -MasterToken instead."
    }
    Get-Process -Name "svlhelper" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 300
    Copy-Item -Path $srcExe -Destination $dstExe -Force
    Start-Process -FilePath $dstExe -WorkingDirectory $installDir
    Start-Sleep -Seconds 2

    $proc = Get-Process -Name "svlhelper" -ErrorAction SilentlyContinue
    if ($proc) {
        Write-Host ""
        Write-Host "[OK] Upgraded and started successfully! (PID=$($proc.Id))" -ForegroundColor Green
        Write-Host "     Hidden Path : $installDir"
        Write-Host "     Task Name   : $taskName (AtLogOn auto-start)"
        Write-Host "     Config      : Preserved existing config.json"
        Write-Host ""
        Write-Host "Next verification steps on this VPS:" -ForegroundColor Cyan
        Write-Host "  1. Press Ctrl + Alt + E to summon the card and check green online status + matched email."
        Write-Host "  2. Open EigenEngineeringAgent -> enter email -> click [自动填密] on the password screen."
        Write-Host "  3. Delete this temporary installer folder from the VPS BEFORE saving the Aliyun image!" -ForegroundColor Yellow
    } else {
        Write-Host "[WARN] Upgraded binary, but svlhelper process was not found. Check $installDir\helper.log" -ForegroundColor Yellow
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

if ([string]::IsNullOrWhiteSpace($ServerUrl)) {
    throw "Please provide -ServerUrl 'https://otp.your-domain.com' and -MasterToken '<vps_master_token>' (or pass -UpgradeInPlace on an existing VPS)."
}
if ([string]::IsNullOrWhiteSpace($MasterToken) -and ([string]::IsNullOrWhiteSpace($AccountId) -or [string]::IsNullOrWhiteSpace($Token))) {
    throw "Please provide -MasterToken '<vps_master_token>' (recommended unified mode), or -AccountId + -Token."
}

# 1. Stop existing process if running
Get-Process -Name "svlhelper" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300

# 2. Copy executable into hidden system directory
if (-not (Test-Path $installDir)) {
    New-Item -ItemType Directory -Path $installDir -Force | Out-Null
}
Copy-Item -Path $srcExe -Destination $dstExe -Force

# 3. Write unified config.json (clear Hidden attribute / remove old hidden file first for Windows WriteAllText)
if (Test-Path $dstCfg) {
    try { (Get-Item $dstCfg -Force).Attributes = [IO.FileAttributes]::Normal } catch {}
    Remove-Item -Path $dstCfg -Force -ErrorAction SilentlyContinue
}
$cfgObj = [ordered]@{
    server_url             = $ServerUrl.TrimEnd("/")
    master_token           = $MasterToken.Trim()
    account_id             = $AccountId.Trim()
    token                  = $Token.Trim()
    remotelab_userinfo_url = $RemoteLabUserInfoUrl.Trim()
    watch_processes        = @("EigenEngineeringAgent")
    auto_hide_seconds      = 0
    post_copy_hide_seconds = 0
}
$cfgJson = $cfgObj | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText($dstCfg, $cfgJson, (New-Object System.Text.UTF8Encoding($false)))

# Mark directory and config hidden
try {
    (Get-Item $installDir -Force).Attributes = (Get-Item $installDir -Force).Attributes -bor [IO.FileAttributes]::Hidden
    (Get-Item $dstCfg -Force).Attributes = (Get-Item $dstCfg -Force).Attributes -bor [IO.FileAttributes]::Hidden
} catch {}

# 4. Register AtLogOn scheduled task for all interactive users
$action = New-ScheduledTaskAction -Execute $dstExe -WorkingDirectory $installDir
$trigger = New-ScheduledTaskTrigger -AtLogOn
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Days 365)
$principal = New-ScheduledTaskPrincipal -GroupId "BUILTIN\Users" -RunLevel Limited

Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Description "Siemens VLab Session Helper" | Out-Null

# 5. Launch immediately in current desktop session for live testing
Start-Process -FilePath $dstExe -WorkingDirectory $installDir
Start-Sleep -Seconds 2

$proc = Get-Process -Name "svlhelper" -ErrorAction SilentlyContinue
if ($proc) {
    $modeText = if (-not [string]::IsNullOrWhiteSpace($MasterToken)) { "Unified Auto-Detect (image-id / Eigen_Demo1..4)" } else { "Pinned ($AccountId)" }
    Write-Host ""
    Write-Host "[OK] Installed and started successfully! (PID=$($proc.Id))" -ForegroundColor Green
    Write-Host "     Hidden Path : $installDir"
    Write-Host "     Task Name   : $taskName (AtLogOn auto-start)"
    Write-Host "     Auth Mode   : $modeText"
    Write-Host ""
    Write-Host "Next verification steps on this VPS:" -ForegroundColor Cyan
    Write-Host "  1. Press Ctrl + Alt + E to summon the card and check green online status + matched email."
    Write-Host "  2. Open EigenEngineeringAgent -> enter email -> click [自动填密] on the password screen."
    Write-Host "  3. Delete this temporary installer folder from the VPS BEFORE saving the Aliyun image!" -ForegroundColor Yellow
} else {
    Write-Host "[WARN] Task registered, but svlhelper process was not found. Check $installDir\helper.log" -ForegroundColor Yellow
}
