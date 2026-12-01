# Compile EigenVLabHelper.cs with UTF-8 codepage and built-in .NET 4 UIAutomation into a standalone Windows executable
$ErrorActionPreference = "Stop"

$fwDir = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319"
$csc = Join-Path $fwDir "csc.exe"
$wpfDir = Join-Path $fwDir "WPF"

if (-not (Test-Path $csc)) {
    throw "Cannot find .NET Framework 4 compiler at $csc"
}

$uiaClient = Join-Path $wpfDir "UIAutomationClient.dll"
$uiaTypes = Join-Path $wpfDir "UIAutomationTypes.dll"
$winBase = Join-Path $wpfDir "WindowsBase.dll"

foreach ($dll in @($uiaClient, $uiaTypes, $winBase)) {
    if (-not (Test-Path $dll)) {
        throw "Required .NET 4 WPF/UIA assembly not found: $dll"
    }
}

$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$src = Join-Path $dir "EigenVLabHelper.cs"
$out = Join-Path $dir "EigenVLabHelper_v3.3.exe"

& $csc `
    /nologo `
    /target:winexe `
    /optimize+ `
    /platform:anycpu `
    /codepage:65001 `
    /r:System.Windows.Forms.dll `
    /r:System.Drawing.dll `
    /r:System.Web.Extensions.dll `
    /r:"$uiaClient" `
    /r:"$uiaTypes" `
    /r:"$winBase" `
    /out:$out `
    $src

if ($LASTEXITCODE -ne 0) {
    throw "Compilation failed with exit code $LASTEXITCODE"
}

$info = Get-Item $out
Write-Host "[OK] Built $($info.FullName) ($([Math]::Round($info.Length / 1KB, 1)) KB)" -ForegroundColor Green
