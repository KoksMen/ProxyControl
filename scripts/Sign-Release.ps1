param(
    [string]$TargetDir = "$PSScriptRoot\..\ProxyControl\bin\Release\net10.0-windows",
    [switch]$OnlyUnsigned
)

$ErrorActionPreference = "Stop"

$pfxPath = $env:CODE_SIGN_PFX_PATH
$pfxPassword = $env:CODE_SIGN_PFX_PASSWORD

if ([string]::IsNullOrWhiteSpace($pfxPath)) {
    Write-Error "Environment variable CODE_SIGN_PFX_PATH is not set."
    exit 1
}

if ([string]::IsNullOrWhiteSpace($pfxPassword)) {
    Write-Error "Environment variable CODE_SIGN_PFX_PASSWORD is not set."
    exit 1
}

if (-not (Test-Path -LiteralPath $pfxPath)) {
    Write-Error "PFX certificate not found at: $pfxPath"
    exit 1
}

if (-not (Test-Path -LiteralPath $TargetDir)) {
    Write-Error "Target directory not found: $TargetDir"
    exit 1
}

# Locate signtool.exe
$signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
if (-not $signtool) {
    $kitsRoot = "${env:ProgramFiles(x86)}\Windows Kits\10\bin"
    if (Test-Path $kitsRoot) {
        $signtool = Get-ChildItem -Path $kitsRoot -Filter "signtool.exe" -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match "\\x64\\signtool\.exe$" } |
            Sort-Object FullName -Descending |
            Select-Object -First 1 -ExpandProperty FullName
    }
}

if (-not $signtool) {
    Write-Error "signtool.exe not found in PATH or Windows Kits 10 SDK."
    exit 1
}

Write-Host "Using signtool: $signtool" -ForegroundColor Cyan
Write-Host "Target directory: $TargetDir" -ForegroundColor Cyan

$files = Get-ChildItem -Path $TargetDir -Recurse -File -Include *.exe, *.dll
if ($files.Count -eq 0) {
    Write-Warning "No .exe or .dll files found in $TargetDir"
    exit 0
}

$signedCount = 0
$failedCount = 0

foreach ($file in $files) {
    if ($OnlyUnsigned) {
        $sig = Get-AuthenticodeSignature -FilePath $file.FullName
        if ($sig.Status -eq "Valid") {
            Write-Host "[SKIP] Already validly signed: $($file.Name)" -ForegroundColor DarkGray
            continue
        }
    }

    Write-Host "[SIGN] $($file.FullName)" -ForegroundColor Yellow
    & $signtool sign /f $pfxPath /p $pfxPassword /fd SHA256 /tr "http://timestamp.digicert.com" /td SHA256 $file.FullName
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "[FAIL] Sign failed for $($file.FullName) (exit $LASTEXITCODE)"
        $failedCount++
        continue
    }

    Write-Host "[VERIFY] $($file.Name)" -ForegroundColor Gray
    & $signtool verify /pa /v $file.FullName
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "[FAIL] Verify failed for $($file.FullName) (exit $LASTEXITCODE)"
        $failedCount++
        continue
    }

    $signedCount++
}

Write-Host ""
Write-Host "Done. Signed & verified: $signedCount, Failed: $failedCount" -ForegroundColor Green
if ($failedCount -gt 0) {
    exit 1
}
