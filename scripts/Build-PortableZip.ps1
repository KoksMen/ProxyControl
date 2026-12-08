param(
    [string]$Configuration = "Release",
    [string]$Runtime = "win-x64",
    [string]$OutputDir = "artifacts"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

try {
    $StageDir = Join-Path $RepoRoot "$OutputDir\portable-stage"
    $ZipPath = Join-Path $RepoRoot "$OutputDir\ProxyControl-NEXT-$Runtime-portable.zip"
    $ShaPath = "$ZipPath.sha256"

    if (Test-Path $StageDir) { Remove-Item $StageDir -Recurse -Force }
    if (Test-Path $ZipPath) { Remove-Item $ZipPath -Force }
    if (Test-Path $ShaPath) { Remove-Item $ShaPath -Force }

    New-Item -ItemType Directory -Path $StageDir -Force | Out-Null

    Write-Host "Publishing ProxyControl ($Configuration, $Runtime, self-contained)..."
    dotnet publish "ProxyControl\ProxyControl.csproj" -c $Configuration -r $Runtime --self-contained true -o $StageDir
    if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed with exit code $LASTEXITCODE" }

    Write-Host "Building ProxyControl.Firewall.Service (net48)..."
    dotnet build "src\ProxyControl.Firewall.Service\ProxyControl.Firewall.Service.csproj" -c $Configuration
    if ($LASTEXITCODE -ne 0) { throw "Firewall.Service build failed with exit code $LASTEXITCODE" }

    $FwOutDir = Join-Path $RepoRoot "src\ProxyControl.Firewall.Service\bin\$Configuration\net48"
    $FwStageDir = Join-Path $StageDir "firewall-service"
    New-Item -ItemType Directory -Path $FwStageDir -Force | Out-Null
    Copy-Item "$FwOutDir\*" $FwStageDir -Recurse -Force
    Copy-Item "$FwOutDir\*" $StageDir -Recurse -Force

    Write-Host "Copying cores..."
    $CoresStageDir = Join-Path $StageDir "cores"
    New-Item -ItemType Directory -Path $CoresStageDir -Force | Out-Null
    Copy-Item (Join-Path $RepoRoot "artifacts\cores\*") $CoresStageDir -Recurse -Force

    Write-Host "Copying scripts and legal notices..."
    $ScriptsStageDir = Join-Path $StageDir "scripts"
    New-Item -ItemType Directory -Path $ScriptsStageDir -Force | Out-Null
    Copy-Item (Join-Path $RepoRoot "scripts\Register-Services.ps1") $ScriptsStageDir -Force
    Copy-Item (Join-Path $RepoRoot "scripts\Cleanup-All.ps1") $ScriptsStageDir -Force
    Copy-Item (Join-Path $RepoRoot "LICENSE") $StageDir -Force
    Copy-Item (Join-Path $RepoRoot "THIRD_PARTY_NOTICES.md") $StageDir -Force

    Write-Host "Creating portable ZIP: $ZipPath"
    Compress-Archive -Path "$StageDir\*" -DestinationPath $ZipPath -CompressionLevel Optimal -Force

    $Hash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    "$Hash *$(Split-Path -Leaf $ZipPath)" | Out-File -FilePath $ShaPath -Encoding ascii -NoNewline
    Write-Host "SHA-256: $Hash"
    Write-Host "Portable ZIP ready: $ZipPath"
}
finally {
    Pop-Location
}
