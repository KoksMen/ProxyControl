#Requires -RunAsAdministrator
<#
.SYNOPSIS
Registers the ProxyControl NEXT Firewall Windows Service (2-process v1 architecture, ADR 0005)
after explicit Administrator consent.
Process 1 (ProxyControl.exe) runs in the user session (UI + internal Network Coordinator + cores).
Process 2 (ProxyControl.Firewall.Service) runs elevated to enforce WFP Default Deny and hosts protection.
#>
param(
    [switch]$ConfirmConsent
)

$ErrorActionPreference = 'Stop'

if (-not $ConfirmConsent) {
    Write-Host "ProxyControl NEXT (2-process architecture) will register the elevated Firewall Windows Service:"
    Write-Host "  - ProxyControl.Firewall.Service (firewall-service\ProxyControl.Firewall.Service.exe --enable-wfp)"
    Write-Host "ProxyControl.exe runs directly in your user session and does not require a second Windows Service."
    Write-Host "Re-run with -ConfirmConsent from an elevated PowerShell prompt to proceed."
    exit 1
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = if (Test-Path (Join-Path $scriptDir 'firewall-service')) { $scriptDir } else { Split-Path -Parent $scriptDir }

$fwCandidates = @(
    (Join-Path $root 'firewall-service\ProxyControl.Firewall.Service.exe'),
    (Join-Path $root 'src\ProxyControl.Firewall.Service\bin\Release\net48\ProxyControl.Firewall.Service.exe')
)
$fwExe = $fwCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $fwExe) {
    throw "Missing ProxyControl.Firewall.Service.exe. Checked: $($fwCandidates -join ', ')"
}

# Remove legacy services if present from older alpha builds
foreach ($legacySvc in @('ProxyControlNextNetworkService', 'ProxyControlNextFirewallService')) {
    if (Get-Service -Name $legacySvc -ErrorAction SilentlyContinue) {
        Stop-Service -Name $legacySvc -Force -ErrorAction SilentlyContinue
        & sc.exe delete $legacySvc | Out-Host
    }
}

function Register-OrUpdateService([string]$Name, [string]$DisplayName, [string]$BinPath) {
    $exists = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($exists) {
        Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
        $args = @('config', $Name, "binPath=", $BinPath, 'obj=', 'LocalSystem', 'start=', 'auto', 'DisplayName=', $DisplayName)
        & sc.exe @args | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "sc.exe config $Name failed with exit code $LASTEXITCODE" }
    } else {
        $args = @('create', $Name, "binPath=", $BinPath, 'obj=', 'LocalSystem', 'start=', 'auto', 'DisplayName=', $DisplayName)
        & sc.exe @args | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "sc.exe create $Name failed with exit code $LASTEXITCODE" }
    }
}

Register-OrUpdateService `
    -Name 'ProxyControl.Firewall.Service' `
    -DisplayName 'ProxyControl NEXT Firewall Service' `
    -BinPath ('\"' + $fwExe + '\" --enable-wfp')

Start-Service -Name 'ProxyControl.Firewall.Service'

Write-Host "ProxyControl.Firewall.Service registered and started."
