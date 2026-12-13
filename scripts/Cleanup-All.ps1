#Requires -RunAsAdministrator
<#
.SYNOPSIS
Performs a full rollback of ProxyControl NEXT (2-process architecture, ADR 0003 / ADR 0005):
  1. Removes all ProxyControl NEXT WFP filters, sublayers, and provider (--cleanup-wfp).
  2. Stops and deletes ProxyControl.Firewall.Service (and legacy ProxyControlNextFirewallService / ProxyControlNextNetworkService if present).
  3. Stops running ProxyControl, Firewall.Service, sing-box, and xray processes.
  4. Disables/removes ProxyControl TUN adapters (Wintun / sing-tun / ProxyControl TUN).
  5. Restores adapter DNS settings if pointed to 127.0.0.1 / ::1 and flushes DNS cache.
  6. Restores system hosts file from approved ProxyControl NEXT baseline backup if present.
  7. Removes HKCU autostart entries and restores WinINet proxy ownership if active.
Run from an elevated PowerShell prompt in a Windows 11 VM or before removing ProxyControl NEXT.
#>
param(
    [switch]$SkipHostsRestore
)

$ErrorActionPreference = 'Continue'

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = if (Test-Path (Join-Path $scriptDir 'firewall-service')) { $scriptDir } else { Split-Path -Parent $scriptDir }

function Resolve-FirewallServiceExe {
    $candidates = @()

    foreach ($svcKey in @('ProxyControl.Firewall.Service', 'ProxyControlNextFirewallService')) {
        $svcReg = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$svcKey" -Name 'ImagePath' -ErrorAction SilentlyContinue
        if ($svcReg -and -not [string]::IsNullOrWhiteSpace($svcReg.ImagePath)) {
            $raw = $svcReg.ImagePath.Trim()
            if ($raw.StartsWith('"')) {
                $endQuote = $raw.IndexOf('"', 1)
                if ($endQuote -gt 1) { $candidates += $raw.Substring(1, $endQuote - 1) }
            } else {
                $candidates += ($raw -split '\s+')[0]
            }
        }
    }

    $candidates += (Join-Path $root 'firewall-service\ProxyControl.Firewall.Service.exe')
    $candidates += (Join-Path $root 'src\ProxyControl.Firewall.Service\bin\Release\net48\ProxyControl.Firewall.Service.exe')

    return ($candidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1)
}

# Resolve Firewall.Service binary BEFORE stopping/removing the service registration
$fwExe = Resolve-FirewallServiceExe

# 1. Stop running user-session and core processes FIRST so nothing can re-create WFP filters
foreach ($procName in @('ProxyControl', 'sing-box', 'xray', 'ProxyControl.App', 'ProxyControl.Network.Service')) {
    Get-Process -Name $procName -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}

# 2. Stop registered Windows Service(s) BEFORE WFP cleanup so the service cannot re-apply filters
foreach ($svc in @('ProxyControl.Firewall.Service', 'ProxyControlNextFirewallService', 'ProxyControlNextNetworkService')) {
    if (Get-Service -Name $svc -ErrorAction SilentlyContinue) {
        Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
    }
}
Get-Process -Name 'ProxyControl.Firewall.Service' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

# 3. Clean up all ProxyControl NEXT WFP objects (filters, sublayers, provider) via atomic BFE transaction
if ($fwExe) {
    Write-Host "Running WFP cleanup via: $fwExe --cleanup-wfp"
    & $fwExe --cleanup-wfp | Out-Host
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "WFP cleanup exited with code $LASTEXITCODE"
    }
} else {
    Write-Warning "ProxyControl.Firewall.Service.exe not found; skipped direct --cleanup-wfp call."
}

# 4. Delete registered Windows Service(s) (canonical + legacy names)
foreach ($svc in @('ProxyControl.Firewall.Service', 'ProxyControlNextFirewallService', 'ProxyControlNextNetworkService')) {
    if (Get-Service -Name $svc -ErrorAction SilentlyContinue) {
        & sc.exe delete $svc | Out-Host
        if ($LASTEXITCODE -eq 0) {
            Write-Host "Removed service: $svc"
        } else {
            Write-Warning "sc.exe delete $svc returned exit code $LASTEXITCODE"
        }
    }
}

# 4. Disable/remove ProxyControl TUN adapter(s) if left active (never touch third-party Wintun adapters like WireGuard/Tailscale/Mullvad)
try {
    $tunAdapters = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -match 'ProxyControl|sing-tun|xray-tun' -or
        $_.InterfaceDescription -match 'ProxyControl'
    }
    foreach ($adapter in $tunAdapters) {
        Write-Host "Removing TUN adapter: $($adapter.Name) ($($adapter.InterfaceDescription))"
        Disable-NetAdapter -Name $adapter.Name -Confirm:$false -ErrorAction SilentlyContinue
        if ($adapter.PnPDeviceID) {
            & pnputil.exe /remove-device $adapter.PnPDeviceID | Out-Host
        }
    }
} catch {
    Write-Warning "TUN adapter cleanup warning: $_"
}

# 5. Restore DNS settings on any adapter pointing to loopback (127.0.0.1 / ::1)
try {
    $dnsConfigs = Get-DnsClientServerAddress -ErrorAction SilentlyContinue
    $resetIndexes = @()
    foreach ($cfg in $dnsConfigs) {
        if ($cfg.ServerAddresses -and ($cfg.ServerAddresses -contains '127.0.0.1' -or $cfg.ServerAddresses -contains '::1')) {
            if ($resetIndexes -notcontains $cfg.InterfaceIndex) {
                $resetIndexes += $cfg.InterfaceIndex
            }
        }
    }
    foreach ($ifIndex in $resetIndexes) {
        Write-Host "Resetting loopback DNS server override on interface index $ifIndex..."
        Set-DnsClientServerAddress -InterfaceIndex $ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue
    }
    if ($resetIndexes.Count -gt 0) {
        Clear-DnsClientCache -ErrorAction SilentlyContinue
        Write-Host "DNS settings restored and DNS cache flushed."
    }
} catch {
    Write-Warning "DNS cleanup warning: $_"
}

# 6. Restore system hosts file from approved ProxyControl NEXT baseline backup if present
if (-not $SkipHostsRestore) {
    $hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    $baselineCandidates = @(
        (Join-Path $env:ProgramData 'ProxyControlNext\hosts\hosts.baseline.bak'),
        (Join-Path $env:LOCALAPPDATA 'ProxyControlNext\hosts\hosts.baseline.bak'),
        (Join-Path $env:SystemRoot 'System32\config\systemprofile\AppData\Local\ProxyControlNext\hosts\hosts.baseline.bak')
    )
    $baseline = $baselineCandidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
    if ($baseline) {
        try {
            $tmpHosts = "$hostsPath.pcn.restore.tmp"
            Copy-Item -Path $baseline -Destination $tmpHosts -Force
            Move-Item -Path $tmpHosts -Destination $hostsPath -Force
            Write-Host "Restored system hosts file from baseline: $baseline"
        } catch {
            Write-Warning "Failed to restore hosts file from $baseline : $_"
        }
    }
}

# 7. Remove HKCU autostart entries if present
$runKey = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
if (Test-Path $runKey) {
    Remove-ItemProperty -Path $runKey -Name 'ProxyControlNext' -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $runKey -Name 'ProxyControl' -ErrorAction SilentlyContinue
}

# 8. Restore WinINet system proxy if owned by ProxyControl NEXT
$stateKey = 'HKCU:\Software\ProxyControlNext\SystemState'
$inetKey  = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
if ((Test-Path $stateKey) -and ((Get-ItemProperty -Path $stateKey -Name 'ProxyOwned' -ErrorAction SilentlyContinue).ProxyOwned -eq 1)) {
    $prevEnable = (Get-ItemProperty -Path $stateKey -Name 'PrevProxyEnable' -ErrorAction SilentlyContinue).PrevProxyEnable
    $prevServer = (Get-ItemProperty -Path $stateKey -Name 'PrevProxyServer' -ErrorAction SilentlyContinue).PrevProxyServer
    $prevOverride = (Get-ItemProperty -Path $stateKey -Name 'PrevProxyOverride' -ErrorAction SilentlyContinue).PrevProxyOverride

    Set-ItemProperty -Path $inetKey -Name 'ProxyEnable' -Value ([int]$prevEnable) -Type DWord -ErrorAction SilentlyContinue
    if ([string]::IsNullOrEmpty($prevServer)) { Remove-ItemProperty -Path $inetKey -Name 'ProxyServer' -ErrorAction SilentlyContinue }
    else { Set-ItemProperty -Path $inetKey -Name 'ProxyServer' -Value $prevServer -ErrorAction SilentlyContinue }

    if ([string]::IsNullOrEmpty($prevOverride)) { Remove-ItemProperty -Path $inetKey -Name 'ProxyOverride' -ErrorAction SilentlyContinue }
    else { Set-ItemProperty -Path $inetKey -Name 'ProxyOverride' -Value $prevOverride -ErrorAction SilentlyContinue }

    Set-ItemProperty -Path $stateKey -Name 'ProxyOwned' -Value 0 -Type DWord -ErrorAction SilentlyContinue
    Write-Host "Restored previous Windows WinINet proxy settings."
}

Write-Host "ProxyControl NEXT full cleanup complete."
