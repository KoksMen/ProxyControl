# Acceptance Report — ProxyControl NEXT (Ticket 08)

## 1. Build & Automated Tests

- **Release Build (`dotnet build ProxyControl.Next.sln -c Release`):**
  - Result: **Succeeded** (`0` errors, `0` `NU1903` warnings).
- **Automated Test Suite (`dotnet test ProxyControl.Next.sln -c Release --no-build`):**
  - Result: **117 / 119 passed**, 2 failed:
    - `EndToEndProductTests.EndToEnd_PolicyApply_BlockOverlayRollback_HostsProtection_And_BlockedLog_Over_Real_Ipc`: Passes **3/3** when executed standalone (`--filter EndToEndProductTests`), but fails in the full suite due to a port `127.0.0.1:10809` bind conflict with another test.
    - `RealProductionFeaturesTests.TcpProxyService_Forwards_Real_Traffic_Through_Upstream_HttpConnect_Proxy`: Fails (`502 Bad Gateway` / empty body).
  - `SubscriptionsViewModelTests`: **6/6 passed**.
  - `FirewallServiceRegressionTests`: **Passed**.

## 2. Portable ZIP Artifact

- **Archive:** `artifacts/ProxyControl-NEXT-win-x64-portable.zip`
- **SHA-256:** `f6dc80c1620a9d437bfd1d8b3b75054a3f54cfa432d77e8ae3e8a70994adda83` (`artifacts/ProxyControl-NEXT-win-x64-portable.zip.sha256`)
- **Packaging Script:** `scripts/Build-PortableZip.ps1`
- **Included Components:**
  - `ProxyControl.exe` (self-contained `.NET 10` `win-x64`)
  - `firewall-service/ProxyControl.Firewall.Service.exe` (`net48`)
  - `cores/sing-box.exe`, `cores/xray.exe`, `cores/wintun.dll`
  - `scripts/Register-Services.ps1`, `scripts/Cleanup-All.ps1`
  - `LICENSE` (GPL-3.0), `THIRD_PARTY_NOTICES.md`

## 3. Isolated Windows 11 VM Live Acceptance

- **Status:** **Not executed in this session (Pending VM execution)**
- **Reason:** No VM hypervisor CLI (`Get-VM`, `VBoxManage`, `vmrun`) is available on the build host. Per ticket requirements, the developer host state was not modified.
- **Checklist to verify inside the isolated Windows 11 VM:**
  - [ ] 100% feature parity with v3.5.0
  - [ ] Subscriptions UI (`Add`, collapsible card, `Pin`, rule filtering)
  - [ ] Live subscription traffic via `sing-box` and `Xray` (including `TUN` and `XHTTP`)
  - [ ] `Default Deny` + `BlackList`/`WhiteList` + `LAN-only` (IPv4/IPv6) + `BlockOverlay` + WFP block log + `hosts` protection
  - [ ] `fail-closed` behavior on proxy failure
  - [ ] Full `Cleanup-All.ps1` with zero leftover services, WFP filters, or `hosts` mutations

## 4. Known Limitations

- **Windows 10:** Best-effort support only; primary target and acceptance target is Windows 11 (`win-x64`).
- **TUN Mode Elevation:** Running `sing-box` in `TUN` / `Mixed` mode requires Administrator privileges (`configure tun interface: Access is denied` when non-elevated).
