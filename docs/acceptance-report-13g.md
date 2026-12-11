# Acceptance Report — ProxyControl NEXT (Ticket 13g)

## 1. Build & Automated Tests (`Release`)

- **Release Build (`dotnet build ProxyControl.Next.sln -c Release -m:1 --disable-build-servers --no-restore`):**
  - Result: **Succeeded** (`0` errors, `0` `NU1903` warnings).
- **Full Automated Test Suite (`dotnet test ProxyControl.Next.sln -c Release --no-build -m:1 --disable-build-servers`):**
  - Sandboxed (pipe-restricted) run of non-pipe suite: **356 / 356 passed** (`0` failed, `0` skipped).
  - Standard (non-pipe-isolated) run of full suite: **384 / 384 passed** (`0` failed, `0` skipped, duration `17 s`).
  - Covered regression & feature suites:
    - `RealTrafficProxyTests` (including new `TcpProxyService_AllowHeaderAppOverride_ResolvesExplicitHeader_WhenPidLookupUnavailable_AndPreservesFailClosedWithoutValidHeader`)
    - `RealProductionFeaturesTests`, `FirewallModalLanOnlyTests`, `LiveServiceRuntimeTests`
    - `IpcIntegrationTests`, `FirewallServiceRegressionTests`, `EndToEndProductTests`, `HostsHardLockTests`
    - `Ticket13aRegressionTests` through `Ticket13fRegressionTests`
    - `LocalizationParityTests`, `PolicyEvaluator10aTests`, `UnifiedTrafficDirectionTests`, `LanOnlyFullSupportTests`, `AllowEssentialsHardeningTests`, `UiResponsiveness12fTests`, `AntiFlood12gTests`, `MigrationTests`, `DnsProxySecurityAndLifecycleTests`

## 2. Ticket 13g Fixes

- **`AllowHeaderAppOverride` in `TcpProxyService` (`ProxyControl/Services/TcpProxyService.cs`):**
  - When `AllowHeaderAppOverride` is enabled (test harness mode) and the request carries a valid non-`Unknown` `X-ProxyControl-App` header while native socket PID lookup returns `<= 0` (e.g. isolated environments), the proxy supplies `AssumedKnownPid` (`1`) so policy evaluation runs against the explicitly overridden app instead of falsely rejecting with `UnknownPidFailClosed`.
  - Production `fail-closed` behavior remains strict: when `AllowHeaderAppOverride` is `false` (default), or when `X-ProxyControl-App` is missing, whitespace, or `Unknown`, requests with `pid <= 0` continue to be blocked with `UnknownPidFailClosed`.
- **Parallel `AppLoggerService.Instance` Test Synchronization (`ProxyControl/Services/AppLoggerService.cs`, `tests/ProxyControl.Tests/Ticket13cRegressionTests.cs`, `tests/ProxyControl.Tests/RulesSyncAndLifecycleTests.cs`, `tests/ProxyControl.Tests/DnsProxySecurityAndLifecycleTests.cs`):**
  - Added `internal event Action<LogEntry>? EntryLogged` and `internal IReadOnlyList<LogEntry> GetLogEntriesSnapshot()` to `AppLoggerService` so tests asserting log sanitization do not race against `MaxLogEntries = 1000` ring-buffer eviction or unsynchronized `ObservableCollection` enumeration under parallel xUnit execution.

## 3. Portable ZIP Artifact

- **Archive:** `artifacts/ProxyControl-NEXT-win-x64-portable.zip` (`118,086,410` bytes, self-contained `win-x64`)
- **SHA-256:** `526d28263cabeadd8b33edc673a4e31ec21598a2ab939e84142fae8c8de293d0` (`artifacts/ProxyControl-NEXT-win-x64-portable.zip.sha256`)
- **Verified Contents:**
  - `ProxyControl.exe` (self-contained `.NET 10` `win-x64`)
  - `firewall-service/ProxyControl.Firewall.Service.exe` (native `x64` `net48` Windows Service + dependencies)
  - `cores/sing-box.exe`, `cores/xray.exe`, `cores/wintun.dll`
  - `scripts/Register-Services.ps1`, `scripts/Cleanup-All.ps1`
  - `LICENSE`, `THIRD_PARTY_NOTICES.md`

## 4. Isolated Windows 11 VM Live Acceptance (`--enable-wfp`)

- **Status:** **Blocked — Pending manual VM unlock & interactive execution**
- **Exact Blocker Observed:**
  - `D:\VMWare\vmrun.exe list` reported `Total running VMs: 0`.
  - `D:\VirualMachines\Windows 11 x64.vmx` is encrypted (`vmx.encryptionType = "partial"`, `encryption.keySafe`, `encryption.data`), so `vmrun` cannot decrypt, boot, or run guest commands unattended without the VMware encryption passphrase and guest credentials.
  - Per `docs/spec.md` §8, WFP, `hosts`, WinINet, DNS, TUN, and Windows Services on the developer host were **not** modified.

- **Live Acceptance Checklist for Unlocked Windows 11 VM:**
  1. Extract `ProxyControl-NEXT-win-x64-portable.zip` (SHA-256 `526d28263cabeadd8b33edc673a4e31ec21598a2ab939e84142fae8c8de293d0`) inside the VM, run `scripts/Register-Services.ps1 -ConfirmConsent` as Administrator to start 64-bit `ProxyControl.Firewall.Service` with `--enable-wfp`, and launch `ProxyControl.exe`.
  2. **64-bit Service, `Default Deny` & `Allow Essentials`:** Confirm `ProxyControl.Firewall.Service` runs as 64-bit (`LocalSystem`, `start= auto`), `Default Deny` blocks unlisted apps, and `Allow Essentials` opens narrow DNS (`svchost.exe`/`dnscache`, `ProxyControl.exe`, `sing-box.exe`, `xray.exe`) + DHCP v4/v6 without opening port 53 globally.
  3. **`Direction` (`12b`/`13d`):** Confirm `Block + Outbound` blocks outbound while allowing inbound, and `Allow + Inbound` opens only inbound traffic in `Normal` mode.
  4. **`LanOnly` (`12c`/`13c`):** Confirm local domains (e.g. `.local` / `hosts` resolving to LAN IP) and multicast/broadcast (`mDNS`/`SSDP`) pass `Direct`, while public IPs/domains are blocked even through the local proxy and never leak via remote proxy.
  5. **Hard `hosts` Lock (`12e`):** Confirm editing/deleting/renaming `C:\Windows\System32\drivers\etc\hosts` fails even from an elevated Administrator prompt while protected, temporary unlock from UI allows editing, and re-approve/relock restores the lock.
  6. **Dual Cores (`sing-box` & `Xray`) & Subscriptions (`13b`/`13e`):** Confirm `Proxy`, `TUN`, and `Mixed` modes with subscriptions work on both `sing-box` and `Xray` (only active core running), and `DefaultProxyProfileId`/rule sync stay consistent.
  7. **UI Smoothness & Anti-Flood (`12f`/`12g`/`13f`):** Confirm high-rate traffic/WFP event streams do not freeze the UI, `HideDuplicates` collapses repeats into `×N`, and search debounce/selection preservation work smoothly.
  8. **Clean Rollback (`Cleanup`):** Run `scripts/Cleanup-All.ps1` as Administrator and confirm zero leftover WFP filters/sublayers/provider, services, TUN adapters, or `hosts`/WinINet/DNS mutations.
