# Acceptance Report — ProxyControl NEXT (Section 12 / Ticket 12h)

## 1. Build & Automated Tests (`Release`)

- **Release Build (`dotnet build ProxyControl.Next.sln -c Release`):**
  - Result: **Succeeded** (`0` errors, `0` `NU1903` warnings; `80` pre-existing nullable/unused CS warnings in `ProxyControl`).
- **Full Automated Test Suite (`dotnet test ProxyControl.Next.sln -c Release --no-build`):**
  - Result: **291 / 291 passed** (`0` failed, `0` skipped, duration `7 s`).
  - Covered Section 12 test suites:
    - `StrictFullPathMatchingTests` (12a)
    - `UnifiedTrafficDirectionTests` (12b)
    - `LanOnlyFullSupportTests` & `LanOnlyProxyIntegrationTests` (12c)
    - `AllowEssentialsHardeningTests` (12d)
    - `HostsHardLockTests` & `FirewallServiceInstallerTests` (12e)
    - `UiResponsiveness12fTests` (12f)
    - `AntiFlood12gTests` (12g)
    - `MigrationTests` (12h — legacy flat & nested `AppSettings` configs, pre-12 `policy.effective.json`, `Direction = Both`, `HideDuplicates = true`)
    - `DnsProxySecurityAndLifecycleTests` (6/6 passed, including concurrent query + `Stop()` lifecycle check)

## 2. Migration & Backward Compatibility Verification

- **Nested `AppSettings` (`settings.json`) Migration Gap Fixed (`src/ProxyControl.Migrations/ProxyControlMigrator.cs`):**
  - Real `ProxyControl` v3.5.0 / pre-12 `settings.json` files store `Proxies` and `Profiles` at the root and nest `CurrentMode`, `BlackListSelectedProxyId`, `BlackListRules`, `WhiteListRules`, `FirewallRules`, `RoutingMode`, `IsTunMode`, `IsSystemProxyEnabled`, and `EnableDoh` inside `"Config": { ... }`.
  - Updated `ProxyControlMigrator.DryRun` to support both flat `LegacySettingsFile` and nested `AppSettings.Config` (plus `Profiles` fallback, `SavedFirewallRule` migration, `BlockDirection` parsing defaulting to `TrafficDirection.Both`, `ListMode`, `DefaultProxyProfileId`, `SubscriptionId`, and `IsPinned`).
- **UI Settings Load & Null-Safety (`ProxyControl/ViewModels/MainViewModel.cs`):**
  - Added `NormalizeLoadedConfig` in both `LoadSettings` and `ImportConfig` so legacy `settings.json` files with missing or `null` rule lists (`BlackListRules`, `WhiteListRules`, `FirewallRules`, `Presets`, `HiddenFeedProcesses`) load cleanly without `ArgumentNullException`, with `HideDuplicates = true` by default and all `AppProfile`s, `Proxies`, and rules preserved (`BlockDirection.Both` / `TrafficDirection.Both`).
- **`PolicyStore` Pre-12 Compatibility:**
  - Verified pre-12 `policy.effective.json` files (without `Direction`, `ListMode`, `ActiveCore`, or `LanOnly`) deserialize cleanly via `PolicyStore.LoadEffective()` with `IsDegraded = false`, `Direction = TrafficDirection.Both`, and `ActiveCore = CoreEngineKind.SingBox`.

## 3. Portable ZIP Artifact

- **Archive:** `artifacts/ProxyControl-NEXT-win-x64-portable.zip` (self-contained `win-x64`, `ProxyControl.Firewall.Service` `net48`, `cores/`, `scripts/`, `LICENSE`, `THIRD_PARTY_NOTICES.md`)
- **SHA-256:** `378d6c8b50756eac28cb5503ebc60f58e96d5df7a7c8a3f0388de13b393c80bf` (`artifacts/ProxyControl-NEXT-win-x64-portable.zip.sha256`)

## 4. Isolated Windows 11 VM Live Acceptance (`--enable-wfp`)

- **Status:** **Blocked — Pending manual VM unlock & interactive execution**
- **Exact Blocker Observed:**
  - VMware Workstation is installed at `D:\VMWare\vmrun.exe` and a Windows 11 VM exists at `D:\VirualMachines\Windows 11 x64.vmx` (with snapshot `ClearOS` and shared folder `D:\ShareVM`).
  - `Windows 11 x64.vmx` is encrypted (`vmx.encryptionType = "partial"`, `encryption.keySafe`), so `vmrun` cannot decrypt, boot, or run guest commands unattended without the VMware encryption passphrase and guest credentials.
  - Additionally, host PowerShell `MachinePolicy` and `UserPolicy` execution policies are `Restricted`, blocking direct `.ps1` script invocation (`scripts/Build-PortableZip.ps1`).
  - Per `docs/spec.md` §8, WFP, `hosts`, WinINet, DNS, TUN, and Windows Services on the developer host were **not** modified.

- **Checklist for Live Execution Inside the Unlocked Windows 11 VM:**
  1. Register & start `ProxyControl.Firewall.Service` with `--enable-wfp` (`start= auto`, `LocalSystem`) and launch `ProxyControl.exe`.
  2. **Directions (`12b`):** Verify `Block + Outbound` blocks only outbound traffic while allowing inbound, and `Allow + Inbound` opens only inbound traffic in `Normal` mode.
  3. **Allow Essentials & Narrow DNS (`12d`):** In `Normal` mode, click `Allow Essentials`; verify unauthorized processes cannot send traffic on UDP/TCP port 53 while `ProxyControl.exe`, `sing-box.exe`, `xray.exe`, `svchost.exe` (`dnscache`), and DHCP v4/v6 operate properly.
  4. **`LanOnly` (`12c`):** Verify local domains (e.g. `.local` / `hosts` resolving to LAN IP) and mDNS/SSDP pass `Direct`, while public IPs/domains are blocked even through the local proxy and never leak via remote proxy/internet.
  5. **Hard `hosts` Lock (`12e`):** Verify modifying/deleting/renaming `C:\Windows\System32\drivers\etc\hosts` fails even under an elevated Administrator prompt while protected; verify temporary unlock via UI allows editing and re-approve/relock restores the OS lock.
  6. **UI Responsiveness & Anti-Flood (`12f`, `12g`):** Generate a high-rate event stream; confirm UI remains responsive without freezes and `HideDuplicates` collapses repeated events into `×N`.
  7. Run `scripts/Cleanup-All.ps1` after testing and confirm zero leftover WFP filters, services, or `hosts` mutations.
