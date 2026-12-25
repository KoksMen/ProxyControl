# Notes: Exploration of ProxyControl NEXT (Bugs 1–6)

## Target Frameworks
- `src/ProxyControl.Domain/ProxyControl.Domain.csproj`: `net10.0` (`Environment.TickCount64` available)
- `src/ProxyControl.Contracts/ProxyControl.Contracts.csproj`: `netstandard2.0` (`RuleExpirationMode` enum in `src/ProxyControl.Contracts/FirewallEnums.cs:82-93`)
- `src/ProxyControl.Policy/ProxyControl.Policy.csproj`: `net10.0`
- `src/ProxyControl.Network.Service/ProxyControl.Network.Service.csproj`: `net10.0-windows`
- `src/ProxyControl.Firewall.Service/ProxyControl.Firewall.Service.csproj`: `net48` (`x64`, `LangVersion=latest`, currently only references `System.ServiceProcess` — add `System.Management` for WMI)
- `ProxyControl/ProxyControl.csproj`: `net10.0-windows`

## Key Files & Signatures
- `src/ProxyControl.Domain/PolicyRuleSchedule.cs`:
  - `IsActiveAt(PolicyRule rule, DateTimeOffset now)` (lines 8-70)
  - `RulesOverlap(PolicyRule a, PolicyRule b, DateTimeOffset now)` (lines 88-143)
  - Callers of `IsActiveAt`: `CorePolicyCompilationHelper.cs` (313, 515, 607, 1090), `FirewallPlanBuilder.cs` (353), `PolicyCoordinator.cs` (291), `RuleEvaluationHelpers.cs` (26)
  - Callers of `RulesOverlap`: `RuleEvaluationHelpers.cs` (126)
- `ProxyControl/ViewModels/MainViewModel.cs`:
  - `LoadSettings` (9216-9225): checks `UntilSystemReboot` against `nowUtc - TimeSpan.FromMilliseconds(Environment.TickCount64)` with `-30s` tolerance
  - `PruneExpiredRulesInRuntime` (10418-10451): excludes `UntilSystemReboot`
- `ProxyControl/ViewModels/FirewallMonitorViewModel.cs`:
  - `ComputeExpiresAtUtc` (1709-1723): stores OS boot time for `UntilSystemReboot`
  - `ActiveRuleItem` (136-198): `IsHashInvalid`, `HashStatusText`, `HashTooltipText`
  - `EvaluateRuleHashStatus` (735-767)
  - `LoadActiveRulesAsync` (2515-2534)
  - `LastActionStatus` (1503)
- `src/ProxyControl.Network.Service/FirewallPlanBuilder.cs`:
  - `ConsiderAppForLoopbackAccess` (327-350)
  - Loop building `FirewallRuleEntryDto` (353-461): `isHashInvalid` (381-389), `isProxyOnlyNormalThirdPartyOutboundAllow` (393-406)
  - `MapProtectionMode` (897-904): missing `FirewallProtectionMode.Minimal => FirewallMode.Minimal`
- `src/ProxyControl.Contracts/WfpFilterPlanCompiler.cs`:
  - `WfpRuleDiagnostic` (32-38): `{ RuleId, Code, Message, IsError }`
  - `isSelfOrEssential` (953-972)
  - Diagnostic codes: `UserAppRuleSkippedInvalidPath`, `ExecutableHashMismatch`, `UserRuleDomainOnlySkippedInWfp`
- `src/ProxyControl.Contracts/ExecutableHashHelper.cs`:
  - `HashCache` (`ConcurrentDictionary<HashCacheKey, string>`, max 2048), needs `ClearCache()`
- `src/ProxyControl.Contracts/RealOperationsDtos.cs`:
  - `PolicyStateEnvelopeDto` (97-105+)
- `src/ProxyControl.Network.Service/PolicyCoordinator.cs`:
  - `ApplyPlanAsync` (688-698), `ApplyFirewallOnlyAsync` (844-854): currently log `fwResult.Diagnostics` only to `_diagnostics`
- `src/ProxyControl.Firewall.Service/ChildProcessInheritanceTracker.cs`:
  - `ResolveInheritedRules(IEnumerable<FirewallRuleEntryDto>? explicitRules, Func<IReadOnlyDictionary<int, ProcessSnapshotEntry>>? snapshotProvider = null)` (32-110)
  - `TryStartProcessWatcher(Action<int, int> onProcessStarted, Action<string>? onDiagnosticLog = null)` (252-265): stub returning `null`
- `src/ProxyControl.Firewall.Service/FirewallRuleEngine.cs`:
  - `ApplyPlan(FirewallPlanDto plan)` (44-131): snapshot-only call at lines 69-85
- `ProxyControl/Views/FirewallMonitorView.xaml`:
  - Toolbar (740-779)
  - `SHA-256 / Статус` column (886-932)
- `tests/ProxyControl.Tests/Ticket01CoreTests.cs` (65-91): tests `WfpFilterPlanCompiler.Compile` directly, bypassing `FirewallPlanBuilder.Build`
