# Границы и правила проекта

## Правила проекта (из AGENTS.md и PROGRESS.md)
- Версионирование: единый источник — `Directory.Build.props` (`BuildNumber +1` после каждого тикета/правки). Не хардкодить версию в `.csproj` или `.cs`.
- Не трогать `ExternalIpv6Block`, `PCN Raw Socket Block`, `PCN loopback-core-block`.
- Сохранять полупрозрачный Smooth Glass стиль (не делать Light Glass непрозрачным).
- Тесты: `dotnet test tests/ProxyControl.Tests/ProxyControl.Tests.csproj --no-restore -c Debug -m:1 --disable-build-servers`
- Сборка: `dotnet build ProxyControl/ProxyControl.csproj -c Release --no-restore -m:1 --disable-build-servers`
- По возможности сохранять строгую RU/EN локализацию (`Strings.resx` и `Strings.ru.resx` синхронно).

## Границы, решённые в спецификации
1. **FireWall & Policy (`01-firewall-policy-fixes`)**:
   - Владеет: `src/ProxyControl.Policy/PolicyEvaluator.cs`, `src/ProxyControl.Policy/RuleEvaluationHelpers.cs`, `src/ProxyControl.Policy/ProxyEvaluator.cs`, `src/ProxyControl.Contracts/WfpFilterPlanCompiler.cs`, `ProxyControl/Services/LiveOsConnectionScanner.cs`, `ProxyControl/Views/Hub/HubFirewallPanel.xaml.cs` (только `RuleExpirationConverter`), `ProxyControl/ViewModels/FirewallMonitorViewModel.cs` (только `FlushPendingEvents` / `_seenOsConnectionKeys`), `ProxyControl/ViewModels/MainViewModel.cs` (только `PruneExpiredRulesInRuntime`, `SyncStartupFirewallAndRulesAsync`, `PollLiveOsConnectionsAsync`).
2. **Proxy, Cores & DNS (`02-proxy-cores-dns-fixes`)**:
   - Владеет: `src/ProxyControl.Cores/SingBoxConfigGenerator.cs`, `src/ProxyControl.Cores/XrayConfigGenerator.cs`, `src/ProxyControl.Cores/CorePolicyCompilationHelper.cs`, `src/ProxyControl.Network.Service/PolicyCoordinator.cs` (`HasCoreOrTunnelDiff`), `ProxyControl/Services/TcpProxyService.cs` (только ветки `RuleAction.Block`), `ProxyControl/ViewModels/MainViewModel.cs` (только `AllowLocalTraffic`, `ToggleTunModeAsync`/`SyncUiPolicyToCoordinatorAsync`).
3. **UI Clarity & Localization (`03-ui-clarity-l10n`)**:
   - Владеет: `ProxyControl/Views/Hub/HubWindow.xaml`, `ProxyControl/Views/Hub/HubRulesPanel.xaml`, `ProxyControl/Views/Hub/HubSettingsPanel.xaml`, `ProxyControl/Views/Hub/HubProxiesPanel.xaml`, `ProxyControl/Views/Hub/HubActivityPanel.xaml`, `ProxyControl/Views/Hub/HubLogsPanel.xaml`, `ProxyControl/Resources/Strings.resx`, `ProxyControl/Resources/Strings.ru.resx`, минимальные binding-свойства в `MainViewModel.cs` (DoH Auto/Manual, DNS status l10n, `IsCheckingAllProxies`).
4. **User UX Features (`04-ui-user-features`)**:
   - Владеет: `G01` (флаг страны у прокси), `G02` (значок «i» рядом с `Blocked` → модалка с объяснением), `G03` (стабильный скролл ленты событий), `G04` (кликабельные уведомления о пропущенных правилах FireWall → модалка с объяснением), `G05` (ровная фиксированная колонка для бейджей `Блок`/`Прокси`/`Директ`).

## Интерфейсы, добавленные тасками
- Таск 01 (`4.2.0.30`):
  - `RuleEvaluationHelpers.IsRuleExpiredAt(PolicyRule rule, DateTimeOffset now, DateTimeOffset? currentBootTimeUtc = null)`
  - `MainViewModel.IsStartupRuleExpired(RuleExpirationMode mode, DateTimeOffset? expiresAtUtc, DateTimeOffset nowUtc, DateTimeOffset currentBootTimeUtc)`
  - `MainViewModel.ResolveOsConnectionAppId(string? processPath, string? processName)`
- Таск 03 (`4.2.0.32`):
  - `MainViewModel.IsNetworkRestrictedByFirewall` (`bool`)
  - `MainViewModel.IsDohPrimaryManual` (`bool`)
  - `MainViewModel.IsAnyProxyCheckRunning` (`bool`)
- Таск 04 (`4.2.0.33`):
  - `ProxyCountryFlagHelper.ResolveFlag(string? countryCode, string? name, string? host)`
  - `ProxyItem.CountryFlag`, `ProxyItem.HasCountryFlag`
  - `SkippedFirewallRuleDetail`, `FirewallMonitorViewModel.SkippedFirewallRules`, `FirewallMonitorViewModel.HasSkippedFirewallRules`, `FirewallMonitorViewModel.SkippedFirewallBannerText`
  - `FirewallMonitorViewModel.FilteredEventsAboutToReplace`, `FirewallMonitorViewModel.FilteredEventsReplaced`
