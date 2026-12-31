# 01 — Исправления логики FireWall и монитора соединений

**Требования:** R01, R03, R04, R05
**Зависит от:** —
**Зона:** `src/ProxyControl.Policy/` · `src/ProxyControl.Contracts/WfpFilterPlanCompiler.cs` · `ProxyControl/Services/LiveOsConnectionScanner.cs` · `ProxyControl/Views/Hub/HubFirewallPanel.xaml.cs` · `ProxyControl/ViewModels/FirewallMonitorViewModel.cs` · `ProxyControl/ViewModels/MainViewModel.cs` · `Directory.Build.props` · `tests/ProxyControl.Tests/`
**Волна:** 1
**Ревью:** да — фундамент
**Модель:** сильная

## Что должно заработать

1. **R01 (UntilSystemReboot):** Правила со сроком «До перезагрузки ПК» (`ExpirationMode == UntilSystemReboot`) не считаются истёкшими в `PolicyEvaluator`, `RuleEvaluationHelpers`, `ProxyEvaluator` и `RuleExpirationConverter` (в UI отображаются как «До перезагрузки», а не «Истекло»).
2. **R03 (LanOnly в Minimal):** В `WfpFilterPlanCompiler` при `protectionMode == FirewallMode.Minimal` для правил `LanOnly` также генерируется `LanOnlyNonLanBlock` (как и при `AllowOutgoing`), чтобы не-локальный трафик не уходил в интернет.
3. **R04 (Очистка истёкших правил и UntilAppRestart):** В `PruneExpiredRulesInRuntime` при удалении истёкших FireWall-правил вызывается `ApplyFirewallOnlyAsync()` (а не только `ApplyConfig()`). В `SyncStartupFirewallAndRulesAsync` до применения в WFP очищаются `UntilAppRestart` и уже истёкшие правила из черновика/активной политики.
4. **R05 (Монитор соединений):** В `PollLiveOsConnectionsAsync` зона классифицируется через `TcpProxyService.ClassifyNetworkZone(c.RemoteIp)` вместо жёсткого `"Internet"`. При неизвестном процессе передаётся `"Unknown"` вместо `"pid:..."` как `AppId` (а `pid:` используется только для отображения). В `FirewallMonitorViewModel.FlushPendingEvents` закрытые соединения корректно снимаются со статуса активности (обновляется актуальный снимок `_seenOsConnectionKeys` / флаг активности).

## Из брифа, дословно

> «FireWall #2: Правило «До перезагрузки ПК» не работает сразу после создания»
> «FireWall #4: «Только локальная сеть» в минимальном режиме пропускает в интернет»
> «FireWall #5: Временные правила продолжают действовать после окончания времени»
> «FireWall #6: В мониторе соединений перепутаны статусы»

## Разделы спецификации

Истории 1–4.

## Критерии приёмки

- [ ] `UntilSystemReboot`-правило остаётся активным в `PolicyEvaluator`, `RuleEvaluationHelpers`, `ProxyEvaluator` и `RuleExpirationConverter`
- [ ] `WfpFilterPlanCompiler` генерирует `LanOnlyNonLanBlock` для `LanOnly` в режиме `Minimal`
- [ ] `PruneExpiredRulesInRuntime` вызывает `ApplyFirewallOnlyAsync()` при удалении FireWall-правил; на старте `UntilAppRestart` вычищаются перед применением WFP
- [ ] `PollLiveOsConnectionsAsync` определяет реальную сетевую зону (LAN vs Internet) и не подставляет `pid:...` в `AppId`
- [ ] `BuildNumber` в `Directory.Build.props` увеличен на `+1`
- [ ] Точечные и существующие профильные тесты проходят (0 failed)
