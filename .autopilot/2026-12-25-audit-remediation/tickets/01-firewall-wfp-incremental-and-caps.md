# 01 — Инкрементальный add фильтров дочерних процессов, разгрузка BFE callback и cap `_seenChildInstances`

**Требования:** R01, R02, R03, R07, R08, R09, R21, R23, R23.1, R24, R25, R26
**Зависит от:** —
**Зона:** `src/ProxyControl.Firewall.Service/` · `src/ProxyControl.Firewall.Wfp/` · `tests/ProxyControl.Tests/AuditRemediationTests.cs` · `Directory.Build.props`
**Волна:** 1
**Ревью:** да — фундамент
**Модель:** сильная

## Что должно заработать

При запуске дочернего процесса, наследующего правило с `InheritToChildren = true`, `FirewallRuleEngine` добавляет в WFP только новые фильтры через `RealWfpEnforcer.ApplyAdditionalFilters(IReadOnlyList<WfpFilterSpec> filters)` без пересборки и удаления всех остальных фильтров. Набор `_seenChildInstances` ограничен `MaxSeenChildInstances = 2048`. `RealWfpEnforcer.OnWfpNetEvent` больше не вызывает `WfpPathAndEndpointHelper.NormalizeBlockedAppId` синхронно на потоке BFE callback — сырые события складываются в ограниченную очередь (capacity 2048, `DropOldest`) и нормализуются в фоновом потоке, корректно завершающемся в `Dispose()`.

## Из брифа, дословно

> «инкрементальный child-process add в FirewallRuleEngine»
> «cap/TTL для неограниченных коллекций и кэшей»
> «После каждого тикета/правки увеличивай BuildNumber в ProxyControl/Directory.Build.props на +1»

## Разделы спецификации

Истории 1–3, 7–9, 21, 23, 23.1, 24–26.

## Критерии приёмки

- [ ] В `RealWfpEnforcer` реализован `ApplyAdditionalFilters(IReadOnlyList<WfpFilterSpec> filters)`, регистрирующий фильтры в одной транзакции без вызова `DeleteNextFiltersOnlyLocked()` и обновляющий трекер атрибуции только после `tx.Commit()`.
- [ ] В `FirewallRuleEngine.OnProcessStarted` компилируются только новые inherited-правила и вызывается `ApplyAdditionalFilters` вместо полного `ApplyCompiledPlan`; при ошибке логируется предупреждение без потери активных фильтров.
- [ ] `_seenChildInstances` в `FirewallRuleEngine` ограничен `MaxSeenChildInstances = 2048` (при достижении лимита безопасно очищается/вытесняется).
- [ ] `RealWfpEnforcer.OnWfpNetEvent` кладёт сырое событие в ограниченную очередь (`2048`, `DropOldest`), фоновый поток выполняет `NormalizeBlockedAppId` и корректно завершается в `Dispose()`.
- [ ] `BuildNumber` в `Directory.Build.props` увеличен на `+1`.
- [ ] Сборка `ProxyControl.Firewall.Service` (net48 Release) и целевые тесты `AuditRemediationTests` зелёные.
