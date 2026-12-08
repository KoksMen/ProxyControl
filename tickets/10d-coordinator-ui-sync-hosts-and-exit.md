# 10d: Координатор (ApplyFirewallOnly), синхронизация RULES/пресетов, защита hosts и безопасный Exit

**What to build:** Исправить критические ошибки жизненного цикла, координатора и UI-синхронизации правил по итогам аудита (`docs/audit-report-09.md`) и согласованным решениям: запретить стирание настроек при обычном `Exit`, сделать полноценный `FullFirewallCleanup`, починить `RulesNextViewModel`, не сбрасывать `PendingRestart` при `ApplyFirewallOnlyAsync`, починить синхронизацию `RULES`/расписаний/пресетов и сохранение политики `HostsProtectionEngine`.

**Blocked by:** `10a` (для полей расписания `PolicyRule`).

**Parallelizable with:** `10b`, `10c`, `10f` (изменения в `MainViewModel.cs` координировать с `10e`).

**Audit findings covered:** `F-04`, `F-05`, `R-01`, `R-04`, `R-05`, `R-08`, `R-09`, `R-10` (модалка), `P-04`, `P-08`.

**Status:** ready-for-agent

## Согласованные требования

1. **Безопасный `Exit` и полный `FullFirewallCleanup` (`P-04`, `P-08`, `F-05`):**
   - `ProxyControl/ViewModels/MainViewModel.cs:4295-4324`: при обычном `Exit` с ответом *«Нет — снять WFP-правила»* передавать `KeepWfpPolicy = keepWfp, FullCleanup = false` — не вызывать `_store.ClearAllState()` и не удалять профили/подписки/правила/группы/службу.
   - Сохранять `KeepWfpOnExit` и `AskWfpOnExit` в `AppConfig` / `settings.json` (`MainViewModel.cs:3987-3999`).
   - `ProxyControl/ViewModels/MainViewModel.cs:4269-4288`: `FullFirewallCleanupAsync` после подтверждения пользователя выполняет полный откат по `docs/spec.md:70` (остановка ядра/TUN, снятие WFP, восстановление WinINet, системного DNS и `hosts`, удаление службы `ProxyControl.Firewall.Service` через `Cleanup-All.ps1` или встроенный эквивалент).
   - `ProxyControl/App.xaml.cs:64-77`: не сбрасывать WinINet/DNS в `DispatcherUnhandledException`, если приложение продолжает работу (`args.Handled = true`) — сбрасывать только при фатальном завершении или явно останавливать защиту в UI.
2. **Честный `ApplyFirewallOnlyAsync` и полная компиляция WFP-плана (`R-04`, `R-09`, `R-10` модалка):**
   - `src/ProxyControl.Network.Service/PolicyCoordinator.cs:606-699`: `ApplyFirewallOnlyAsync` применяет только дельту firewall-правил/исключений поверх `_activePolicy`, не затирая отложенные изменения профилей/ядра/транспорта в `_draftPolicy` и не сбрасывая `_hasPendingRestart` / `_pendingRestartReasons`, если остались неприменённые изменения ядра.
   - `PolicyCoordinator.cs:996-1035, 1170-1181`: `CompileFirewallPlan` компилирует также `AppPolicyEntry.DefaultRoute`, `PolicyGroup.DefaultRoute` и рекурсивно раскрывает вложенные подгруппы (`ParentGroupId`); `CompileBlockOverlays(policy)` резолвит пути EXE через `ResolveRuleAppPath` и раскрывает `Group`-оверлеи.
   - `ProxyControl/ViewModels/MainViewModel.cs:3564`: `SaveFirewallOnlyRuleFromModalAsync` вызывает `ApplyFirewallOnlyAsync` для не-прокси правил (без перезапуска ядра).
3. **Починка `RulesNextViewModel` и настроек системных исключений (`R-01`, `R-08`):**
   - `ProxyControl/ViewModels/RulesNextViewModel.cs:92-96, 119-128, 298`: добавить `new JsonStringEnumConverter()` (или использовать `PolicyStore.JsonOptions`), обернуть async-команды в `try/catch` с логированием и обновлением `StatusMessage`.
   - `RulesNextViewModel.cs:157-169, 474-481`: сохранять `RuleApplicationMode` в `_currentDocument` при переключении `IsImmediateMode`; после `ApplyPendingChangesAsync` обновлять `FastRuleIndex` в `TcpProxyService` и `DnsProxyService`.
   - `ProxyControl/ViewModels/MainViewModel.cs:4014`: исправить JSON-ключ `"SystemExceptions"` → `"EnabledSystemExceptions"`.
4. **Синхронизация `RULES` UI, расписаний и пресетов (`R-05`):**
   - `ProxyControl/ViewModels/MainViewModel.cs:6530-6595`:
     - домены без префикса `*.` экспортировать как `DestinationMatchKind.ExactDomain` (а `*.` — как `WildcardDomain`);
     - использовать стабильный `TrafficRule.Id` в `RuleId` вместо позиционного индекса `idx`;
     - сохранять `Group`-правила и мигрированные правила из `baseDoc.Rules` (не ограничиваясь только `fw-*`/`monitor-*`/`essential-*`);
     - передавать поля расписания (`IsScheduleEnabled`, `ScheduleStart`, `ScheduleEnd`, `ScheduleDays`, `ExpiresAt`) в `PolicyRule`.
   - `MainViewModel.cs:6170-6195`: в `LoadPreset()` копировать `Id`, `Name`, `IsScheduleEnabled`, `ExpiresAt`, и при несовпадении `SelectedPreset.Mode != _config.CurrentMode` явно предупреждать в диалоге и переключать `CurrentMode` на режим пресета.
5. **Надёжность `HostsProtectionEngine` (`F-04`):**
   - `src/ProxyControl.Firewall.Service/HostsProtectionEngine.cs:25, 46-72, 128-142, 234-260`: сохранять `_policy` в `stateDirectory` (например, `hosts.policy.json`), загружать в конструкторе и вызывать `CheckAndEnforce()` в `StartMonitoring()`; подписаться на `_watcher.Error` с пересозданием watcher; добавить ограниченный ретрай `File.Replace` при `IOException` и проверку `FileAttributes.ReparsePoint`.

## Затрагиваемые файлы
- `src/ProxyControl.Network.Service/PolicyCoordinator.cs`
- `src/ProxyControl.Firewall.Service/HostsProtectionEngine.cs`
- `ProxyControl/ViewModels/MainViewModel.cs`, `RulesNextViewModel.cs`
- `ProxyControl/App.xaml.cs`
- `ProxyControl/Models/AppConfig.cs`
- `tests/ProxyControl.Tests/RulesNextViewModelTests.cs`, `CoordinatorAndListModeTests.cs`, `FirewallServiceRegressionTests.cs`, `UnifiedCoreRoutingTests.cs`

## Критерии приёмки
- [ ] Тесты подтверждают: `Exit` с `KeepWfpPolicy = false` сохраняет все профили/правила на диске; `ApplyFirewallOnlyAsync` не сбрасывает `PendingRestart` при наличии отложенных изменений ядра; `RulesNextViewModel.LoadAsync()` успешно десериализует JSON от `PolicyStore`; `HostsProtectionEngine` восстанавливает `Policy` после перезапуска и проверяет `hosts` на старте; `BuildPolicyDocumentFromUi` сохраняет `ExactDomain`, стабильные `RuleId`, `Group`-правила и расписание.
- [ ] `dotnet build ProxyControl.Next.sln -c Release` и затронутые тесты проходят без ошибок.
