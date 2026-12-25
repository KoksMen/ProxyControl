# Границы и правила проекта

## Правила проекта (из `carried.md` и `AGENTS.md`)
- Для правил Firewall без хэша при первом запуске автоматически запоминать текущий SHA-256 (R02).
- Рядом с невалидным правилом Firewall должна быть кнопка «Принять новый хэш» (G01).
- В `WhiteList` разблокированное в Firewall приложение ходит напрямую (`Direct`); в `BlackList` — через выбранный прокси; если в `BlackList` прокси не выбран — блокируется и правило помечается как проблемное (R01, G02).
- Единый источник версии — `Directory.Build.props` (`VersionPrefix` = `4.0.0`, `BuildNumber`). После каждого тикета увеличивать `BuildNumber` на `+1`.
- Не трогать `ExternalIpv6Block`, `PCN Raw Socket Block`, `PCN loopback-core-block`.
- Секреты, `Profiles`, токены, `.pfx` не читать и не выводить.

## Границы, решённые в спецификации

### 1. `ProxyControl.Domain.PolicyRuleSchedule`
- **Владеет:** проверкой активности правил по времени/расписанию и проверкой пересечений.
- **Экспортирует:**
  - `IsActiveAt(PolicyRule rule, DateTimeOffset now, DateTimeOffset? currentBootTimeUtc = null)`
  - `RulesOverlap(PolicyRule a, PolicyRule b, DateTimeOffset now, DateTimeOffset? currentBootTimeUtc = null)`
- **Скрывает:** расчёт `currentBootTimeUtc = DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64)` и допуск `-30` секунд для `RuleExpirationMode.UntilSystemReboot`.
- **Шов для тестов:** передача `currentBootTimeUtc`.
- *(Реализовано в T01)* `PolicyRuleSchedule.IsActiveAt(PolicyRule rule, DateTimeOffset now, DateTimeOffset? currentBootTimeUtc = null)`
- *(Реализовано в T01)* `PolicyRuleSchedule.RulesOverlap(PolicyRule a, PolicyRule b, DateTimeOffset now, DateTimeOffset? currentBootTimeUtc = null)`

### 2. `ProxyControl.Network.Service.FirewallPlanBuilder`
- **Владеет:** преобразованием `EffectivePolicy` в `FirewallPlanDto`.
- **Экспортирует:**
  - `Build(...)` (существующая сигнатура)
  - `internal static FirewallMode MapProtectionMode(FirewallProtectionMode mode)` (добавить `Minimal => FirewallMode.Minimal`)
- **Правило `isSelfOrEssential`:** совпадает с `WfpFilterPlanCompiler`: `isEssentialRule` / `IsCoreBootstrapRule`, `RuleId.StartsWith("auto-essential-", StringComparison.OrdinalIgnoreCase)`, или имя файла == `"ProxyControl.exe"`.
- **Шов для тестов:** `FirewallPlanBuilder.Build` и `MapProtectionMode`.

### 3. `ProxyControl.Contracts.ExecutableHashHelper`
- **Владеет:** вычислением и кэшированием SHA-256 исполняемых файлов.
- **Экспортирует:** `public static void ClearCache()` (очищает `HashCache`). *(Реализовано в T02)*

### 4. `ProxyControl.Contracts.RealOperationsDtos` & `PolicyCoordinator`
- **Владеет:** передачей диагностик пропуска WFP-правил из `Firewall.Service` в UI.
- **Экспортирует:** опциональное поле `IReadOnlyList<WfpRuleDiagnostic>? FirewallDiagnostics = null` в `PolicyStateEnvelopeDto` (используем существующий `WfpRuleDiagnostic` из `WfpFilterPlanCompiler.cs`).
- `PolicyCoordinator.ApplyPlanAsync` и `ApplyFirewallOnlyAsync` передают `fwResult.Diagnostics` в возвращаемый `PolicyStateEnvelopeDto`.

### 5. `ProxyControl.Firewall.Service.ChildProcessInheritanceTracker` & `FirewallRuleEngine`
- **Владеет:** фоновым отслеживанием запуска новых дочерних процессов (`InheritToChildren`) и автоматическим добавлением унаследованных WFP-фильтров.
- **Экспортирует:**
  - `ChildProcessInheritanceTracker.TryStartProcessWatcher(Action<int, int> onProcessStarted, Action<string>? onDiagnosticLog = null)` returning `IDisposable?` (реальный WMI `Win32_ProcessStartTrace` с fallback на timer-поллинг 2.5с).
  - `FirewallRuleEngine` управляет жизненным циклом watcher'а (запуск только при >=1 `InheritToChildren == true`, остановка при 0 или `Dispose()`).
- **Скрывает:** детали WMI, дедупликацию PID/creation time, fallback-таймер и потокобезопасное обновление фильтров.
- *(Реализовано в T01)* `ChildProcessInheritanceTracker.ResolveInheritedRulesForProcess(int targetPid, IEnumerable<FirewallRuleEntryDto>? explicitRules, out string normalizedChildPath, out long childCreationTimeFileTimeUtc, Func<IReadOnlyDictionary<int, ProcessSnapshotEntry>>? snapshotProvider = null)`
- *(Реализовано в T01)* `ChildProcessInheritanceTracker.TryStartProcessWatcher(Action<int, int> onProcessStarted, Action<string>? onDiagnosticLog = null) -> IDisposable?`

### 6. `ProxyControl` UI (`FirewallMonitorViewModel` + `FirewallMonitorView.xaml`)
- **Владеет:** отображением статусов SHA-256, `Не применено в WFP`, `↳ Дочерние`, `Только через локальный прокси`, кнопкой «Проверить хэши» и уведомлением о пропущенных правилах.
- **Экспортирует:** `VerifyAllHashesCommand`, свойства на `ActiveRuleItem` для всех бейджей и tooltip'ов.
- *(Реализовано в T02)* `PolicyStateEnvelopeDto.FirewallDiagnostics (IReadOnlyList<WfpRuleDiagnostic>?)`; `FirewallMonitorViewModel.VerifyAllHashesCommand`, `ApplyFirewallDiagnostics(IReadOnlyList<WfpRuleDiagnostic>?)`, `NotificationRequested`; `ActiveRuleItem.{HasHashBadge, CanAcceptNewHash, IsSkippedInWfp, WfpSkipReason, WfpSkipBadgeText, InheritChildrenBadgeText, InheritChildrenTooltipText, IsProxyOnlyLocalBadgeVisible, ProxyOnlyLocalBadgeText, ProxyOnlyLocalTooltipText, WithWfpSkip}`.

## Проверенные команды (из корня `ProxyControl`)
- **Сборка Release:** `dotnet build ProxyControl/ProxyControl.csproj -c Release --no-restore -m:1 --disable-build-servers`
- **Сборка net48 сервиса:** `dotnet build src/ProxyControl.Firewall.Service/ProxyControl.Firewall.Service.csproj -c Release --no-restore -m:1 --disable-build-servers`
- **Точечный тест:** `dotnet test tests/ProxyControl.Tests/ProxyControl.Tests.csproj --no-restore -c Debug -m:1 --disable-build-servers --filter "<Filter>"`
- **Примечание:** в sandbox `testhost.exe` может таймаутиться на loopback (`127.0.0.1`); если так — прогонять с `BypassSandbox` не нужно без необходимости, просто зафиксировать факт в отчёте (но сборка Release/Debug/net48 должна быть зелёной!).
