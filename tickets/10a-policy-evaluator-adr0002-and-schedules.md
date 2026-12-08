# 10a: Исправления PolicyEvaluator (ADR 0002, ActiveCore, Unpin и расписания правил)

**What to build:** Исправить логические ошибки в `PolicyEvaluator` и модели `PolicyRule` по итогам аудита (`docs/audit-report-09.md`): восстановить строгий 10-уровневый приоритет `ADR 0002` (включая `BlockOverlay`, изоляцию глобальных конфликтов и `Exact > Wildcard`), добавить отслеживание смены `ActiveCore`, считать откреплённые серверы подписок конфликтом `Conflict (Block)`, нормализовать имена `.exe` в индексе приложений и поддержать расписания/таймеры `PolicyRule` на лету.

**Blocked by:** None (can start immediately)

**Parallelizable with:** `10b`, `10c`, `10f` (и бэкенд-часть `10e` вне `PolicyEvaluator.cs`).

**Audit findings covered:** `R-02`, `R-03`, `R-06`, `R-07`, `P-02`, часть `S-01` (в `PolicyEvaluator`), модель/оценка расписаний для `R-05`.

**Status:** ready-for-agent

## Согласованные требования

1. **Приоритет `BlockOverlay` по `ADR 0002` (`R-02`):**
   - `src/ProxyControl.Policy/PolicyEvaluator.cs:58-75`: не применять глобальный `BlockOverlay` раньше уровней 2–3 (`App + exact/wildcard`).
   - App-scoped `BlockOverlay` применять на уровне приложения (до уровней 2/3/5), Global `BlockOverlay` — на уровне 4 (после уровней 2–3, до уровня 5 `App default`).
2. **Изоляция глобальных конфликтов и дедупликация (`R-03`):**
   - `src/ProxyControl.Policy/PolicyEvaluator.cs:104-113, 711-748, 753, 799-817`: конфликт глобального правила (`ScopeKind = Global`, `*`) не должен блокировать на уровне 1 приложения с валидными правилами уровней 2–7; на уровне 1 остаются конфликты иерархии (`MultiplePoliticalParents`) и конфликты затронутой области.
   - В `DetectConflicts` (`:753`) заменить `ToDictionary(...)` на безопасную дедупликацию через `GroupBy` (как в конструкторе `:28`).
   - Добавить в `DetectConflicts` проверку отсутствующих/отключённых/откреплённых профилей для `App.DefaultRoute` и `Group.DefaultRoute` (не только `policy.Rules`).
3. **`Exact > Wildcard/CIDR > Any` на уровнях 6 и 8 (`R-06`):**
   - `src/ProxyControl.Policy/PolicyEvaluator.cs:181-197, 222-236`: внутри уровня 6 (`Group dest`) и уровня 8 (`Global Direct/Proxy dest`) проверять сначала `ExactDomain`/`ExactIp`, затем `WildcardDomain`/`Cidr`, затем `Any` (устранить ложные `AmbiguousSameLevelRules`).
4. **Нормализация имён приложений в `_appsById` (`R-07`):**
   - `src/ProxyControl.Policy/PolicyEvaluator.cs:46-53`: добавить fallback-индекс по нормализованному имени (`StripExeSuffix(Path.GetFileName(...))`), чтобы `"C:\...\chrome.exe"`, `"chrome.exe"` и `"chrome"` находили `AppPolicyEntry` одинаково.
5. **Отслеживание смены `ActiveCore` (`P-02`):**
   - `src/ProxyControl.Policy/PolicyEvaluator.cs:308-431`: в `ClassifyChanges(active, proposed)` добавить сравнение `active.ActiveCore != proposed.ActiveCore` → добавлять причину в `pendingReasons` (`RequiresTunnelRestart = true`).
6. **`Unpin` сервера подписки → `Conflict (Block)` (`S-01`):**
   - `src/ProxyControl.Policy/PolicyEvaluator.cs:499-515, 799-818`: профиль подписки (`!string.IsNullOrEmpty(profile.SubscriptionId) && !profile.IsPinned`) считать недоступным в `DetectConflicts` и `FinalizeDecision` → `RouteAction.Block` (`ConflictBlock`).
7. **Расписания и временные правила в `PolicyRule` (`R-05`):**
   - В `src/ProxyControl.Domain/PolicyModels.cs` добавить опциональные поля расписания в `PolicyRule` (`IsScheduleEnabled`, `ScheduleStart`, `ScheduleEnd`, `ScheduleDays`, `ExpiresAtUtc`) с обратной совместимостью JSON (значения по умолчанию `false` / `null`).
   - В `PolicyEvaluator` игнорировать правила, у которых истёк `ExpiresAtUtc` или текущее локальное время не попадает в активное расписание (поддержать передачу `DateTimeOffset? now` / `TimeProvider` для детерминированных тестов).

## Затрагиваемые файлы
- `src/ProxyControl.Domain/PolicyModels.cs`
- `src/ProxyControl.Policy/PolicyEvaluator.cs`
- `tests/ProxyControl.Tests/PolicyAndDiagnosticsTests.cs` (и/или новый тестовый файл для регрессий `10a`)

## Критерии приёмки
- [ ] Регрессионные unit-тесты покрывают все 7 пунктов (приоритет `BlockOverlay`, изоляция глобального конфликта, дубликаты `ProfileId`, `Exact > Wildcard` на L6/L8, нормализация `.exe`, `ActiveCore` diff, `Unpin` → `Conflict (Block)`, активное/неактивное расписание и истёкший `ExpiresAtUtc`).
- [ ] `dotnet build ProxyControl.Next.sln -c Release` проходит с `0` ошибок.
- [ ] Все тесты в `PolicyAndDiagnosticsTests`, `CoordinatorAndListModeTests`, `AuditRegressionTests` зелёные.
