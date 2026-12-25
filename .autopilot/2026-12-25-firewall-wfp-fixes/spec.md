# Спецификация: Исправление багов Firewall/WFP

## Задача
В ProxyControl NEXT правила с режимом `UntilSystemReboot` (например, `EpicWebHelper.exe`) молча отбрасываются при построении WFP-плана и блокируются `DefaultDeny`, режим `Minimal` работает как `Normal`, `FirewallPlanBuilder` не учитывает исключения `isSelfOrEssential` для SHA-256, `InheritToChildren` работает только по снимку в момент `ApplyPlan`, статусы SHA-256 и пропуски правил в WFP не видны в UI, нет кнопки «Проверить хэши», а в `Normal` + `ProxyOnly` неочевидно, что сторонний `Allow *` идёт только через локальный прокси.

## Решение
1. Правила `UntilSystemReboot` корректно считаются активными до следующей перезагрузки ПК во всех местах проверки расписания и пересечений правил.
2. Режим фаервола `Minimal` передаётся в компилятор WFP как `FirewallMode.Minimal` (без `DefaultDeny`).
3. Исключение `isSelfOrEssential` (`IsCoreBootstrapRule`, `auto-essential-*`, `ProxyControl.exe`) применяется одинаково и в `FirewallPlanBuilder`, и в `WfpFilterPlanCompiler`.
4. `InheritToChildren` автоматически отслеживает новые дочерние процессы в фоне (WMI `Win32_ProcessStartTrace` с fallback на лёгкий поллинг каждые 2.5с), только если в активном плане есть хотя бы одно правило с `InheritToChildren == true`, и автоматически добавляет наследуемые WFP-фильтры (если у дочернего процесса нет собственного явного правила). В UI у родительских правил отображается бейдж `↳ Дочерние`.
5. В колонке `SHA-256 / Статус` всегда виден статус-бейдж: зелёный `SHA-256 OK` (с полным хэшем в tooltip), красный `Хэш изменён` + кнопка `Принять новый хэш`, янтарный `Файл не найден`, предупреждение `Не применено в WFP` (с причиной в tooltip). Кнопка `Принять новый хэш` скрывается для `MissingFile`.
6. На панели инструментов активных правил есть кнопка «Проверить хэши», которая очищает кэш `ExecutableHashHelper`, перепроверяет все `App`-правила, обновляет бейджи и показывает сводное уведомление.
7. При пропуске любого пользовательского правила во время применения плана (`ExecutableHashMismatch`, `UserAppRuleSkippedInvalidPath`, `UserRuleDomainOnlySkippedInWfp`) диагностика возвращается в `PolicyStateEnvelopeDto` и автоматически показывается пользователю как уведомление/статус и бейдж в строке правила.
8. В режиме `Normal` + `ProxyOnly` для сторонних `Allow *` правил в таблице отображается явный бейдж `Только через локальный прокси` (без изменения текущей логики WFP).

## Истории

| # | Метка | История | Приёмка |
|---|-------|---------|---------|
| 1 | R01 | Как пользователь, я создаю правило `UntilSystemReboot`, и оно остаётся активным до перезагрузки ПК | `PolicyRuleSchedule.IsActiveAt` и `RulesOverlap` проверяют `ExpiresAtUtc >= currentBootTimeUtc - 30s`; unit-тесты проходят; `FirewallPlanBuilder.Build` не отбрасывает правило |
| 2 | R01.1 | …и при перезагрузке (когда `ExpiresAtUtc < currentBootTimeUtc - 30s` или `null`) правило считается истёкшим | `IsActiveAt` возвращает `false` для устаревшего времени загрузки и `null` |
| 3 | R01.2 | …и при проверке пересечений (`RulesOverlap`) `UntilSystemReboot` не воспринимается как уже истёкшее или имеющее горизонт в прошлом | `RulesOverlap` возвращает корректный результат для пары правил с `UntilSystemReboot` |
| 4 | R02 | Как пользователь, я включаю режим `Minimal`, и неизвестные приложения не блокируются `DefaultDeny` | `FirewallPlanBuilder.MapProtectionMode(Minimal)` возвращает `FirewallMode.Minimal`; регрессионный тест через `FirewallPlanBuilder.Build` проходит |
| 5 | R03 | Как пользователь, я не теряю системные/собственные правила (`IsCoreBootstrapRule`, `auto-essential-*`, `ProxyControl.exe`) из-за SHA-256 проверки в `FirewallPlanBuilder` | `FirewallPlanBuilder` применяет то же исключение `isSelfOrEssential`, что и `WfpFilterPlanCompiler`; регрессионный тест проходит |
| 6 | R04 | Как пользователь, я включаю `InheritToChildren` на правиле, и фоновый трекер запускается только когда такие правила есть | `FirewallRuleEngine` запускает `ChildProcessInheritanceTracker.TryStartProcessWatcher` (WMI `Win32_ProcessStartTrace` с fallback на таймер-поллинг 2.5с) только при наличии >=1 правила с `InheritToChildren == true` и останавливает при отсутствии или `Dispose()` |
| 7 | R04.1 | …и если WMI недоступен или выбрасывает исключение, трекер автоматически переключается на лёгкий поллинг без падения сервиса | fallback-поллинг стартует и логируется через `onDiagnosticLog` |
| 8 | R05 | …и когда дочерний процесс запускается после `ApplyPlan`, он автоматически получает WFP-фильтр родителя (если нет собственного явного правила) | обработчик нового процесса проверяет цепочку предков, пропускает процессы с явным правилом, добавляет унаследованный фильтр потокобезопасно |
| 9 | R06 | Как пользователь, я вижу бейдж `↳ Дочерние` на правилах с `InheritToChildren == true` | компактный бейдж отображается в строке правила в `FirewallMonitorView.xaml` |
| 10 | R07 | Как пользователь, я всегда вижу понятный статус в колонке `SHA-256 / Статус` | зелёный `SHA-256 OK` (tooltip с полным хэшем), красный `Хэш изменён` + кнопка `Принять новый хэш`, янтарный `Файл не найден` (без кнопки `Принять новый хэш`), предупреждение `Не применено в WFP` (tooltip с причиной) |
| 11 | R08 | Как пользователь, я нажимаю кнопку «Проверить хэши» на тулбаре и получаю актуальный статус всех App-правил | вызывается `ExecutableHashHelper.ClearCache()`, пересчитываются хэши всех `App`-правил, обновляются бейджи, выводится сводка «Проверено N правил: X ОК, Y изменён, Z не найден» |
| 12 | R09 | Как пользователь, я автоматически получаю уведомление, если при применении плана WFP пропустил правило | `PolicyStateEnvelopeDto` передаёт `FirewallDiagnostics`; `PolicyCoordinator` заполняет его из `fwResult.Diagnostics`; `FirewallMonitorViewModel` помечает строки `Не применено в WFP` и показывает уведомление/статус |
| 13 | R10 | Как пользователь, в режиме `Normal` + `ProxyOnly` я вижу бейдж `Только через локальный прокси` на сторонних `Allow *` правилах | компактный бейдж с поясняющим tooltip отображается в строке правила без изменения поведения WFP |
| 14 | R11 | Ограничения Out of Scope соблюдены | `ExternalIpv6Block`, `PCN Raw Socket Block`, `PCN loopback-core-block` не затронуты |
| 15 | R12 | Версионирование и сборки актуальны | `BuildNumber` в `Directory.Build.props` увеличен на `+1` после каждого тикета; `ProxyControl.csproj` (Release) и `ProxyControl.Firewall.Service.csproj` (net48) собраны чисто |

## Решения по реализации
- **Опциональный параметр `currentBootTimeUtc` в `PolicyRuleSchedule`**: сохраняет обратную совместимость всех существующих вызовов (`CorePolicyCompilationHelper`, `FirewallPlanBuilder`, `PolicyCoordinator`, `RuleEvaluationHelpers`), позволяя писать детерминированные unit-тесты. По умолчанию: `DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64)`. В `RulesOverlap` для `UntilSystemReboot` проверка истечения идёт через `currentBootTimeUtc.AddSeconds(-30)`, а `horizonEnd` считается `null` (активно до следующей перезагрузки).
- **TDD и Code Review**: перед исправлением R01, R02, R03 сначала пишутся падающие регрессионные тесты; перед сдачей выполняется финальное код-ревью по стандартам репозитория.
- **WMI `Win32_ProcessStartTrace` + polling fallback в `net48` сервисе**: добавляем `<Reference Include="System.Management" />` в `ProxyControl.Firewall.Service.csproj`; используем `ManagementEventWatcher` в `try/catch`, при любом сбое запускаем `System.Threading.Timer` на 2500 мс с Toolhelp32-снимком.
- **Обратная совместимость `PolicyStateEnvelopeDto`**: добавляем опциональное свойство `IReadOnlyList<WfpRuleDiagnostic>? FirewallDiagnostics = null` (используя существующий `WfpRuleDiagnostic` из `ProxyControl.Contracts`).
- **`ExecutableHashHelper.ClearCache()`**: потокобезопасный `HashCache.Clear()`.
- **UI**: в колонке `SHA-256 / Статус` основной бейдж хэша (`SHA-256 OK` / `Хэш изменён` / `Файл не найден`) отображается всегда, а бейдж `Не применено в WFP` — дополнительно рядом, если у правила есть диагностика пропуска (с причиной в tooltip). Уведомление о пропущенных правилах выводится в `LastActionStatus` и через существующий механизм уведомлений. Единый стиль тёмной темы `FirewallMonitorView.xaml`; ключи/fallback-строки локализации на русском.

## Границы и швы
См. `interfaces.md`.

## Вне рамок
| Требование | Почему не сейчас |
|---|---|
| R11 — `ExternalIpv6Block`, `PCN Raw Socket Block`, `PCN loopback-core-block` | Прямое указание пользователя: «IPv6 игнорируй», защитные блоки не трогать |
| Изменение WFP-поведения для `Normal` + `ProxyOnly` сторонних `Allow *` | По handoff требует подтверждения пользователя; в режиме `full` выбран безопасный UI-бейдж (R10) |

## Открытые места
Отсутствуют (всё закрыто через `ASSUMPTION` для R10).
