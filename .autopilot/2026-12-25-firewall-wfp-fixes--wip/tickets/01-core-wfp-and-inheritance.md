# 01 — Исправление UntilSystemReboot, Minimal, SHA-256 исключений и фоновый InheritToChildren

**Требования:** R01, R02, R03, R04, R05, R12
**Зависит от:** —
**Зона:** `src/ProxyControl.Domain/` · `src/ProxyControl.Network.Service/` · `src/ProxyControl.Firewall.Service/` · `tests/ProxyControl.Tests/` · `Directory.Build.props`
**Волна:** 1
**Ревью:** да — фундамент
**Модель:** сильная

## Что должно заработать

Правила `UntilSystemReboot` остаются активными до перезагрузки ПК и попадают в WFP-план (`PolicyRuleSchedule.IsActiveAt` и `RulesOverlap`). Режим `Minimal` компилируется в `FirewallMode.Minimal` без `DefaultDeny`. `FirewallPlanBuilder` применяет то же исключение `isSelfOrEssential` (`IsCoreBootstrapRule`, `auto-essential-*`, `ProxyControl.exe`), что и `WfpFilterPlanCompiler`. В `ProxyControl.Firewall.Service` (`net48`) запускается реальный фоновый трекер дочерних процессов (WMI `Win32_ProcessStartTrace` с fallback на лёгкий поллинг раз в 2.5с) **только** когда в активном плане есть хотя бы одно правило с `InheritToChildren == true`, автоматически добавляя наследуемые WFP-фильтры новым дочерним процессам без собственного явного правила.

## Из брифа, дословно

> «Update `PolicyRuleSchedule.IsActiveAt` and `RulesOverlap` so when `rule.ExpirationMode == RuleExpirationMode.UntilSystemReboot`, expiration is checked against the current OS boot time (`DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64)`) with a 30-second tolerance (matching `MainViewModel.LoadSettings:9220`). Consider passing/supporting an optional boot time parameter for deterministic unit tests.»
> «Add `FirewallProtectionMode.Minimal => FirewallMode.Minimal,` to `MapProtectionMode`, and add a regression test going through `FirewallPlanBuilder.Build`.»
> «Apply the same `isSelfOrEssential` exemption in `FirewallPlanBuilder`.»
> «Implement a real lightweight background tracker attached to `FirewallRuleEngine` (active only when the active plan has at least one rule with `InheritToChildren == true`). Use WMI `Win32_ProcessStartTrace` with automatic fallback to lightweight polling (every ~2–3s) when WMI is unavailable. When a new child process matches an inheritable ancestor (and has no explicit rule of its own), automatically add its inherited WFP filter(s).»

## Разделы спецификации

Истории 1–8, 15. Границы §1, §2, §5 из `interfaces.md`.

## Критерии приёмки

- [ ] TDD: сначала написаны падающие регрессионные тесты для R01 (`UntilSystemReboot` в `PolicyRuleSchedule.IsActiveAt` и `RulesOverlap`), R02 (`FirewallPlanBuilder.Build` с `Minimal`), R03 (`isSelfOrEssential` в `FirewallPlanBuilder`), затем исправлен код
- [ ] `PolicyRuleSchedule.IsActiveAt` и `RulesOverlap` принимают опциональный `DateTimeOffset? currentBootTimeUtc = null`, для `UntilSystemReboot` проверяют `ExpiresAtUtc.HasValue && ExpiresAtUtc.Value >= bootTime.AddSeconds(-30)`, в `RulesOverlap` `horizonEnd` для `UntilSystemReboot` считается `null`
- [ ] `FirewallPlanBuilder.MapProtectionMode` возвращает `FirewallMode.Minimal` для `FirewallProtectionMode.Minimal`
- [ ] `FirewallPlanBuilder` применяет `isSelfOrEssential` (`IsCoreBootstrapRule`, `auto-essential-*`, `ProxyControl.exe`) так же, как `WfpFilterPlanCompiler`
- [ ] `ProxyControl.Firewall.Service.csproj` ссылается на `System.Management`; `ChildProcessInheritanceTracker.TryStartProcessWatcher` реализует WMI `Win32_ProcessStartTrace` с fallback на `System.Threading.Timer` (2500 мс, Toolhelp32-снимок) и возвращает `IDisposable`
- [ ] `FirewallRuleEngine` запускает watcher только при >=1 правиле с `InheritToChildren == true`, останавливает при 0 и в `Dispose()`, и автоматически добавляет унаследованный WFP-фильтр для новых дочерних процессов без собственного явного правила (потокобезопасно, с дедупликацией)
- [ ] Не затронуты `ExternalIpv6Block`, `PCN Raw Socket Block`, `PCN loopback-core-block`
- [ ] `BuildNumber` в `Directory.Build.props` увеличен на `+1` (до `36`)
- [ ] Сборка `ProxyControl.Firewall.Service.csproj` (`net48`) и `ProxyControl.csproj` (`Release`) проходит без ошибок
