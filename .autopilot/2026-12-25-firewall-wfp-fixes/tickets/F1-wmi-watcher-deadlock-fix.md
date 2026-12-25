# F1 — Устранение deadlock при остановке WMI watcher в FirewallRuleEngine

**Требования:** R04, R05, R12
**Зависит от:** —
**Зона:** `src/ProxyControl.Firewall.Service/FirewallRuleEngine.cs` · `Directory.Build.props`
**Волна:** 3
**Ревью:** да — ремонт ветки
**Модель:** сильная

## Что должно заработать

При остановке/перезапуске фонового WMI-трекера (`UpdateProcessWatcherLocked`, `ClearAll`, `Dispose`, `ApplyPlan`) `ManagementEventWatcher.Stop()` / `Dispose()` вызывается **вне** `lock (_sync)`, исключая классический deadlock, когда WMI `EventArrived` одновременно пытается войти в `OnProcessStarted` и захватить `_sync`.

## Из брифа, дословно

> «Implement a real lightweight background tracker attached to `FirewallRuleEngine` (active only when the active plan has at least one rule with `InheritToChildren == true`). Use WMI `Win32_ProcessStartTrace` with automatic fallback to lightweight polling (every ~2–3s) when WMI is unavailable.»

## Критерии приёмки

- [ ] `StopProcessWatcher` / отсоединение `_processWatcher` забирает ссылку на старый `IDisposable` в локальную переменную под `_sync` (и обнуляет `_processWatcher = null`), а вызывает `watcher.Dispose()` **строго вне** `lock (_sync)` во всех точках (`ApplyPlan`, `ClearAll`, `Dispose`, остановка при 0 правилах с `InheritToChildren == true`)
- [ ] Создание и старт нового watcher'а также не удерживает `_sync` во время вызова `ManagementEventWatcher.Start()` (или безопасно проверяет поколение/токены отмены при гонке `ApplyPlan`/`Dispose`)
- [ ] `BuildNumber` в `Directory.Build.props` увеличен на `+1` (до `38`)
- [ ] `dotnet build src/ProxyControl.Firewall.Service/ProxyControl.Firewall.Service.csproj -c Release --no-restore -m:1 --disable-build-servers` проходит без ошибок
