# 02 — `FirewallServiceInstaller` ReparsePoint fix, IPC caller PID check, `DnsProxyService` concurrency cap и `_liveProcessStats` cap

**Требования:** R04, R05, R06, R10, R11, R12, R13, R14, R14.1, R15, R16, R16.1, R17, R18, R19, R20, R20.1, R21, R22, R24, R25, R26, R27
**Зависит от:** 01
**Зона:** `ProxyControl/Services/FirewallServiceInstaller.cs` · `ProxyControl/Services/DnsProxyService.cs` · `ProxyControl/Services/TrafficMonitorService.cs` · `src/ProxyControl.Network.Service/NetworkServiceHost.cs` · `tests/ProxyControl.Tests/AuditRemediationTests.cs` · `Directory.Build.props`
**Волна:** 2
**Ревью:** нет
**Модель:** сильная

## Что должно заработать

1. В `FirewallServiceInstaller.EnsureRunningAsync` проверка `FileAttributes.ReparsePoint` реально выполняется (убран dead-code `fileExists == null`), и невалидный путь или reparse point возвращает явную ошибку без вызова `sc create` / `sc config`.
2. В `NetworkServiceHost` добавлена проверка `GetNamedPipeClientProcessId` через P/Invoke (вспомогательный метод проверки PID для подключённого `NamedPipeServerStream`), fail-closed при `pid <= 0` без падения IPC-сервера.
3. В `DnsProxyService.ListenLoopAsync` конкурентность обработки UDP DNS-запросов ограничена `SemaphoreSlim _queryConcurrencyGate = new(128, 128)` (неблокирующий `Wait(0)` — drop + debug-лог при перегрузке).
4. В `TrafficMonitorService.GetOrAddLiveProcess` словарь `_liveProcessStats` ограничен `MaxLiveProcessEntries = 512` с вытеснением неактивных процессов (`ActiveConnections == 0`).
5. Добавлены точечные unit-тесты в `AuditRemediationTests.cs`, подтверждающие все перечисленные защиты.

## Из брифа, дословно

> «проверка FirewallServiceInstaller»
> «аутентификация IPC и ACL»
> «таймауты и лимиты в TcpProxyService/DnsProxyService»
> «cap/TTL для неограниченных коллекций и кэшей»
> «для каждого изменения добавляй/обновляй точечные тесты, прогоняй сборку Release и полный набор тестов»

## Разделы спецификации

Истории 4–6, 10–22, 24–27.

## Критерии приёмки

- [ ] В `FirewallServiceInstaller.cs` убран dead-code `fileExists == null`; добавлен testable helper `ValidateServiceBinaryPath(string path, out string? error)`, который проверяет rooted-путь и запрещает `ReparsePoint` до вызова `sc create`/`sc config`.
- [ ] В `NetworkServiceHost.cs` добавлен P/Invoke `GetNamedPipeClientProcessId` и helper `TryGetClientProcessId`, fail-closed при `pid <= 0` без падения сервера.
- [ ] В `DnsProxyService.cs` добавлен `SemaphoreSlim _queryConcurrencyGate = new(128, 128)` с освобождением в `finally` и корректным `Dispose()` / защитой от `ObjectDisposedException`.
- [ ] В `TrafficMonitorService.cs` словарь `_liveProcessStats` ограничен `512` записями с вытеснением неактивных (`ActiveConnections == 0`).
- [ ] `BuildNumber` в `Directory.Build.props` увеличен на `+1`.
- [ ] Сборки `ProxyControl` (Release), `ProxyControl.Firewall.Service` (net48 Release) и `ProxyControl.Network.Service` (Release) — 0 ошибок; `AuditRemediationTests` — зелёные.
