# 10c: Строгий fail-closed в TcpProxyService / DnsProxyService и устранение утечек ресурсов

**What to build:** Закрыть обходы `Default Deny` и скрытый `Direct` fallback в `TcpProxyService` (ветки SOCKS5, WebRTC и legacy) и `DnsProxyService`, а также устранить утечки сокетов, OS-хэндлов `Process`, слотов `_connectionLimiter` и гонки `ObjectDisposedException` по итогам аудита (`docs/audit-report-09.md`).

**Blocked by:** None (can start immediately)

**Parallelizable with:** `10a`, `10b` (кроме `ClassifyNetworkZone`), `10d`, `10e`, `10f`.

**Audit findings covered:** `P-03`, `P-05`, `P-07`, `P-09`.

**Status:** ready-for-agent

## Согласованные требования

1. **SOCKS5 и WebRTC fail-closed в `TcpProxyService` (`P-03`):**
   - `ProxyControl/Services/TcpProxyService.cs:751-756, 1133-1144, 2020-2055`: пробросить реальный `pid` из `HandleClientAsync` в `HandleSocks5ServerAsync` → `HandleSocks5Connect` / `HandleSocks5UdpAssociate` → `ResolveActionWithReason`.
   - В `HandleSocks5Connect` (`:2023-2053`) не подменять неизвестный процесс (`pid <= 0` / `""` / `"Unknown"`) на `"System/TUN"` при активном `Normal`/`BlockAll` режиме — должен срабатывать `UnknownPidFailClosed`.
   - Перенести проверку `_coordinator` и `UnknownPidFailClosed` (`:1161-1180`) **выше** ветки WebRTC STUN/TURN (`:1147-1154`), чтобы заблокированные или неизвестные приложения не могли уходить в прокси через STUN/TURN.
   - В `HandleSocks5UdpAssociate` (`:2217-2225, 2285-2327`): если `"*"` даёт `RuleAction.Block` — отвечать отказом `0x02` (не `0x00`); если для конкретного пакета решение `RuleAction.Proxy`, а `proxyUdpClient == null` — отбрасывать пакет (fail-closed), а не отправлять напрямую в `directUdpClients`.
2. **Legacy-ветка `TcpProxyService` без `Direct` fallback (`P-09`):**
   - `ProxyControl/Services/TcpProxyService.cs:1269-1270, 1349-1361`: при отсутствии/отключении целевого прокси в `BlackList` или явном прокси-правиле возвращать `RuleAction.Block` (fail-closed) вместо `RuleAction.Direct`.
3. **Fail-closed в `DnsProxyService` (`P-05`):**
   - `ProxyControl/Services/DnsProxyService.cs:427-460`: при `decision.Action == RuleAction.Proxy` и отказе `TunnelDnsOverProxy` не делать прямой DoH и не вызывать `ForwardDnsDirectly` — возвращать `SERVFAIL` или отбрасывать запрос.
   - `:905-910, 929-937`: в `ResolveDnsAction` при отсутствующем/отключённом `ProxyId` возвращать `(RuleAction.Block, null)` вместо `Direct` / fallback.
4. **Устранение утечек сокетов, хэндлов и семафоров (`P-07`):**
   - `TcpProxyService.cs:2333-2342`: в `HandleSocks5UdpAssociate` создать linked `CancellationTokenSource` и отменять его при закрытии TCP control stream (`read == 0`), чтобы `udpLoopTask` завершался и освобождал `localUdp`, upstream-сокеты и `_connectionLimiter`.
   - `TcpProxyService.cs:565-584`: в `AcceptClientsLoop` освобождать `_connectionLimiter` в `catch`, если `AcceptTcpClientAsync()` выбросил исключение после `WaitAsync`.
   - `TcpProxyService.cs:989` и `ProcessMonitorService.cs:38`: оборачивать `Process.GetProcessById(pid)` в `using`.
   - `TcpProxyService.cs:664-667, 691-694`: освобождать `retryClient` при ошибке ретрая.
   - `DnsProxyService.cs:248-255, 267, 625-704`: передавать `_cts.Token` в `Task.Delay(30s)`, освобождать `_cts` в `Stop()`, и синхронизировать освобождение `Socks5UdpSession.Lock` (убрать гонку `ObjectDisposedException`).
   - `TcpProxyService.cs:246` и `DnsProxyService.cs:257-261`: логировать ошибки бинда портов через `AppLoggerService` вместо пустого `catch` / `Debug.WriteLine`.

## Затрагиваемые файлы
- `ProxyControl/Services/TcpProxyService.cs`
- `ProxyControl/Services/DnsProxyService.cs`
- `ProxyControl/Services/ProcessMonitorService.cs`
- `tests/ProxyControl.Tests/RealTrafficProxyTests.cs`, `RealProductionFeaturesTests.cs`, `DefaultDenyEnforcementTests.cs`

## Критерии приёмки
- [ ] Новые тесты проверяют: SOCKS5 с неизвестным PID блокируется в `Normal` режиме; WebRTC STUN/TURN не обходит `Default Deny`; SOCKS5 UDP Associate не делает `Direct` fallback при отсутствии UDP relay; `DnsProxyService` не уходит в `Direct` при отказе прокси; завершение TCP control stream в SOCKS5 UDP Associate корректно завершает UDP-цикл без зависания.
- [ ] `dotnet build ProxyControl.Next.sln -c Release` и все прокси/DNS тесты проходят без ошибок.
