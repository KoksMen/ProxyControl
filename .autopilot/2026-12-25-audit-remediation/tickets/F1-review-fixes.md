# F1 — Подключение проверки caller PID в `NetworkServiceHost` и быстрая остановка воркера `RealWfpEnforcer`

**Требования:** R14, R14.1, R23, R23.1, R25, R26
**Зависит от:** —
**Зона:** `src/ProxyControl.Network.Service/NetworkServiceHost.cs` · `src/ProxyControl.Firewall.Service/RealWfpEnforcer.cs` · `src/ProxyControl.Contracts/NamedPipeIpc.cs` · `tests/ProxyControl.Tests/AuditRemediationTests.cs` · `Directory.Build.props`
**Волна:** 3
**Ревью:** да — ремонт ветки
**Модель:** сильная

## Что должно заработать

Закрыты оба `FIX NOW` замечания общего код-ревью ветки:
1. `NetworkServiceHost` реально вызывает `TryGetClientProcessId` на каждом подключении клиента (через `CreateSecuredPipe`/передачу подключённого `NamedPipeServerStream` или опциональный hook в `NamedPipeIpcServer`), с fail-closed отказом/диагностическим логом при `pid <= 0` или ошибке `GetNamedPipeClientProcessId` без падения сервера.
2. `RealWfpEnforcer.ProcessNetEventQueueLoop` проверяет `_netEventWorkerStopping` **до** выборки/обработки следующего элемента очереди, чтобы `Dispose()` завершал воркер немедленно и корректно освобождал `_netEventSignal`.

## Из брифа, дословно

> «аутентификация IPC и ACL»
> «После каждого тикета/правки увеличивай BuildNumber в ProxyControl/Directory.Build.props на +1»

## Разделы спецификации

Истории 14, 14.1, 23, 23.1, 25, 26.

## Критерии приёмки

- [ ] `NamedPipeIpcServer` поддерживает опциональную проверку подключённого `NamedPipeServerStream` (например `Func<NamedPipeServerStream, bool>? clientValidator`), и `NetworkServiceHost` передаёт туда проверку на базе `TryGetClientProcessId` (fail-closed при `false` / `pid <= 0` + лог).
- [ ] `RealWfpEnforcer.ProcessNetEventQueueLoop` проверяет `_netEventWorkerStopping` **перед** обработкой каждого элемента из `_netEventQueue`.
- [ ] `BuildNumber` в `Directory.Build.props` увеличен на `+1` (`45 → 46`).
- [ ] Сборки `ProxyControl.Network.Service` (Release) и `ProxyControl.Firewall.Service` (net48 Release) — 0 ошибок; `AuditRemediationTests` — зелёные.
