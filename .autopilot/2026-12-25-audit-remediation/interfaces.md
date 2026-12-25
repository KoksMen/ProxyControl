# Границы и правила проекта (`interfaces.md`)

## Правила проекта (перенесено из `carried.md` и `AGENTS.md`)
- Для правил Firewall без хэша при первом запуске автоматически запоминать текущий SHA-256.
- Рядом с невалидным правилом Firewall должна быть кнопка «Принять новый хэш».
- В `WhiteList` разблокированное в Firewall приложение ходит напрямую (`Direct`); в `BlackList` — через выбранный прокси; если в `BlackList` прокси не выбран — блокируется и правило помечается как проблемное.
- `ExternalIpv6Block`, `PCN Raw Socket Block`, `PCN loopback-core-block` не трогать.
- В режиме `Normal` + `ProxyOnly` показывать бейдж `Только через локальный прокси` без изменения WFP.
- Единый источник версии — `Directory.Build.props` (`BuildNumber` увеличивается на `+1` на каждом тикете).
- Не нарушать `КПП 1 → КПП 2`, fail-closed поведение, `REALITY insecure: false`, веса WFP (`WeightCoreLoopbackAllow` > `WeightBlockRule` > `WeightAllowRule`).
- `AGENTS.md` принадлежит пользователю (`memoryOwner: user`) — не изменять.

## Границы, решённые в спецификации
1. **`RealWfpEnforcer` (`src/ProxyControl.Firewall.Service/RealWfpEnforcer.cs`)**
   - Владеет: WFP-сессией, транзакциями, очередью обработки `NetEvent`.
   - Экспонирует:
     - `void ApplyCompiledPlan(WfpCompiledPlan compiled)`
     - `void ApplyCompiledOverlaysOnly(WfpCompiledPlan compiled)`
     - `void ApplyAdditionalFilters(IReadOnlyList<WfpFilterSpec> filters)` — инкрементальное добавление фильтров без удаления существующих.
   - Скрывает: фоновую очередь нормализации `AppId` (`NormalizeBlockedAppId`) вне BFE callback.
2. **`FirewallRuleEngine` (`src/ProxyControl.Firewall.Service/FirewallRuleEngine.cs`)**
   - Владеет: жизненным циклом правил, `_seenChildInstances` (cap `2048`), вызовом `RealWfpEnforcer`.
   - Экспонирует: существующий контракт `ApplyPlan`, `ApplyBlockOverlays`, `Cleanup`, `WfpModified`.
   - В `OnProcessStarted` компилирует только новые inherited-правила и передаёт их в `ApplyAdditionalFilters` (fallback не удаляет существующие фильтры при ошибке).
3. **`FirewallServiceInstaller` (`ProxyControl/Services/FirewallServiceInstaller.cs`)**
   - Владеет: проверкой пути бинарника службы и вызовом `IScRunner`.
   - Проверяет `ReparsePoint` для реального `serviceExePath` (без dead-code `fileExists == null`), не ломая mock-тесты с кастомным `fileExists`.
4. **`DnsProxyService` (`ProxyControl/Services/DnsProxyService.cs`)**
   - Владеет: UDP listener и ограничением параллельных обработок `_queryConcurrencyGate` (`SemaphoreSlim(128, 128)`).
5. **`TrafficMonitorService` (`ProxyControl/Services/TrafficMonitorService.cs`)**
   - Владеет: `_liveProcessStats` (cap `512` с вытеснением неактивных процессов) и `IDisposable`.
6. **`NetworkServiceHost` (`src/ProxyControl.Network.Service/NetworkServiceHost.cs`)**
   - Владеет: `CreateSecuredPipe` и helper-проверкой `TryGetNamedPipeClientProcessId` / логированием недопустимого вызывающего PID.

## Швы для тестов
- `tests/ProxyControl.Tests/AuditRemediationTests.cs` — проверки инвариантов и регрессий аудита (unit-уровень, без прав администратора/sandbox-блокеров).
- `src/ProxyControl.Firewall.Service/` — сборка `net48` Release (`dotnet build src/ProxyControl.Firewall.Service/ProxyControl.Firewall.Service.csproj -c Release --no-restore -m:1 --disable-build-servers`).
- `ProxyControl/ProxyControl.csproj` — сборка Release (`dotnet build ProxyControl/ProxyControl.csproj -c Release --no-restore -m:1 --disable-build-servers`).

## Построено тасками
- **T01:**
  - `RealWfpEnforcer.ApplyAdditionalFilters(IReadOnlyList<WfpFilterSpec> filters)`
  - `RealWfpEnforcer.MaxNetEventQueueCapacity = 2048`
  - `FirewallRuleEngine.MaxSeenChildInstances = 2048`
- **T02:**
  - `FirewallServiceInstaller.ValidateServiceBinaryPath(string path, out string? error) -> bool`
  - `NetworkServiceHost.TryGetClientProcessId(NamedPipeServerStream? pipe, out uint clientProcessId) -> bool`
  - `DnsProxyService : IDisposable` (`MaxConcurrentQueries = 128`, `DroppedQueriesOverLimit`)
  - `TrafficMonitorService` (`MaxLiveProcessEntries = 512`, `LiveProcessCount`)
- **F1:**
  - `NamedPipeIpcServer(..., Func<NamedPipeServerStream, bool>? clientValidator = null)`
