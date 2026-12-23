# Границы, правила проекта и швы тестирования

## Правила проекта
- Версионирование: единый источник — `Directory.Build.props` (`VersionPrefix=4.0.0`, `BuildNumber`). После каждого таска увеличивать `BuildNumber` на `+1`.
- Не ломать архитектуру КПП 1 → КПП 2 (`docs/spec-checkpoint-separation-kpp1-kpp2.md`).
- Не ослаблять `UnknownPidFailClosed` в режиме `Normal`.
- Все новые поля DTO/моделей должны быть опциональными (обратная совместимость JSON/IPC).

## Границы, решённые в спецификации

### 1. `ExecutableHashHelper` (`src/ProxyControl.Contracts/ExecutableHashHelper.cs`)
- **Владеет:** безопасным вычислением и сравнением SHA-256 исполняемых файлов (совместимо с `net48` и `net8.0`), кэшированием по метаданным файла `(path, length, lastWriteTimeUtcTicks)`.
- **Экспортирует:**
  - `enum FirewallRuleHashStatus { NotApplicable, Valid, Mismatch, MissingFile, PendingCapture }`
  - `static string? ComputeSha256Safe(string? filePath)`
  - `static string? NormalizeSha256(string? hash)`
  - `static bool HashesEqual(string? expectedHash, string? actualHash)`
  - `static FirewallRuleHashStatus VerifyFileHash(string? filePath, string? expectedHash, out string? actualHash)`
- **Скрывает:** ретраи открытия занятых файлов, потоковый `SHA256`, внутренний потокобезопасный кэш.

### 2. Расширение моделей правил для SHA-256
- `SavedFirewallRule` (`ProxyControl/Models/SaveData.cs`): `public string? ExpectedFileHashSha256 { get; set; }`
- `PolicyRule` (`src/ProxyControl.Domain/PolicyModels.cs`): `string? ExpectedFileHashSha256 = null`
- `FirewallRuleEntryDto` (`src/ProxyControl.Contracts/RealOperationsDtos.cs`): `public string? ExpectedFileHashSha256 { get; set; }`
- `ActiveRuleItem` (`ProxyControl/ViewModels/FirewallMonitorViewModel.cs`): свойства `ExpectedFileHashSha256`, `ActualFileHashSha256`, `HashStatus` (`FirewallRuleHashStatus`), `IsHashInvalid`, `HashStatusText`, `IsProblematicRule`, `ProblematicReasonText`.

### 3. `ProxyEvaluator` & `UiPolicySynchronizer` & `TcpProxyService` (R01, G02)
- **Владеет:** корректным маршрутизационным решением КПП 2 по выбранному списку.
- **Контракт:**
  - `WhiteList`: отсутствие явного правила → `RouteAction.Direct` (не требует включённого прокси-профиля; `TcpProxyService` обслуживает `Direct` без активного порта ядра).
  - `BlackList` + включённый `DefaultProxyProfileId` → `RouteAction.Proxy(defaultProxyId)`.
  - `BlackList` без валидного `DefaultProxyProfileId` → `RouteAction.Block` (`ReasonCode = "MissingOrDisabledProxyProfile"`). `UiPolicySynchronizer` не подменяет `AllowOutgoing` жёстким `GlobalDefaultRoute = Block`.

### 4. `FirewallEvaluator` & `WfpFilterPlanCompiler` (R02, R03)
- **Владеет:** fail-closed проверкой SHA-256 для правил `Allow` с непустым `ExpectedFileHashSha256`.
- **Контракт:**
  - Для `Allow` / `LanOnly` правил с заданным `ExpectedFileHashSha256`, если `VerifyFileHash` вернул `Mismatch` или `MissingFile`, фильтр WFP **не создаётся**, а `FirewallEvaluator` возвращает `Block` (`ReasonCode = "ExecutableHashMismatch"`).
  - Для `Block` правил хэш не подавляет блокировку.
  - `WfpFilterPlanCompiler` поддерживает необязательный делегат/провайдер проверки хэша (по умолчанию `ExecutableHashHelper.VerifyFileHash`) для тестируемости без реального диска.

### 5. `CoreProcessManager` / `NetworkServiceHost` / `PolicyCoordinator` (R06)
- **Владеет:** буферизацией разобранных строк соединений `sing-box` и `Xray` и передачей их в UI.
- **Экспортирует:**
  - `CoreConnectionLogDto` (`src/ProxyControl.Contracts/RealOperationsDtos.cs`): `TimestampUtc`, `CoreName`, `Protocol`, `DestinationHost`, `DestinationPort`, `Action`, `RawLine`.
  - IPC-команда `NetworkGetCoreConnectionLogs` (в `IpcCommands` / `NetworkServiceHost`).
  - `INetworkCoordinator.GetRecentCoreConnectionLogsAsync(...)` / `PolicyCoordinator.GetRecentCoreConnectionLogs(...)`.

## Швы тестирования
1. **Policy & Core seam:** `PolicyEvaluator` (`FirewallEvaluator` + `ProxyEvaluator`), `WfpFilterPlanCompiler`, `CorePolicyCompilationHelper`.
2. **Executable hash seam:** `ExecutableHashHelper`, `FirewallRuleEngine` / `WfpFilterPlanCompiler` с временными файлами.
3. **Core log parsing & IPC seam:** парсер строк `sing-box`/`Xray`, кольцевой буфер `CoreProcessManager`.
4. **UI ViewModel seam:** `FirewallMonitorViewModel` (невалидный хэш, кнопка «Принять новый хэш», пометка проблемного `BlackList`-правила), `MainViewModel` (батчинг/пропуск пустых тиков).

## Что построили готовые таски
- **T01 (`01-policy-and-hash-core`)**:
  - `FirewallRuleHashStatus` (`NotApplicable`, `Valid`, `Mismatch`, `MissingFile`, `PendingCapture`)
  - `ExecutableHashHelper.ComputeSha256Safe`, `NormalizeSha256`, `HashesEqual`, `VerifyFileHash`
  - `SavedFirewallRule.ExpectedFileHashSha256`, `PolicyRule.ExpectedFileHashSha256`, `FirewallRuleEntryDto.ExpectedFileHashSha256`
  - `FirewallEvaluator(policy, timeProvider?, hashVerifier?)`
  - `WfpFilterPlanCompiler.Compile(plan, overlays?, fileExists?, hashVerifier?)`
- **T02 (`02-core-udp-wfp-logs`)**:
  - `CoreConnectionLogDto`, `CoreConnectionLogsRequestDto`
  - `IpcCommands.NetworkGetCoreConnectionLogs`
  - `INetworkCoordinator.GetRecentCoreConnectionLogsAsync(long, DateTimeOffset?, CancellationToken)`
  - `PolicyCoordinator.GetRecentCoreConnectionLogs(long, DateTimeOffset?)`
  - `CoreProcessManager.TryParseConnectionLogLine` / `RecordCoreOutputLine` / `GetRecentConnectionLogs`
  - `Engine.SubscribeNetEvent(NetEventCallback, Action<Exception>?)`
- **T03 (`03-ui-hash-badges-and-speed`)**:
  - `UiPolicySynchronizer.EnsureMissingFirewallRuleHashes`
  - `ActiveRuleItem` hash/problematic properties (`HashStatus`, `IsHashInvalid`, `HashStatusText`, `IsProblematicRule`, `ProblematicReasonText`, `ExpectedFileHashSha256`, `ActualFileHashSha256`)
  - `IFirewallMonitorRuleApplier.AcceptNewHashAsync`
  - `CoordinatorFirewallMonitorRuleApplier.BuildActiveRuleItems`
  - `FirewallMonitorViewModel.AcceptNewHashCommand`
