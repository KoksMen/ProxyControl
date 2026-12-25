# Спецификация: Исправление проблем аудита ProxyControl NEXT

## Задача
В кодовой базе ProxyControl NEXT выявлены критические и высокие уязвимости безопасности, ошибки корректности WFP/брандмауэра, потенциальные утечки DNS/IPv6 и проблемы производительности/памяти. Необходимо последовательно закрыть все оставшиеся пробелы из handoff-аудита и покрыть изменения тестами, не нарушив ни один существующий инвариант (`КПП 1 → КПП 2`, fail-closed, `REALITY insecure: false`, веса WFP).

## Решение
После завершения сборки:
- Все CRITICAL-баги закрыты и зафиксированы.
- Устранены оставшиеся пробелы HIGH (`FirewallServiceInstaller` dead-code `ReparsePoint` check + безопасная проверка пути, `GetNamedPipeClientProcessId` caller check в `NetworkServiceHost`, инкрементальное добавление фильтров дочерних процессов в `FirewallRuleEngine`/`RealWfpEnforcer` без пересборки всего плана, асинхронная очередь для `NormalizeBlockedAppId` вне BFE callback).
- Закрыты оставшиеся проблемы Performance/Memory (`SemaphoreSlim` лимит конкурентности в `DnsProxyService`, cap на `_seenChildInstances` в `FirewallRuleEngine`, cap на `_liveProcessStats` в `TrafficMonitorService`).
- Все изменения покрыты целевыми unit-тестами, версия поднята в `Directory.Build.props`, Release-сборки всех 3 компонентов зелёные.

## Истории

| # | Метка | История | Приёмка |
|---|-------|---------|---------|
| 1 | R01 | `AppIdFilterCondition` fail-closed при отсутствующем файле и не-kernel пути | `FileNotFoundException` вместо raw DOS-пути (WIP + тест) |
| 2 | R02 | `OnStop()` не удаляет `PERSISTENT`/`BOOTTIME` WFP-фильтры | `StopAsync(cleanupWfpObjects: false)` в `Program.cs` |
| 3 | R03 | Атомарная инициализация `_engine` в `RealWfpEnforcer.EnsureInitialized()` | локальный `Engine`, присвоение только после успеха |
| 4 | R04 | `TcpProxyService` и SOCKS5 UDP биндятся на `127.0.0.1` с проверкой IP клиента | `BindAddress == Loopback`, проверка `controlClientIp` |
| 5 | R05 | `GithubUpdateService` через `SafeUpdateManager` без `.bat` инъекций | HTTPS+GitHub allowlist, SHA-256, PowerShell backup/rollback |
| 6 | R06 | `SystemProxyHelper` без инъекций команд в `RunOnce`/`netsh` | `ArgumentList` + числовые `InterfaceIndex` |
| 7 | R07 | Запрет спуфинга привилегий/хэша по имени файла | `WfpFilterPlanCompiler` доверяет только `IsCoreBootstrapRule` |
| 8 | R08 | Надёжный `WindowsFirewallRuleSync` | `_sync`, реконсиляция `PCN-Inbound-Allow-*`, `profile=private` для LAN, drain stdout/stderr |
| 9 | R09 | Крэш-баги WFP: `EventInfo != IntPtr.Zero` перед `PtrToStructure` (`NetEventSubscription`), `lower.Length * 2` (`AppIdFilterCondition`), `MaxSubstRecursionDepth = 8` + `visited` set (`RealWfpEnforcer.TryConvertToKernelDevicePath`), staged `_overlayFilters` только после `tx.Commit()` | все 4 исправления в WFP-слое |
| 10 | R10 | Строгая TLS hostname validation | `ProxyTlsValidator.Validate` требует `SslPolicyErrors.None` |
| 11 | R11 | SSRF на `initialUri` + `ConnectCallback` | `SubscriptionFetcher` блокирует приватные/loopback IP до запроса и при connect |
| 12 | R12 | Защита от DNS/IPv6 утечек | `TunService` (`53/853`, `::/0` block, `proxy-out`), `TcpProxyService` (отключён UDP:53 fallback в DoH/TUN) |
| 13 | R13 | GeoIP по HTTPS | `https://ipwho.is/{encodedIp}` с `IPAddress.TryParse` |
| 14 | R14 | Проверка вызывающего процесса IPC в `NetworkServiceHost` | `GetNamedPipeClientProcessId` для подключённого pipe: отказ/лог если `pid <= 0` или не удалось открыть/прочитать идентификацию; `TokenImpersonationLevel.Identification` в клиенте; `CreateSecuredPipe` ACL (`LocalSystem`, `BuiltinAdministrators`, `current.User`) |
| 14.1 | R14.1 | `Failure`: при ошибке `GetNamedPipeClientProcessId` или отказе в получении PID | fail-closed лог/отказ без падения IPC-сервера |
| 15 | R15 | Allowlist путей в `migration.dryRun` / `migration.commit` | `TryResolveSafeMigrationPaths` в `NetworkServiceHost` |
| 16 | R16 | Исправить dead-code `ReparsePoint` check и проверки в `FirewallServiceInstaller` | `ReparsePoint` выполняется всегда для реального пути (не только при `fileExists == null`); проверка `Authenticode`/корректного пути и безопасное чтение состояния службы |
| 16.1 | R16.1 | `Wrong input` / `Failure`: невалидный путь или reparse point | возвращается явная строка ошибки без вызова `sc create` / `sc config` |
| 17 | R17 | Защита от TOCTOU в `ExecutableHashHelper`/`HostsProtectionEngine`/`SafeUpdateManager` | `FileShare.Read`, повторный `IsReparsePoint`, единый locked stream |
| 18 | R18 | UTF-8 и проверка длины в байтах в `Socks5Client` | `Encoding.UTF8.GetBytes` + `<= 255` |
| 19 | R19 | Батчевая запись `TrafficHistoryStore` без глобального `ClearAllPools()` | `Channel<T>` + `WriteBatchLocked` под `_sync` |
| 20 | R20 | Таймауты и лимит конкурентности в `TcpProxyService`/`DnsProxyService` | TLS `AuthenticateAsClientAsync` 10с, `ReadHeaderAsync` 15с, `BridgeStreams` отмена проигравшего направления + drain 2с, `PerformDnsTransaction` 5с + `responseLength >= 12` + TXID check, `SemaphoreSlim(128, 128)` в `DnsProxyService.ListenLoopAsync` |
| 20.1 | R20.1 | `Growth`: при шторме UDP-запросов к `DnsProxyService` | запросы сверх лимита не плодят неограниченное число задач |
| 21 | R21 | Ограничение коллекций и кэшей | `_dnsCache` (2048 + TTL), `_iconCache` (512), `_failedLookups` (1024 + TTL), `_loads` (512), `ProcessCache` (512 + TTL 30с), `_seenOsConnectionKeys` (4096), `_seenHostsHistoryKeys` (4096), `_seenChildInstances` (2048), `_liveProcessStats` (512 с вытеснением неактивных) |
| 22 | R22 | `IDisposable` и очистка CTS | `TrafficMonitorService`, `MainViewModel.Cleanup()`, `SiteIconCacheService` |
| 23 | R23 | Инкрементальное добавление фильтров дочерних процессов и разгрузка BFE callback (`A01 → R23`) | `RealWfpEnforcer.ApplyAdditionalFilters(IReadOnlyList<WfpFilterSpec> filters)` для новых `InheritToChildren`-фильтров без полного `DeleteNextFiltersOnlyLocked`; вынос `NormalizeBlockedAppId` из `OnWfpNetEvent` в bounded `Channel<RawWfpNetEvent>` (2048, `DropOldest`, закрывается в `Dispose()`) |
| 23.1 | R23.1 | `Failure`: ошибка инкрементального добавления | логирование предупреждения и откат только новой транзакции без потери уже активных фильтров |
| 24 | R24 | Сохранение всех инвариантов `What Must NOT Be Broken` | fail-closed (`PolicyStore`, `CorePolicyCompilationHelper`, `DnsProxyService`, `TcpProxyService`), `REALITY insecure: false`, `CoreProcessManager` (`ArgumentList`, JobObject, `SecretSanitizer`), `IpcFraming` (`<= 1 MiB`), `PipeSecurity`, параметризованный SQLite, Zip Slip, веса WFP (`7M > 6M > 5M`), `КПП 1 → КПП 2` |
| 25 | R25 | Синхронный `BuildNumber +1` в `Directory.Build.props` | обновляется на каждом тикете |
| 26 | R26 | Целевые тесты, Release-сборка всех 3 компонентов и полный прогон `ProxyControl.Tests` | `AuditRemediationTests` + новые тесты на каждый тикет, Release build 0 ошибок |
| 27 | R27 | Короткий отчёт по формату `ProxyControl/AGENTS.md` | 6 пунктов, реальные результаты проверок |

## Решения по реализации
- `FirewallServiceInstaller.cs`: исправляем условие `ReparsePoint` (выполняется при `File.Exists(serviceExePath)` до/независимо от делегата `fileExists`, когда используется реальная ФС) и добавляем `TryVerifyServiceBinary(serviceExePath, ...)` без ломки существующих DI-тестов с фейковым `fileExists`.
- `FirewallRuleEngine.cs` + `RealWfpEnforcer.cs`: добавляем метод `ApplyAdditionalFilters(IReadOnlyList<WfpFilterSpec> filters)` (в одной WFP-транзакции без `DeleteNextFiltersOnlyLocked()`), который вызывается из `OnProcessStarted` только для новых inherited-правил; `_seenChildInstances` ограничивается `MaxSeenChildInstances = 2048`.
- `RealWfpEnforcer.cs` (`OnWfpNetEvent`): сохраняем сырой event в bounded `Channel<RawWfpNetEvent>` (2048, `DropOldest`, single reader, завершается в `Dispose()`) и обрабатываем `NormalizeBlockedAppId` на фоновом потоке, чтобы BFE callback не выполнял `File.Exists`/`FindFirstFileW`.
- `DnsProxyService.cs`: ограничиваем конкурентные `HandleDnsQueryAsync` через `SemaphoreSlim _queryConcurrencyGate = new(128, 128)` (неблокирующий `Wait(0)` — при перегрузке drop + счётчик/debug-лог, чтобы не заблокировать `ListenLoopAsync`).
- `TrafficMonitorService.cs`: в `GetOrAddLiveProcess` ограничиваем `_liveProcessStats` до `MaxLiveProcessEntries = 512` с вытеснением неактивных процессов (с `ActiveConnections == 0` и не входящих в топ трафика).
- `NetworkServiceHost.cs`: добавляем P/Invoke `GetNamedPipeClientProcessId` для проверки PID вызывающего процесса в `HandleRequestAsync` / при подключении pipe (через `NamedPipeServerStream.SafePipeHandle` в helper-делегате/обёртке, совместимо с `net10.0-windows`).

## Границы и швы
См. `interfaces.md`.

## Вне рамок
| Требование | Почему не сейчас |
|---|---|
| Изменение `detour: "direct"` / `https+local://` в `SingBoxConfigGenerator` и `XrayConfigGenerator` (часть R12) | Явно закреплено существующими контрактными тестами (`Ticket13b`, `Ticket15d`, `Ticket17c`); требует отдельного продуктового решения (opt-in режим) |
| `PipeSecurity` внутри `NamedPipeIpcServer.CreateDefaultPipe` (часть R14) | `ProxyControl.Contracts` таргетит `netstandard2.0`; боевой `NetworkServiceHost.CreateSecuredPipe` уже применяет `PipeSecurity` |
| Полный отказ от `sc.exe` в `FirewallServiceInstaller` (часть R16) | Требует отдельной Win32 SCM-обёртки (`OpenSCManager`/`CreateService`); текущие DI-тесты завязаны на `IScRunner` |
| Проверка хэша для прокси-правил (`carried.md`) | Вне рамок |
| Автосинхронизация / обратный импорт `FireWall → Proxy` (`carried.md`) | Вне рамок |
| Изменение WFP для `Normal` + `ProxyOnly` сторонних `Allow *` (`carried.md`) | Требует согласования с пользователем |

## Открытые места
Отсутствуют (`placeholder` не требуется).
