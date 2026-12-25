# Notes — разведка репозитория ProxyControl NEXT (audit-remediation)

Актуальное состояние на момент разведки (HEAD `e938535` + незакоммиченные WIP-правки в рабочем дереве, версия `4.0.0.43`):

## Уже исправлено в WIP (требует фиксации и/или тестов)
- `src/ProxyControl.Firewall.Wfp/FilterCondition.cs` — `AppIdFilterCondition` fail-closed (`FileNotFoundException`) + `lower.Length * 2`.
- `src/ProxyControl.Firewall.Wfp/NetEventSubscription.cs` — проверка `nativeEvent.EventInfo != IntPtr.Zero`.
- `src/ProxyControl.Firewall.Wfp/SafeHandles.cs` — безусловный `DangerousRelease()` во всех 6 `ReleaseHandle()`.
- `src/ProxyControl.Firewall.Wfp/FilterSubscription.cs` — проверка `change != IntPtr.Zero` + `try/catch`.
- `src/ProxyControl.Firewall.Service/Program.cs` — `OnStop()` вызывает `StopAsync(cleanupWfpObjects: false)`.
- `src/ProxyControl.Firewall.Service/RealWfpEnforcer.cs` — атомарный `EnsureInitialized()`, `stagedOverlays`, `MaxSubstRecursionDepth = 8` + `visited`.
- `src/ProxyControl.Firewall.Service/WindowsFirewallRuleSync.cs` — lock `_sync`, реконсиляция `PCN-Inbound-Allow-*`, `FirewallNetworkZone.Lan` (`profile=private`), drain stdout/stderr, строгое квотирование `netsh.exe`.
- `src/ProxyControl.Firewall.Service/HostsProtectionEngine.cs` — повторный `IsReparsePoint` перед `File.Replace`/`File.Copy`.
- `src/ProxyControl.Contracts/WfpFilterPlanCompiler.cs` — убран спуфинг по имени файла для DNS-привилегий и пропуска SHA-256.
- `src/ProxyControl.Contracts/ExecutableHashHelper.cs` — `FileShare.Read` и прямое хэширование без кэша в `Verify`.
- `src/ProxyControl.Cores/SubscriptionFetcher.cs` — SSRF на `initialUri`, `SocketsHttpHandler.ConnectCallback`, подавление `X-Hwid` на `http://`.
- `src/ProxyControl.Network.Service/NetworkServiceHost.cs` — `TryResolveSafeMigrationPaths` для `migration.dryRun`/`migration.commit`.
- `src/ProxyControl.Network.Service/TrafficHistoryStore.cs` — `Channel<CompletedConnectionInfo>` + батчевый writer, `FlushPendingSync` + `WriteBatchLocked` под `_sync`.
- `src/ProxyControl.Network.Service/PolicyCoordinator.cs` — снимок `_activePolicy` в `EvaluateDomainAction`.
- `src/ProxyControl.Updater/SafeUpdateManager.cs` — единый `FileShare.Read` поток, zip-bomb лимиты, `HasValidAuthenticodeSignature`.
- `src/ProxyControl.Diagnostics/SecretSanitizer.cs` — расширенные протоколы, ключи и заголовки.
- `ProxyControl/Services/TcpProxyService.cs` — `BindAddress = IPAddress.Loopback`, SOCKS5 UDP bind `127.0.0.1` + проверка `controlClientIp`, HTTPS GeoIP (`ipwho.is`), таймауты TLS (10с) и `ReadHeaderAsync` (15с), отмена проигравшего направления в `BridgeStreams`, отключение UDP:53 fallback в DoH/TUN.
- `ProxyControl/Services/GithubUpdateService.cs` — HTTPS + GitHub host allowlist, обязательный SHA-256, `SafeUpdateManager`, PowerShell `-EncodedCommand` с backup/rollback.
- `ProxyControl/Services/SystemProxyHelper.cs` — `RunNetsh` через `ArgumentList`, `EnableSafetyNet` через числовые `InterfaceIndex`.
- `ProxyControl/Services/ProxyTlsValidator.cs` — строгий `errors == SslPolicyErrors.None`.
- `ProxyControl/Services/Socks5Client.cs` — UTF-8 и проверка длины в байтах `<= 255`.
- `ProxyControl/Services/TunService.cs` — строгие маршруты в `Normal`/`BlockAll` (`port [53,853]`, блок `::/0`, `detour: proxy-out`).
- `ProxyControl/Services/DnsProxyService.cs` — `IsHttp200StatusLine`, таймаут 5с, `responseLength >= 12`, проверка TXID, лимит `_dnsCache` (2048).
- `ProxyControl/Services/TrafficMonitorService.cs` — `IDisposable`.
- `ProxyControl/Services/SiteIconCacheService.cs` — лимит `_loads` (512), `Dispose()` для `_networkGate` и `_shutdown`.
- `ProxyControl/Helpers/IconHelper.cs` — лимиты `_iconCache` (512) и `_failedLookups` (1024).
- `ProxyControl/Services/LiveOsConnectionScanner.cs` — лимит `ProcessCache` (512).
- `ProxyControl/ViewModels/FirewallMonitorViewModel.cs` — лимит `_seenOsConnectionKeys` (4096).
- `ProxyControl/ViewModels/MainViewModel.cs` — лимит `_seenHostsHistoryKeys` (4096), `Dispose()` всех CTS и `_trafficMonitorService`.

## Реально оставшиеся пробелы (найдено разведкой)
1. `ProxyControl/Services/FirewallServiceInstaller.cs:163,170` — dead code: `fileExists ??= File.Exists;` перед `if (fileExists == null && File.Exists(serviceExePath))`, поэтому проверка `ReparsePoint` никогда не выполняется. Также нет проверки `ServiceController`/Authenticode и парсинг английских строк `sc.exe`.
2. `src/ProxyControl.Firewall.Service/FirewallRuleEngine.cs:24,408,447` — `_seenChildInstances` не имеет cap/TTL (при росте процессов растёт бесконечно).
3. `src/ProxyControl.Firewall.Service/FirewallRuleEngine.cs:416-442` — `OnProcessStarted` пересобирает весь WFP-план и вызывает `ApplyCompiledPlan` вместо инкрементального `AddFilters` в `RealWfpEnforcer`.
4. `src/ProxyControl.Firewall.Service/RealWfpEnforcer.cs:535-562` — `OnWfpNetEvent` вызывает `WfpPathAndEndpointHelper.NormalizeBlockedAppId` (с `File.Exists`/`FindFirstFileW`) синхронно на потоке BFE callback.
5. `ProxyControl/Services/DnsProxyService.cs:588` — `ListenLoopAsync` запускает `_ = HandleDnsQueryAsync(...)` без `SemaphoreSlim` лимита конкурентности.
6. `ProxyControl/Services/TrafficMonitorService.cs:32-33,113-138` — `_liveProcessStats` без cap/очистки.
7. `src/ProxyControl.Network.Service/NetworkServiceHost.cs:555-580` — нет проверки caller PID (`GetNamedPipeClientProcessId`) и нет `PipeOptions.FirstPipeInstance` для первого экземпляра pipe.
8. `src/ProxyControl.Cores/SingBoxConfigGenerator.cs:409` и `src/ProxyControl.Cores/XrayConfigGenerator.cs:405` — `detour: "direct"` / `https+local://` (закреплены существующими тестами `Ticket13b`, `Ticket15d`, `Ticket17c`).

## Коммиты после прошлой сборки (`bb9dd04`)
- `c81afcd` — `fix(updater): останавливать и перезапускать ProxyControl.Firewall.Service при обновлении (4.0.0.39)`
- `e938535` — `fix: фильтр очистки UI-событий и автосинхронизация входящих Allow-правил с Брандмауэром Windows (4.0.0.40)`
