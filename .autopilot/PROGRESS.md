<!-- autopilot:progress -->
# ProxyControl NEXT — что осталось

Последняя сборка: `.autopilot/2026-12-25-audit-remediation/` — исправлены CRITICAL, основные HIGH, Performance/Memory, часть Priority 4, инкрементальный child-process add в WFP (`T01` `acbd7f7`), `ValidateServiceBinaryPath`/PID IPC/лимиты `DnsProxyService` и `TrafficMonitorService` (`T02` `f7ecd4a`), подключение `TryGetClientProcessId` и быстрая остановка воркера `RealWfpEnforcer` (`F1` `8102d2c`), а также закрытие расхождений G4 (`F2` `36221df`: ручные редиректы + Authenticode в `GithubUpdateService`, хэш-проверка в `WindowsFirewallRuleSync`, idle timeout 5м в `BridgeStreams`, `_siteIconConcurrency.Dispose()` в `MainViewModel.Cleanup()`, тесты). Версия `4.0.0.47`, `AuditRemediationTests` — 34/34.

## Договорились — не пересматривать

- Для правил Firewall без хэша при первом запуске автоматически запоминать текущий SHA-256 (прошлый прогон).
- Рядом с невалидным правилом Firewall должна быть кнопка «Принять новый хэш» (прошлый прогон).
- В `WhiteList` разблокированное в Firewall приложение ходит напрямую (`Direct`); в `BlackList` — через выбранный прокси; если в `BlackList` прокси не выбран — блокируется и правило помечается как проблемное (прошлый прогон).
- `ExternalIpv6Block`, `PCN Raw Socket Block`, `PCN loopback-core-block` не трогать.
- В режиме `Normal` + `ProxyOnly` показывать бейдж `Только через локальный прокси` без изменения WFP.

## Не доделано

- `R07` — `FirewallPlanBuilder.cs`: проверка пути/хэша вместо имени файла (в `WfpFilterPlanCompiler.cs` спуфинг уже убран).
- `R12` — `SingBoxConfigGenerator` / `XrayConfigGenerator` (`detour: "direct"` / `https+local://` для `ActiveEngine` DoH — закреплено контрактными тестами `Ticket13b`, `Ticket15d`, `Ticket17c`; требует opt-in решения); сужение портов `53/853` в `WfpFilterPlanCompiler.cs`.
- `R14` — `NamedPipeIpcServer.CreateDefaultPipe` без `PipeSecurity` (`ProxyControl.Contracts` таргетит `netstandard2.0`; боевой `NetworkServiceHost.CreateSecuredPipe` уже с `PipeSecurity`); проверка PID/SID сервера клиентом.
- `R16` — `FirewallServiceInstaller.cs`: проверка ACL/Authenticode и отказ от парсинга локализованного `sc.exe` (требует Win32 SCM-обёртки).
- `R17` — `ExecutableHashHelper.cs`: ключ кэша всё ещё использует `LastWriteTimeUtc` (компромисс скорости; при `Verify` хэш читается заново через `FileShare.Read`).
- Незакоммиченные WIP-правки из ранних шагов сессии в рабочем дереве (не входили в зоны `T01`/`T02`/`F1`/`F2`): `IconHelper.cs`, `UpdateModels.cs`, `ProxyControl.csproj`, `LiveOsConnectionScanner.cs`, `ProxyTlsValidator.cs`, `SiteIconCacheService.cs`, `Socks5Client.cs`, `SystemProxyHelper.cs`, `TunService.cs`, `FirewallMonitorViewModel.cs`, `ExecutableHashHelper.cs`, `WfpFilterPlanCompiler.cs`, `SubscriptionFetcher.cs`, `SecretSanitizer.cs`, `PolicyCoordinator.cs`, `TrafficHistoryStore.cs`, `SafeUpdateManager.cs`.

## Известные баги

- `FirewallRuleEngine.cs:429` — `OnProcessStarted` перекомпилирует `emptyPlan` ради `baseline.Filters.Count`.
- `TrafficMonitorService.cs:157` — у `ProcessTrafficData` нет `ActiveConnections`; вытеснение при лимите 512 идёт по нулевой скорости.
- `DnsProxyService.cs:1708` — при `>= 2048` записях без просроченных кэш сбрасывается целиком.
- `AuditRemediationTests.cs` — часть тестов на `net48` `Firewall.Service` и `GithubUpdateService`/`MainViewModel` проверяет исходный код из-за ограничений `net10` vs `net48` и WPF.
- `dotnet test` в песочнице блокируется на loopback / NamedPipe ACL — полный прогон 664+ тестов нужно запускать вне sandbox с правами администратора.
- Из прошлого прогона: `PendingCapture` считается вместе с `Mismatch` в «Проверить хэши»; `ExecutableHashHelper.cs` при >2048 записях сбрасывает кэш целиком.

## Правки без автопилота

<!-- дата — что — почему; пишет обычная сессия, следующая сборка разбирает -->
