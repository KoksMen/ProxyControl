# Из прошлой сборки (`2026-12-25-audit-remediation`)

## Договорились — не пересматривать
- Для правил Firewall без хэша при первом запуске автоматически запоминать текущий SHA-256.
- Рядом с невалидным правилом Firewall должна быть кнопка «Принять новый хэш».
- В `WhiteList` разблокированное в Firewall приложение ходит напрямую (`Direct`); в `BlackList` — через выбранный прокси; если в `BlackList` прокси не выбран — блокируется и правило помечается как проблемное.
- `ExternalIpv6Block`, `PCN Raw Socket Block`, `PCN loopback-core-block` не трогать.
- В режиме `Normal` + `ProxyOnly` показывать бейдж `Только через локальный прокси` без изменения WFP.

## Не доделано (в эту сборку не берётся)
- `R07` — `FirewallPlanBuilder.cs`: проверка пути/хэша вместо имени файла.
- `R12` — `SingBoxConfigGenerator` / `XrayConfigGenerator` (`detour: "direct"` / `https+local://` для `ActiveEngine` DoH).
- `R14` — `NamedPipeIpcServer.CreateDefaultPipe` без `PipeSecurity`.
- `R16` — `FirewallServiceInstaller.cs`: проверка ACL/Authenticode и отказ от парсинга `sc.exe`.
- `R17` — `ExecutableHashHelper.cs`: ключ кэша с `LastWriteTimeUtc`.

## Известные баги (в эту сборку не берётся)
- `FirewallRuleEngine.cs:429` — `OnProcessStarted` перекомпилирует `emptyPlan` ради `baseline.Filters.Count`.
- `TrafficMonitorService.cs:157` — вытеснение при лимите 512 идёт по нулевой скорости.
- `DnsProxyService.cs:1708` — при `>= 2048` записях без просроченных кэш сбрасывается целиком.
- `dotnet test` в песочнице блокируется на loopback / NamedPipe ACL.

## Изменено после сборки
- `c7ac98f` — fix(perf): вернуть кэшированный ComputeSha256Safe в VerifyFileHash (4.0.0.50)
- `cdce72b` — fix(wfp): разрешать канонический путь из DnsAllowedAppPaths в isSelfOrEssential (4.0.0.49)
- `47cb604` — fix(firewall): убрать повторный netsh show rule и перехэширование в WindowsFirewallRuleSync (4.0.0.48)
- `a4aa127` — fix(audit): фикс CRITICAL/HIGH/Perf правок из раннего прохода (4.0.0.47)
