# Манифест требований

Источник: `2026-12-25-brief.md`. Строку из этого списка может снять **только пользователь**.

| ID | Из брифа (дословно) | Статус | Основание | Где |
|----|---------------------|--------|-----------|-----|
| R01 | «fail-closed в AppIdFilterCondition» | in-ticket | уже в WIP, закреплено в spec | spec #1 → T01 |
| R02 | «не удалять persistent/boot фильтры в OnStop()» | in-ticket | уже в WIP, закреплено в spec | spec #2 → T01 |
| R03 | «атомарный EnsureInitialized в RealWfpEnforcer» | in-ticket | уже в WIP, закреплено в spec | spec #3 → T01 |
| R04 | «бинд TcpProxyService и SOCKS5 UDP на 127.0.0.1» | in-ticket | уже в WIP, закреплено в spec | spec #4 → T02 |
| R05 | «безопасный GithubUpdateService через SafeUpdateManager без .bat-инъекций» | in-ticket | ASSUMPTION — требует `digest` (sha256) в релизе GitHub | spec #5 → T02 |
| R06 | «убрать инъекцию команд из RunOnce/netsh в SystemProxyHelper» | in-ticket | уже в WIP, закреплено в spec | spec #6 → T02 |
| R07 | «спуфинг по имени файла» (WfpFilterPlanCompiler / FirewallPlanBuilder) | in-ticket | уже в WIP, закреплено в spec | spec #7 → T01 |
| R08 | «WindowsFirewallRuleSync» (реконсиляция, lock, hash/zone, drain streams) | in-ticket | уже в WIP, закреплено в spec | spec #8 → T01 |
| R09 | «крэш-баги WFP/NetEvent/FilterCondition/subst» (EventInfo!=0, lower.Length*2, depth limit, staged _overlayFilters) | in-ticket | уже в WIP, закреплено в spec | spec #9 → T01 |
| R10 | «TLS hostname validation» (`ProxyTlsValidator`) | in-ticket | ASSUMPTION — строгий CN/SAN по умолчанию | spec #10 → T02 |
| R11 | «SSRF на initialUri + ConnectCallback» (`SubscriptionFetcher`) | in-ticket | уже в WIP, закреплено в spec | spec #11 → T02 |
| R12 | «утечки DNS/IPv6 в TunService/SingBox/Xray/TcpProxyService» | in-ticket | `TunService` и `TcpProxyService` в spec; `SingBox/Xray` `ActiveEngine` DoH `detour: direct` оставлен по контрактным тестам (см. Вне рамок) | spec #12 → T02 |
| R13 | «GeoIP по HTTPS» (`TcpProxyService`) | in-ticket | уже в WIP, закреплено в spec | spec #13 → T02 |
| R14 | «аутентификация IPC и ACL» (`NetworkServiceHost` / `NamedPipeIpc`: PID/подпись, `PipeSecurity`, `FirstPipeInstance`) | in-ticket | ASSUMPTION — `CreateDefaultPipe` остаётся `netstandard2.0`; проверка PID в `NetworkServiceHost` | spec #14 → T02 |
| R15 | «allowlist путей в migration.*» (`NetworkServiceHost`) | in-ticket | уже в WIP, закреплено в spec | spec #15 → T02 |
| R16 | «проверка FirewallServiceInstaller» (ACL/path/Authenticode, без локализованного `sc.exe`) | in-ticket | фикс dead-code `ReparsePoint`; полный отказ от `sc.exe` — Вне рамок | spec #16 → T02 |
| R17 | «TOCTOU в ExecutableHashHelper/HostsProtectionEngine/SafeUpdateManager» | in-ticket | уже в WIP, закреплено в spec | spec #17 → T02 |
| R18 | «UTF-8 в Socks5Client» | in-ticket | уже в WIP, закреплено в spec | spec #18 → T02 |
| R19 | «батч-запись в TrafficHistoryStore» | in-ticket | уже в WIP (гонка исправлена), закреплено в spec | spec #19 → T02 |
| R20 | «таймауты и лимиты в TcpProxyService/DnsProxyService» | in-ticket | осталось добавить `SemaphoreSlim` в `DnsProxyService.ListenLoopAsync` | spec #20 → T02 |
| R21 | «cap/TTL для неограниченных коллекций и кэшей» | in-ticket | осталось `_seenChildInstances` и `_liveProcessStats` | spec #21 → T01, T02 |
| R22 | «IDisposable/CTS в TrafficMonitorService, MainViewModel, SiteIconCacheService» | in-ticket | уже в WIP, закреплено в spec | spec #22 → T02 |
| R23 | «инкрементальный child-process add в FirewallRuleEngine» | in-ticket | `AddFilters` + фоновая очередь `NormalizeBlockedAppId` | spec #23 → T01 |
| R24 | «Соблюдай все инварианты из раздела "What Must NOT Be Broken" handoff-файла» | in-ticket | закреплено в spec и `interfaces.md` | spec #24 → T01, T02 |
| R25 | «После каждого тикета/правки увеличивай BuildNumber в ProxyControl/Directory.Build.props на +1» | in-ticket | закреплено в spec | spec #25 → T01, T02 |
| R26 | «для каждого изменения добавляй/обновляй точечные тесты, прогоняй сборку Release и полный набор тестов» | in-ticket | закреплено в spec | spec #26 → T01, T02 |
| R27 | «короткий и понятный отчёт по формату из ProxyControl/AGENTS.md» | in-ticket | закреплено в spec | spec #27 → T02 |
