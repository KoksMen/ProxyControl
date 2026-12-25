# Манифест требований

Источник: `2026-12-25-brief.md`. Строку из этого списка может снять **только пользователь**.

| ID | Из брифа (дословно) | Статус | Основание | Где |
|----|---------------------|--------|-----------|-----|
| R01 | «fail-closed в AppIdFilterCondition» | done | уже в WIP, закреплено в spec | spec #1 → T01 → acbd7f7 |
| R02 | «не удалять persistent/boot фильтры в OnStop()» | done | уже в WIP, закреплено в spec | spec #2 → T01 → acbd7f7 |
| R03 | «атомарный EnsureInitialized в RealWfpEnforcer» | done | уже в WIP, закреплено в spec | spec #3 → T01 → acbd7f7 |
| R04 | «бинд TcpProxyService и SOCKS5 UDP на 127.0.0.1» | done | уже в WIP, закреплено в spec | spec #4 → T02 → f7ecd4a |
| R05 | «безопасный GithubUpdateService через SafeUpdateManager без .bat-инъекций» | done | ASSUMPTION — требует `digest` (sha256) в релизе GitHub | spec #5 → T02 → f7ecd4a |
| R06 | «убрать инъекцию команд из RunOnce/netsh в SystemProxyHelper» | done | уже в WIP, закреплено в spec | spec #6 → T02 → f7ecd4a |
| R07 | «спуфинг по имени файла» (WfpFilterPlanCompiler / FirewallPlanBuilder) | done | уже в WIP, закреплено в spec | spec #7 → T01 → acbd7f7 |
| R08 | «WindowsFirewallRuleSync» (реконсиляция, lock, hash/zone, drain streams) | done | уже в WIP, закреплено в spec | spec #8 → T01 → acbd7f7 |
| R09 | «крэш-баги WFP/NetEvent/FilterCondition/subst» (EventInfo!=0, lower.Length*2, depth limit, staged _overlayFilters) | done | уже в WIP, закреплено в spec | spec #9 → T01 → acbd7f7 |
| R10 | «TLS hostname validation» (`ProxyTlsValidator`) | done | ASSUMPTION — строгий CN/SAN по умолчанию | spec #10 → T02 → f7ecd4a |
| R11 | «SSRF на initialUri + ConnectCallback» (`SubscriptionFetcher`) | done | уже в WIP, закреплено в spec | spec #11 → T02 → f7ecd4a |
| R12 | «утечки DNS/IPv6 в TunService/SingBox/Xray/TcpProxyService» | done | `TunService` и `TcpProxyService` в spec; `SingBox/Xray` `ActiveEngine` DoH `detour: direct` оставлен по контрактным тестам (см. Вне рамок) | spec #12 → T02 → f7ecd4a |
| R13 | «GeoIP по HTTPS» (`TcpProxyService`) | done | уже в WIP, закреплено в spec | spec #13 → T02 → f7ecd4a |
| R14 | «аутентификация IPC и ACL» (`NetworkServiceHost` / `NamedPipeIpc`: PID/подпись, `PipeSecurity`, `FirstPipeInstance`) | done | ASSUMPTION — `CreateDefaultPipe` остаётся `netstandard2.0`; проверка PID в `NetworkServiceHost` | spec #14 → T02 → f7ecd4a |
| R15 | «allowlist путей в migration.*» (`NetworkServiceHost`) | done | уже в WIP, закреплено в spec | spec #15 → T02 → f7ecd4a |
| R16 | «проверка FirewallServiceInstaller» (ACL/path/Authenticode, без локализованного `sc.exe`) | done | фикс dead-code `ReparsePoint`; полный отказ от `sc.exe` — Вне рамок | spec #16 → T02 → f7ecd4a |
| R17 | «TOCTOU в ExecutableHashHelper/HostsProtectionEngine/SafeUpdateManager» | done | уже в WIP, закреплено в spec | spec #17 → T02 → f7ecd4a |
| R18 | «UTF-8 в Socks5Client» | done | уже в WIP, закреплено в spec | spec #18 → T02 → f7ecd4a |
| R19 | «батч-запись в TrafficHistoryStore» | done | уже в WIP (гонка исправлена), закреплено в spec | spec #19 → T02 → f7ecd4a |
| R20 | «таймауты и лимиты в TcpProxyService/DnsProxyService» | done | осталось добавить `SemaphoreSlim` в `DnsProxyService.ListenLoopAsync` | spec #20 → T02 → f7ecd4a |
| R21 | «cap/TTL для неограниченных коллекций и кэшей» | done | осталось `_seenChildInstances` и `_liveProcessStats` | spec #21 → T01, T02 → f7ecd4a |
| R22 | «IDisposable/CTS в TrafficMonitorService, MainViewModel, SiteIconCacheService» | done | уже в WIP, закреплено в spec | spec #22 → T02 → f7ecd4a |
| R23 | «инкрементальный child-process add в FirewallRuleEngine» | done | `AddFilters` + фоновая очередь `NormalizeBlockedAppId` | spec #23 → T01 → acbd7f7 |
| R24 | «Соблюдай все инварианты из раздела "What Must NOT Be Broken" handoff-файла» | done | закреплено в spec и `interfaces.md` | spec #24 → T01, T02 → f7ecd4a |
| R25 | «После каждого тикета/правки увеличивай BuildNumber в ProxyControl/Directory.Build.props на +1» | done | закреплено в spec | spec #25 → T01, T02 → f7ecd4a |
| R26 | «для каждого изменения добавляй/обновляй точечные тесты, прогоняй сборку Release и полный набор тестов» | done | закреплено в spec | spec #26 → T01, T02 → f7ecd4a |
| R27 | «короткий и понятный отчёт по формату из ProxyControl/AGENTS.md» | done | закреплено в spec | spec #27 → T02 → f7ecd4a |
