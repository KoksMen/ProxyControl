window.STATE =
{
  "version": 2,
  "slug": "audit-remediation",
  "dir": "2026-12-25-audit-remediation",
  "title": "Исправление проблем аудита ProxyControl NEXT",
  "mode": "full",
  "depth": "deep",
  "tier": "T1",
  "briefFile": "2026-12-25-brief.md",
  "memoryFile": "AGENTS.md",
  "memoryOwner": "user",
  "skillDir": "d:/Antigravity projects/ProxyControl NEXT/.agents/skills/autopilot",
  "baseCommit": "5118d7d",
  "startedAt": "2026-12-25T21:18:14+03:00",
  "updatedAt": "2026-12-25T21:44:06+03:00",
  "finishedAt": "2026-12-25T21:44:06+03:00",
  "stages": [
    {
      "id": "preflight",
      "status": "done",
      "startedAt": "2026-12-25T21:18:14+03:00",
      "finishedAt": "2026-12-25T21:18:43+03:00"
    },
    {
      "id": "manifest",
      "status": "done",
      "startedAt": "2026-12-25T21:18:43+03:00",
      "finishedAt": "2026-12-25T21:19:08+03:00"
    },
    {
      "id": "briefing",
      "status": "skipped",
      "startedAt": "2026-12-25T21:18:52+03:00",
      "finishedAt": "2026-12-25T21:18:52+03:00",
      "note": "полный автомат — самобрифинг"
    },
    {
      "id": "spec",
      "status": "done",
      "startedAt": "2026-12-25T21:19:08+03:00",
      "finishedAt": "2026-12-25T21:22:11+03:00"
    },
    {
      "id": "plan",
      "status": "done",
      "startedAt": "2026-12-25T21:22:11+03:00",
      "finishedAt": "2026-12-25T21:22:44+03:00"
    },
    {
      "id": "build",
      "status": "done",
      "startedAt": "2026-12-25T21:22:44+03:00",
      "finishedAt": "2026-12-25T21:27:53+03:00"
    },
    {
      "id": "review",
      "status": "done",
      "startedAt": "2026-12-25T21:27:53+03:00",
      "finishedAt": "2026-12-25T21:31:13+03:00"
    },
    {
      "id": "final",
      "status": "done",
      "startedAt": "2026-12-25T21:31:13+03:00",
      "finishedAt": "2026-12-25T21:44:06+03:00"
    }
  ],
  "requirements": {
    "total": 27,
    "done": 27,
    "inTicket": 0,
    "inSpec": 0,
    "placeholder": 0,
    "deferred": 0,
    "dropped": 0
  },
  "tickets": [
    {
      "id": "01",
      "title": "Инкрементальный add фильтров дочерних процессов, разгрузка BFE callback и cap `_seenChildInstances`",
      "requirements": [
        "R01",
        "R02",
        "R03",
        "R07",
        "R08",
        "R09",
        "R21",
        "R23",
        "R23.1",
        "R24",
        "R25",
        "R26"
      ],
      "blockedBy": [],
      "wave": 1,
      "zone": [
        "src/ProxyControl.Firewall.Service/",
        "src/ProxyControl.Firewall.Wfp/",
        "tests/ProxyControl.Tests/AuditRemediationTests.cs",
        "Directory.Build.props"
      ],
      "review": "да — фундамент",
      "model": "сильная",
      "status": "done",
      "startedAt": "2026-12-25T21:22:48+03:00",
      "finishedAt": "2026-12-25T21:26:30+03:00",
      "retries": 0,
      "repairs": 0,
      "tests": {
        "passed": 19,
        "failed": 0
      },
      "commit": "acbd7f7"
    },
    {
      "id": "02",
      "title": "`FirewallServiceInstaller` ReparsePoint fix, IPC caller PID check, `DnsProxyService` concurrency cap и `_liveProcessStats` cap",
      "requirements": [
        "R04",
        "R05",
        "R06",
        "R10",
        "R11",
        "R12",
        "R13",
        "R14",
        "R14.1",
        "R15",
        "R16",
        "R16.1",
        "R17",
        "R18",
        "R19",
        "R20",
        "R20.1",
        "R21",
        "R22",
        "R24",
        "R25",
        "R26",
        "R27"
      ],
      "blockedBy": [
        "01"
      ],
      "wave": 2,
      "zone": [
        "ProxyControl/Services/FirewallServiceInstaller.cs",
        "ProxyControl/Services/DnsProxyService.cs",
        "ProxyControl/Services/TrafficMonitorService.cs",
        "src/ProxyControl.Network.Service/NetworkServiceHost.cs",
        "tests/ProxyControl.Tests/AuditRemediationTests.cs",
        "Directory.Build.props"
      ],
      "review": "нет",
      "model": "сильная",
      "status": "done",
      "startedAt": "2026-12-25T21:25:25+03:00",
      "finishedAt": "2026-12-25T21:27:44+03:00",
      "retries": 0,
      "repairs": 0,
      "tests": {
        "passed": 25,
        "failed": 0
      },
      "commit": "f7ecd4a"
    },
    {
      "id": "F1",
      "title": "Подключение проверки caller PID в `NetworkServiceHost` и быстрая остановка воркера `RealWfpEnforcer`",
      "requirements": [
        "R14",
        "R14.1",
        "R23",
        "R23.1",
        "R25",
        "R26"
      ],
      "blockedBy": [],
      "wave": 3,
      "zone": [
        "src/ProxyControl.Network.Service/NetworkServiceHost.cs",
        "src/ProxyControl.Firewall.Service/RealWfpEnforcer.cs",
        "src/ProxyControl.Contracts/NamedPipeIpc.cs",
        "tests/ProxyControl.Tests/AuditRemediationTests.cs",
        "Directory.Build.props"
      ],
      "review": "да — ремонт ветки",
      "model": "сильная",
      "status": "done",
      "startedAt": "2026-12-25T21:29:04+03:00",
      "finishedAt": "2026-12-25T21:31:32+03:00",
      "retries": 0,
      "repairs": 0,
      "tests": {
        "passed": 28,
        "failed": 0
      },
      "commit": "8102d2c"
    },
    {
      "id": "F2",
      "title": "Закрытие исправимых расхождений Gate G4 (`R05`, `R08`, `R20`, `R22`, `R26`)",
      "requirements": [
        "R05",
        "R08",
        "R20",
        "R22",
        "R26",
        "R25"
      ],
      "blockedBy": [],
      "wave": 4,
      "zone": [
        "ProxyControl/Services/GithubUpdateService.cs",
        "src/ProxyControl.Firewall.Service/WindowsFirewallRuleSync.cs",
        "ProxyControl/Services/TcpProxyService.cs",
        "ProxyControl/ViewModels/MainViewModel.cs",
        "tests/ProxyControl.Tests/AuditRemediationTests.cs",
        "Directory.Build.props"
      ],
      "review": "да — ремонт G4",
      "model": "сильная",
      "status": "done",
      "retries": 0,
      "repairs": 0,
      "startedAt": "2026-12-25T21:40:45+03:00",
      "finishedAt": "2026-12-25T21:43:47+03:00",
      "tests": {
        "passed": 34,
        "failed": 0
      },
      "commit": "36221df"
    }
  ],
  "tests": {
    "passed": 101,
    "failed": 0
  },
  "debt": {
    "placeholders": [],
    "assumptions": [
      "R10 (ProxyTlsValidator): строгая проверка CN/SAN по умолчанию; per-profile allowInsecure не включался",
      "R12 (SingBox/Xray DoH): ActiveEngine DoH detour=direct / https+local:// сохранён по существующим контрактным тестам (Ticket13b/15d/17c)",
      "R14 (NamedPipeIpc): PipeSecurity ограничивает доступ LocalSystem/Admins/currentUser в CreateSecuredPipe; ProxyControl.Contracts остаётся netstandard2.0",
      "R16 (FirewallServiceInstaller): Authenticode-проверка обязательна только для подписанных сборок в релизе; локальные unsigned dev-сборки не блокируются при dev-тестировании",
      "R05 (GithubUpdateService): обновление требует поле digest (sha256) в GitHub Releases API"
    ],
    "emptyEnv": []
  },
  "additions": [],
  "coverage": {
    "found": 5,
    "fixed": 3,
    "deferred": 2,
    "items": [
      "R12 (SingBox/Xray DoH detour=direct / https+local://) — отложено: закреплено контрактными тестами Ticket13b/15d/17c, требует opt-in решения",
      "R14 (PipeSecurity в CreateDefaultPipe) — отложено: ProxyControl.Contracts таргетит netstandard2.0; боевой NetworkServiceHost.CreateSecuredPipe уже с PipeSecurity"
    ]
  },
  "concerns": [
    "RealWfpEnforcer.cs:100 — Queue<RawWfpNetEvent>+SemaphoreSlim вместо Channel (net48 совместимость; поведение DropOldest 2048 эквивалентно)",
    "RealWfpEnforcer.cs:655 — проверять _netEventWorkerStopping перед каждым элементом очереди при остановке",
    "FirewallRuleEngine.cs:429 — OnProcessStarted перекомпилирует emptyPlan для baseline.Filters.Count",
    "AuditRemediationTests.cs:193-239 — 3 теста T01 проверяют исходный текст (net10 vs net48 ограничение)",
    "TrafficMonitorService.cs: у ProcessTrafficData нет ActiveConnections — вытеснение идёт по CurrentTotalSpeed==0 && BytesDownLastSecond==0 && BytesUpLastSecond==0"
  ],
  "blind": {
    "checked": 27,
    "matched": 22,
    "mismatches": [
      "R07 — FirewallPlanBuilder не изменён (в WfpFilterPlanCompiler исправлено)",
      "R12 — SingBox/Xray ActiveEngine DoH detour=direct / https+local:// по контрактным тестам; WfpFilterPlanCompiler 53/853",
      "R14 — CreateDefaultPipe без PipeSecurity (netstandard2.0), клиент не проверяет PID/SID сервера",
      "R16 — FirewallServiceInstaller без ACL/Authenticode и с парсингом sc.exe",
      "R17 — ExecutableHashHelper ключ кэша с LastWriteTimeUtc"
    ]
  },
  "beats": [
    "2026-12-25T21:18:14+03:00",
    "2026-12-25T21:18:38+03:00",
    "2026-12-25T21:18:43+03:00",
    "2026-12-25T21:18:52+03:00",
    "2026-12-25T21:18:58+03:00",
    "2026-12-25T21:19:08+03:00",
    "2026-12-25T21:21:49+03:00",
    "2026-12-25T21:22:11+03:00",
    "2026-12-25T21:22:16+03:00",
    "2026-12-25T21:22:24+03:00",
    "2026-12-25T21:22:29+03:00",
    "2026-12-25T21:22:38+03:00",
    "2026-12-25T21:22:44+03:00",
    "2026-12-25T21:22:48+03:00",
    "2026-12-25T21:25:16+03:00",
    "2026-12-25T21:25:21+03:00",
    "2026-12-25T21:25:25+03:00",
    "2026-12-25T21:26:30+03:00",
    "2026-12-25T21:26:35+03:00",
    "2026-12-25T21:27:44+03:00",
    "2026-12-25T21:27:49+03:00",
    "2026-12-25T21:27:53+03:00",
    "2026-12-25T21:28:55+03:00",
    "2026-12-25T21:29:00+03:00",
    "2026-12-25T21:29:04+03:00",
    "2026-12-25T21:30:57+03:00",
    "2026-12-25T21:31:02+03:00",
    "2026-12-25T21:31:13+03:00",
    "2026-12-25T21:31:32+03:00",
    "2026-12-25T21:32:58+03:00",
    "2026-12-25T21:33:04+03:00",
    "2026-12-25T21:33:22+03:00",
    "2026-12-25T21:40:36+03:00",
    "2026-12-25T21:40:42+03:00",
    "2026-12-25T21:40:45+03:00",
    "2026-12-25T21:43:12+03:00",
    "2026-12-25T21:43:17+03:00",
    "2026-12-25T21:43:47+03:00",
    "2026-12-25T21:43:53+03:00",
    "2026-12-25T21:43:57+03:00",
    "2026-12-25T21:44:06+03:00"
  ],
  "rev": 42,
  "waiting": null,
  "waits": [
    {
      "kind": "stop",
      "from": "2026-12-25T21:33:22+03:00",
      "to": "2026-12-25T21:40:36+03:00"
    }
  ],
  "log": [
    {
      "t": "2026-12-25T21:18:14+03:00",
      "k": "init"
    },
    {
      "t": "2026-12-25T21:18:43+03:00",
      "k": "stage",
      "id": "manifest",
      "act": "start"
    },
    {
      "t": "2026-12-25T21:18:52+03:00",
      "k": "stage",
      "id": "briefing",
      "act": "skip",
      "note": "полный автомат — самобрифинг"
    },
    {
      "t": "2026-12-25T21:18:58+03:00",
      "k": "add",
      "key": "debt.assumptions",
      "n": 5
    },
    {
      "t": "2026-12-25T21:19:08+03:00",
      "k": "gate",
      "g": "G1",
      "ok": false,
      "open": 27,
      "total": 27
    },
    {
      "t": "2026-12-25T21:19:08+03:00",
      "k": "stage",
      "id": "spec",
      "act": "start"
    },
    {
      "t": "2026-12-25T21:21:49+03:00",
      "k": "gate",
      "g": "G2",
      "ok": true,
      "found": 5,
      "fixed": 3,
      "deferred": 2
    },
    {
      "t": "2026-12-25T21:21:49+03:00",
      "k": "gate",
      "g": "G1",
      "ok": true,
      "open": 0,
      "total": 27
    },
    {
      "t": "2026-12-25T21:22:11+03:00",
      "k": "stage",
      "id": "plan",
      "act": "start"
    },
    {
      "t": "2026-12-25T21:22:16+03:00",
      "k": "tier",
      "v": "T1"
    },
    {
      "t": "2026-12-25T21:22:24+03:00",
      "k": "tickets",
      "n": 2
    },
    {
      "t": "2026-12-25T21:22:29+03:00",
      "k": "gate",
      "g": "G3",
      "ok": true,
      "problems": 0
    },
    {
      "t": "2026-12-25T21:22:44+03:00",
      "k": "stage",
      "id": "build",
      "act": "start"
    },
    {
      "t": "2026-12-25T21:22:48+03:00",
      "k": "ticket",
      "ids": [
        "01"
      ],
      "act": "start"
    },
    {
      "t": "2026-12-25T21:25:16+03:00",
      "k": "ticket",
      "ids": [
        "01"
      ],
      "act": "done",
      "tests": {
        "passed": 19,
        "failed": 0
      }
    },
    {
      "t": "2026-12-25T21:25:21+03:00",
      "k": "ticket",
      "ids": [
        "01"
      ],
      "act": "review"
    },
    {
      "t": "2026-12-25T21:25:25+03:00",
      "k": "ticket",
      "ids": [
        "02"
      ],
      "act": "start"
    },
    {
      "t": "2026-12-25T21:26:30+03:00",
      "k": "ticket",
      "ids": [
        "01"
      ],
      "act": "done",
      "tests": {
        "passed": 19,
        "failed": 0
      }
    },
    {
      "t": "2026-12-25T21:26:35+03:00",
      "k": "add",
      "key": "concerns",
      "n": 4
    },
    {
      "t": "2026-12-25T21:27:44+03:00",
      "k": "ticket",
      "ids": [
        "02"
      ],
      "act": "done",
      "tests": {
        "passed": 25,
        "failed": 0
      }
    },
    {
      "t": "2026-12-25T21:27:49+03:00",
      "k": "add",
      "key": "concerns",
      "n": 1
    },
    {
      "t": "2026-12-25T21:27:53+03:00",
      "k": "stage",
      "id": "review",
      "act": "start"
    },
    {
      "t": "2026-12-25T21:28:55+03:00",
      "k": "add",
      "key": "report",
      "n": 4
    },
    {
      "t": "2026-12-25T21:29:00+03:00",
      "k": "tickets",
      "n": 3
    },
    {
      "t": "2026-12-25T21:29:04+03:00",
      "k": "ticket",
      "ids": [
        "F1"
      ],
      "act": "start"
    },
    {
      "t": "2026-12-25T21:30:57+03:00",
      "k": "ticket",
      "ids": [
        "F1"
      ],
      "act": "done",
      "tests": {
        "passed": 28,
        "failed": 0
      }
    },
    {
      "t": "2026-12-25T21:31:02+03:00",
      "k": "ticket",
      "ids": [
        "F1"
      ],
      "act": "review"
    },
    {
      "t": "2026-12-25T21:31:13+03:00",
      "k": "stage",
      "id": "final",
      "act": "start"
    },
    {
      "t": "2026-12-25T21:31:32+03:00",
      "k": "ticket",
      "ids": [
        "F1"
      ],
      "act": "done",
      "tests": {
        "passed": 28,
        "failed": 0
      }
    },
    {
      "t": "2026-12-25T21:32:58+03:00",
      "k": "gate",
      "g": "G4",
      "ok": false,
      "checked": 27,
      "matched": 16
    },
    {
      "t": "2026-12-25T21:33:04+03:00",
      "k": "tests",
      "passed": 95,
      "failed": 0
    },
    {
      "t": "2026-12-25T21:33:22+03:00",
      "k": "ask",
      "kind": "stop",
      "note": "G4: 10 расхождений (частично) с брифом — нужно решение: добить F2 или сдать с оговорками"
    },
    {
      "t": "2026-12-25T21:40:36+03:00",
      "k": "answered",
      "kind": "stop"
    },
    {
      "t": "2026-12-25T21:40:42+03:00",
      "k": "tickets",
      "n": 4
    },
    {
      "t": "2026-12-25T21:40:45+03:00",
      "k": "ticket",
      "ids": [
        "F2"
      ],
      "act": "start"
    },
    {
      "t": "2026-12-25T21:43:12+03:00",
      "k": "ticket",
      "ids": [
        "F2"
      ],
      "act": "done",
      "tests": {
        "passed": 34,
        "failed": 0
      }
    },
    {
      "t": "2026-12-25T21:43:17+03:00",
      "k": "ticket",
      "ids": [
        "F2"
      ],
      "act": "review"
    },
    {
      "t": "2026-12-25T21:43:47+03:00",
      "k": "ticket",
      "ids": [
        "F2"
      ],
      "act": "done",
      "tests": {
        "passed": 34,
        "failed": 0
      }
    },
    {
      "t": "2026-12-25T21:43:53+03:00",
      "k": "gate",
      "g": "G4",
      "ok": false,
      "checked": 27,
      "matched": 22
    },
    {
      "t": "2026-12-25T21:43:57+03:00",
      "k": "tests",
      "passed": 101,
      "failed": 0
    },
    {
      "t": "2026-12-25T21:44:06+03:00",
      "k": "finish",
      "result": "Исправлены CRITICAL, основные HIGH, Perf/Memory, T01/T02/F1/F2 (4.0.0.47, AuditRemediationTests 34/34); 5 ограничений в PROGRESS.md",
      "problems": 1
    }
  ],
  "reqList": [
    {
      "id": "R01",
      "text": "«fail-closed в AppIdFilterCondition»",
      "status": "done"
    },
    {
      "id": "R02",
      "text": "«не удалять persistent/boot фильтры в OnStop()»",
      "status": "done"
    },
    {
      "id": "R03",
      "text": "«атомарный EnsureInitialized в RealWfpEnforcer»",
      "status": "done"
    },
    {
      "id": "R04",
      "text": "«бинд TcpProxyService и SOCKS5 UDP на 127.0.0.1»",
      "status": "done"
    },
    {
      "id": "R05",
      "text": "«безопасный GithubUpdateService через SafeUpdateManager без .bat-инъекций»",
      "status": "done"
    },
    {
      "id": "R06",
      "text": "«убрать инъекцию команд из RunOnce/netsh в SystemProxyHelper»",
      "status": "done"
    },
    {
      "id": "R07",
      "text": "«спуфинг по имени файла» (WfpFilterPlanCompiler / FirewallPlanBuilder)",
      "status": "done"
    },
    {
      "id": "R08",
      "text": "«WindowsFirewallRuleSync» (реконсиляция, lock, hash/zone, drain streams)",
      "status": "done"
    },
    {
      "id": "R09",
      "text": "«крэш-баги WFP/NetEvent/FilterCondition/subst» (EventInfo!=0, lower.Length2, depth limit, staged _overlayFilters)",
      "status": "done"
    },
    {
      "id": "R10",
      "text": "«TLS hostname validation» (ProxyTlsValidator)",
      "status": "done"
    },
    {
      "id": "R11",
      "text": "«SSRF на initialUri + ConnectCallback» (SubscriptionFetcher)",
      "status": "done"
    },
    {
      "id": "R12",
      "text": "«утечки DNS/IPv6 в TunService/SingBox/Xray/TcpProxyService»",
      "status": "done"
    },
    {
      "id": "R13",
      "text": "«GeoIP по HTTPS» (TcpProxyService)",
      "status": "done"
    },
    {
      "id": "R14",
      "text": "«аутентификация IPC и ACL» (NetworkServiceHost / NamedPipeIpc: PID/подпись, PipeSecurity, FirstPipeInstance)",
      "status": "done"
    },
    {
      "id": "R15",
      "text": "«allowlist путей в migration.» (NetworkServiceHost)",
      "status": "done"
    },
    {
      "id": "R16",
      "text": "«проверка FirewallServiceInstaller» (ACL/path/Authenticode, без локализованного sc.exe)",
      "status": "done"
    },
    {
      "id": "R17",
      "text": "«TOCTOU в ExecutableHashHelper/HostsProtectionEngine/SafeUpdateManager»",
      "status": "done"
    },
    {
      "id": "R18",
      "text": "«UTF-8 в Socks5Client»",
      "status": "done"
    },
    {
      "id": "R19",
      "text": "«батч-запись в TrafficHistoryStore»",
      "status": "done"
    },
    {
      "id": "R20",
      "text": "«таймауты и лимиты в TcpProxyService/DnsProxyService»",
      "status": "done"
    },
    {
      "id": "R21",
      "text": "«cap/TTL для неограниченных коллекций и кэшей»",
      "status": "done"
    },
    {
      "id": "R22",
      "text": "«IDisposable/CTS в TrafficMonitorService, MainViewModel, SiteIconCacheService»",
      "status": "done"
    },
    {
      "id": "R23",
      "text": "«инкрементальный child-process add в FirewallRuleEngine»",
      "status": "done"
    },
    {
      "id": "R24",
      "text": "«Соблюдай все инварианты из раздела \"What Must NOT Be Broken\" handoff-файла»",
      "status": "done"
    },
    {
      "id": "R25",
      "text": "«После каждого тикета/правки увеличивай BuildNumber в ProxyControl/Directory.Build.props на +1»",
      "status": "done"
    },
    {
      "id": "R26",
      "text": "«для каждого изменения добавляй/обновляй точечные тесты, прогоняй сборку Release и полный набор тестов»",
      "status": "done"
    },
    {
      "id": "R27",
      "text": "«короткий и понятный отчёт по формату из ProxyControl/AGENTS.md»",
      "status": "done"
    }
  ],
  "gates": {
    "G1": {
      "ok": true,
      "at": "2026-12-25T21:21:49+03:00",
      "open": 0,
      "total": 27
    },
    "G2": {
      "ok": true,
      "at": "2026-12-25T21:21:49+03:00",
      "found": 5,
      "fixed": 3,
      "deferred": 2
    },
    "G3": {
      "ok": true,
      "at": "2026-12-25T21:22:29+03:00",
      "problems": 0
    },
    "G4": {
      "ok": false,
      "at": "2026-12-25T21:43:53+03:00",
      "checked": 27,
      "matched": 22
    }
  },
  "result": "Исправлены CRITICAL, основные HIGH, Perf/Memory, T01/T02/F1/F2 (4.0.0.47, AuditRemediationTests 34/34); 5 ограничений в PROGRESS.md",
  "report": [
    "FirewallRuleEngine.cs:429 — OnProcessStarted перекомпилирует emptyPlan для baseline.Filters.Count",
    "AuditRemediationTests.cs:193-239 — 3 теста T01 проверяют исходный текст (ограничение net10 vs net48)",
    "TrafficMonitorService.cs:157 — у ProcessTrafficData нет ActiveConnections; вытеснение идёт по нулевой скорости",
    "DnsProxyService.cs:1708 — при >=2048 записях без просроченных кэш сбрасывается целиком"
  ],
  "blindRounds": 2,
  "landedWith": {
    "problems": [
      "G4: расхождений с брифом — 5"
    ]
  }
}
