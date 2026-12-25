window.STATE =
{
  "version": 2,
  "slug": "audit-remediation",
  "dir": "2026-12-25-audit-remediation--wip",
  "title": "Исправление проблем аудита ProxyControl NEXT",
  "mode": "full",
  "depth": "deep",
  "tier": "T1",
  "briefFile": "2026-12-25-brief.md",
  "memoryFile": "AGENTS.md",
  "memoryOwner": "user",
  "skillDir": "d:/Antigravity projects/ProxyControl NEXT/.agents/skills/autopilot",
  "baseCommit": null,
  "startedAt": "2026-12-25T21:18:14+03:00",
  "updatedAt": "2026-12-25T21:22:29+03:00",
  "finishedAt": null,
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
      "status": "active",
      "startedAt": "2026-12-25T21:22:11+03:00"
    },
    {
      "id": "build",
      "status": "pending"
    },
    {
      "id": "review",
      "status": "pending"
    },
    {
      "id": "final",
      "status": "pending"
    }
  ],
  "requirements": {
    "total": 27,
    "done": 0,
    "inTicket": 27,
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
      "status": "pending",
      "retries": 0,
      "repairs": 0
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
      "status": "pending",
      "retries": 0,
      "repairs": 0
    }
  ],
  "tests": null,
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
  "concerns": [],
  "blind": null,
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
    "2026-12-25T21:22:29+03:00"
  ],
  "rev": 12,
  "waiting": null,
  "waits": [],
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
    }
  ],
  "reqList": [
    {
      "id": "R01",
      "text": "«fail-closed в AppIdFilterCondition»",
      "status": "in-ticket"
    },
    {
      "id": "R02",
      "text": "«не удалять persistent/boot фильтры в OnStop()»",
      "status": "in-ticket"
    },
    {
      "id": "R03",
      "text": "«атомарный EnsureInitialized в RealWfpEnforcer»",
      "status": "in-ticket"
    },
    {
      "id": "R04",
      "text": "«бинд TcpProxyService и SOCKS5 UDP на 127.0.0.1»",
      "status": "in-ticket"
    },
    {
      "id": "R05",
      "text": "«безопасный GithubUpdateService через SafeUpdateManager без .bat-инъекций»",
      "status": "in-ticket"
    },
    {
      "id": "R06",
      "text": "«убрать инъекцию команд из RunOnce/netsh в SystemProxyHelper»",
      "status": "in-ticket"
    },
    {
      "id": "R07",
      "text": "«спуфинг по имени файла» (WfpFilterPlanCompiler / FirewallPlanBuilder)",
      "status": "in-ticket"
    },
    {
      "id": "R08",
      "text": "«WindowsFirewallRuleSync» (реконсиляция, lock, hash/zone, drain streams)",
      "status": "in-ticket"
    },
    {
      "id": "R09",
      "text": "«крэш-баги WFP/NetEvent/FilterCondition/subst» (EventInfo!=0, lower.Length2, depth limit, staged _overlayFilters)",
      "status": "in-ticket"
    },
    {
      "id": "R10",
      "text": "«TLS hostname validation» (ProxyTlsValidator)",
      "status": "in-ticket"
    },
    {
      "id": "R11",
      "text": "«SSRF на initialUri + ConnectCallback» (SubscriptionFetcher)",
      "status": "in-ticket"
    },
    {
      "id": "R12",
      "text": "«утечки DNS/IPv6 в TunService/SingBox/Xray/TcpProxyService»",
      "status": "in-ticket"
    },
    {
      "id": "R13",
      "text": "«GeoIP по HTTPS» (TcpProxyService)",
      "status": "in-ticket"
    },
    {
      "id": "R14",
      "text": "«аутентификация IPC и ACL» (NetworkServiceHost / NamedPipeIpc: PID/подпись, PipeSecurity, FirstPipeInstance)",
      "status": "in-ticket"
    },
    {
      "id": "R15",
      "text": "«allowlist путей в migration.» (NetworkServiceHost)",
      "status": "in-ticket"
    },
    {
      "id": "R16",
      "text": "«проверка FirewallServiceInstaller» (ACL/path/Authenticode, без локализованного sc.exe)",
      "status": "in-ticket"
    },
    {
      "id": "R17",
      "text": "«TOCTOU в ExecutableHashHelper/HostsProtectionEngine/SafeUpdateManager»",
      "status": "in-ticket"
    },
    {
      "id": "R18",
      "text": "«UTF-8 в Socks5Client»",
      "status": "in-ticket"
    },
    {
      "id": "R19",
      "text": "«батч-запись в TrafficHistoryStore»",
      "status": "in-ticket"
    },
    {
      "id": "R20",
      "text": "«таймауты и лимиты в TcpProxyService/DnsProxyService»",
      "status": "in-ticket"
    },
    {
      "id": "R21",
      "text": "«cap/TTL для неограниченных коллекций и кэшей»",
      "status": "in-ticket"
    },
    {
      "id": "R22",
      "text": "«IDisposable/CTS в TrafficMonitorService, MainViewModel, SiteIconCacheService»",
      "status": "in-ticket"
    },
    {
      "id": "R23",
      "text": "«инкрементальный child-process add в FirewallRuleEngine»",
      "status": "in-ticket"
    },
    {
      "id": "R24",
      "text": "«Соблюдай все инварианты из раздела \"What Must NOT Be Broken\" handoff-файла»",
      "status": "in-ticket"
    },
    {
      "id": "R25",
      "text": "«После каждого тикета/правки увеличивай BuildNumber в ProxyControl/Directory.Build.props на +1»",
      "status": "in-ticket"
    },
    {
      "id": "R26",
      "text": "«для каждого изменения добавляй/обновляй точечные тесты, прогоняй сборку Release и полный набор тестов»",
      "status": "in-ticket"
    },
    {
      "id": "R27",
      "text": "«короткий и понятный отчёт по формату из ProxyControl/AGENTS.md»",
      "status": "in-ticket"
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
    }
  },
  "result": null
}
