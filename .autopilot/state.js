window.STATE =
{
  "version": 2,
  "slug": "firewall-wfp-fixes",
  "dir": "2026-12-25-firewall-wfp-fixes--wip",
  "title": "Исправление багов Firewall/WFP",
  "mode": "full",
  "depth": "deep",
  "tier": "T1",
  "briefFile": "2026-12-25-brief.md",
  "memoryFile": "AGENTS.md",
  "memoryOwner": "user",
  "skillDir": "d:/Antigravity projects/ProxyControl NEXT/.agents/skills/autopilot",
  "baseCommit": null,
  "startedAt": "2026-12-25T09:11:38+03:00",
  "updatedAt": "2026-12-25T09:16:05+03:00",
  "finishedAt": null,
  "stages": [
    {
      "id": "preflight",
      "status": "done",
      "startedAt": "2026-12-25T09:11:38+03:00",
      "finishedAt": "2026-12-25T09:11:51+03:00"
    },
    {
      "id": "manifest",
      "status": "done",
      "startedAt": "2026-12-25T09:11:51+03:00",
      "finishedAt": "2026-12-25T09:12:19+03:00"
    },
    {
      "id": "briefing",
      "status": "skipped",
      "startedAt": "2026-12-25T09:12:19+03:00",
      "finishedAt": "2026-12-25T09:12:41+03:00",
      "note": "полный автомат — самобрифинг"
    },
    {
      "id": "spec",
      "status": "done",
      "startedAt": "2026-12-25T09:12:53+03:00",
      "finishedAt": "2026-12-25T09:15:30+03:00"
    },
    {
      "id": "plan",
      "status": "active",
      "startedAt": "2026-12-25T09:15:30+03:00"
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
    "total": 12,
    "done": 0,
    "inTicket": 11,
    "inSpec": 0,
    "placeholder": 0,
    "deferred": 1,
    "dropped": 0
  },
  "tickets": [
    {
      "id": "01",
      "title": "Исправление UntilSystemReboot, Minimal, SHA-256 исключений и фоновый InheritToChildren",
      "requirements": [
        "R01",
        "R02",
        "R03",
        "R04",
        "R05",
        "R12"
      ],
      "blockedBy": [],
      "wave": 1,
      "zone": [
        "src/ProxyControl.Domain/",
        "src/ProxyControl.Network.Service/",
        "src/ProxyControl.Firewall.Service/",
        "tests/ProxyControl.Tests/",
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
      "title": "Бейджи SHA-256 / WFP / Дочерние / Прокси, кнопка «Проверить хэши» и уведомления",
      "requirements": [
        "R06",
        "R07",
        "R08",
        "R09",
        "R10",
        "R12"
      ],
      "blockedBy": [
        "01"
      ],
      "wave": 2,
      "zone": [
        "src/ProxyControl.Contracts/",
        "src/ProxyControl.Network.Service/PolicyCoordinator.cs",
        "ProxyControl/",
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
      "Bug 6 (R10): в Normal + ProxyOnly показываем бейдж Только через локальный прокси без изменения логики WFP"
    ],
    "emptyEnv": []
  },
  "additions": [],
  "coverage": {
    "found": 3,
    "fixed": 2,
    "deferred": 1,
    "items": [
      "Bug 6 (R10): в режиме full выбран безопасный UI-бейдж без изменения WFP (ASSUMPTION)"
    ]
  },
  "concerns": [],
  "blind": null,
  "beats": [
    "2026-12-25T09:11:38+03:00",
    "2026-12-25T09:11:51+03:00",
    "2026-12-25T09:12:10+03:00",
    "2026-12-25T09:12:19+03:00",
    "2026-12-25T09:12:41+03:00",
    "2026-12-25T09:12:47+03:00",
    "2026-12-25T09:12:53+03:00",
    "2026-12-25T09:15:25+03:00",
    "2026-12-25T09:15:30+03:00",
    "2026-12-25T09:15:53+03:00",
    "2026-12-25T09:15:59+03:00",
    "2026-12-25T09:16:05+03:00"
  ],
  "rev": 13,
  "waiting": null,
  "waits": [],
  "log": [
    {
      "t": "2026-12-25T09:11:38+03:00",
      "k": "init"
    },
    {
      "t": "2026-12-25T09:11:51+03:00",
      "k": "stage",
      "id": "manifest",
      "act": "start"
    },
    {
      "t": "2026-12-25T09:12:19+03:00",
      "k": "stage",
      "id": "briefing",
      "act": "start"
    },
    {
      "t": "2026-12-25T09:12:41+03:00",
      "k": "stage",
      "id": "briefing",
      "act": "skip",
      "note": "полный автомат — самобрифинг"
    },
    {
      "t": "2026-12-25T09:12:47+03:00",
      "k": "add",
      "key": "debt.assumptions",
      "n": 1
    },
    {
      "t": "2026-12-25T09:12:53+03:00",
      "k": "gate",
      "g": "G1",
      "ok": false,
      "open": 12,
      "total": 12
    },
    {
      "t": "2026-12-25T09:12:53+03:00",
      "k": "stage",
      "id": "spec",
      "act": "start"
    },
    {
      "t": "2026-12-25T09:15:25+03:00",
      "k": "gate",
      "g": "G2",
      "ok": true,
      "found": 3,
      "fixed": 2,
      "deferred": 1
    },
    {
      "t": "2026-12-25T09:15:25+03:00",
      "k": "gate",
      "g": "G1",
      "ok": true,
      "open": 0,
      "total": 12
    },
    {
      "t": "2026-12-25T09:15:30+03:00",
      "k": "stage",
      "id": "plan",
      "act": "start"
    },
    {
      "t": "2026-12-25T09:15:53+03:00",
      "k": "tier",
      "v": "T1"
    },
    {
      "t": "2026-12-25T09:15:59+03:00",
      "k": "tickets",
      "n": 2
    },
    {
      "t": "2026-12-25T09:16:05+03:00",
      "k": "gate",
      "g": "G3",
      "ok": true,
      "problems": 0
    }
  ],
  "reqList": [
    {
      "id": "R01",
      "text": "«Update PolicyRuleSchedule.IsActiveAt and RulesOverlap so when rule.ExpirationMode == RuleExpirationMode.UntilSystemReboot, expiration is checked against the current OS boot time... with a 30-second tolerance»",
      "status": "in-ticket"
    },
    {
      "id": "R02",
      "text": "«Add FirewallProtectionMode.Minimal => FirewallMode.Minimal, to MapProtectionMode, and add a regression test going through FirewallPlanBuilder.Build»",
      "status": "in-ticket"
    },
    {
      "id": "R03",
      "text": "«Apply the same isSelfOrEssential exemption in FirewallPlanBuilder»",
      "status": "in-ticket"
    },
    {
      "id": "R04",
      "text": "«Implement a real lightweight background tracker attached to FirewallRuleEngine (active only when the active plan has at least one rule with InheritToChildren == true). Use WMI Win32_ProcessStartTrace with automatic fallback to lightweight…",
      "status": "in-ticket"
    },
    {
      "id": "R05",
      "text": "«When a new child process matches an inheritable ancestor (and has no explicit rule of its own), automatically add its inherited WFP filter(s)»",
      "status": "in-ticket"
    },
    {
      "id": "R06",
      "text": "«Add a compact UI badge (e.g. ↳ Дочерние) on parent rules with InheritToChildren = true»",
      "status": "in-ticket"
    },
    {
      "id": "R07",
      "text": "«Always show a clear status badge in SHA-256 / Статус: green SHA-256 OK (full hash in tooltip), red Хэш изменён + button Принять новый хэш, amber Файл не найден, and warning badge Не применено в WFP (diagnostic reason in tooltip)»",
      "status": "in-ticket"
    },
    {
      "id": "R08",
      "text": "«Add a \"Проверить хэши\" button on the Firewall rules toolbar that clears/refreshes the hash cache for all App rules, updates row badges, and shows a summary notification»",
      "status": "in-ticket"
    },
    {
      "id": "R09",
      "text": "«Emit a toast/notification automatically when a plan apply skips any user rule (ExecutableHashMismatch / UserAppRuleSkippedInvalidPath)»",
      "status": "in-ticket"
    },
    {
      "id": "R10",
      "text": "«show an explicit badge Только через локальный прокси in the UI table» (Bug 6 — safe UI disclosure without changing WFP behavior)",
      "status": "in-ticket"
    },
    {
      "id": "R11",
      "text": "«ExternalIpv6Block... IPv6 игнорируй. Do not modify. PCN Raw Socket Block & PCN loopback-core-block: Keep intact»",
      "status": "deferred",
      "why": "ограничение (Out of Scope)"
    },
    {
      "id": "R12",
      "text": "«bump BuildNumber by +1 after every ticket/fix; rebuild ProxyControl.csproj (Release) and ProxyControl.Firewall.Service.csproj (net48)»",
      "status": "in-ticket"
    }
  ],
  "gates": {
    "G1": {
      "ok": true,
      "at": "2026-12-25T09:15:25+03:00",
      "open": 0,
      "total": 12
    },
    "G2": {
      "ok": true,
      "at": "2026-12-25T09:15:25+03:00",
      "found": 3,
      "fixed": 2,
      "deferred": 1
    },
    "G3": {
      "ok": true,
      "at": "2026-12-25T09:16:05+03:00",
      "problems": 0
    }
  },
  "result": null
}
