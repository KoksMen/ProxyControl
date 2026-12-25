window.STATE =
{
  "version": 2,
  "slug": "firewall-wfp-fixes",
  "dir": "2026-12-25-firewall-wfp-fixes",
  "title": "Исправление багов Firewall/WFP",
  "mode": "full",
  "depth": "deep",
  "tier": "T1",
  "briefFile": "2026-12-25-brief.md",
  "memoryFile": "AGENTS.md",
  "memoryOwner": "user",
  "skillDir": "d:/Antigravity projects/ProxyControl NEXT/.agents/skills/autopilot",
  "baseCommit": "d104a73",
  "startedAt": "2026-12-25T09:11:38+03:00",
  "updatedAt": "2026-12-25T09:25:59+03:00",
  "finishedAt": "2026-12-25T09:25:59+03:00",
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
      "status": "done",
      "startedAt": "2026-12-25T09:15:30+03:00",
      "finishedAt": "2026-12-25T09:16:23+03:00"
    },
    {
      "id": "build",
      "status": "done",
      "startedAt": "2026-12-25T09:16:23+03:00",
      "finishedAt": "2026-12-25T09:22:36+03:00"
    },
    {
      "id": "review",
      "status": "done",
      "startedAt": "2026-12-25T09:22:36+03:00",
      "finishedAt": "2026-12-25T09:24:49+03:00"
    },
    {
      "id": "final",
      "status": "done",
      "startedAt": "2026-12-25T09:24:49+03:00",
      "finishedAt": "2026-12-25T09:25:59+03:00"
    }
  ],
  "requirements": {
    "total": 12,
    "done": 11,
    "inTicket": 0,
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
      "status": "done",
      "startedAt": "2026-12-25T09:16:29+03:00",
      "finishedAt": "2026-12-25T09:21:47+03:00",
      "retries": 0,
      "repairs": 1,
      "repairFindings": [
        "AllowLocalTraffic теряется в OnProcessStarted"
      ],
      "tests": {
        "passed": 0,
        "failed": 0
      },
      "commit": "1166384"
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
      "status": "done",
      "startedAt": "2026-12-25T09:20:20+03:00",
      "finishedAt": "2026-12-25T09:22:30+03:00",
      "retries": 0,
      "repairs": 0,
      "tests": {
        "passed": 0,
        "failed": 0
      },
      "commit": "23468c2"
    },
    {
      "id": "F1",
      "title": "Устранение deadlock при остановке WMI watcher в FirewallRuleEngine",
      "requirements": [
        "R04",
        "R05",
        "R12"
      ],
      "blockedBy": [],
      "wave": 3,
      "zone": [
        "src/ProxyControl.Firewall.Service/FirewallRuleEngine.cs",
        "Directory.Build.props"
      ],
      "review": "да — ремонт ветки",
      "model": "сильная",
      "status": "done",
      "retries": 0,
      "repairs": 0,
      "startedAt": "2026-12-25T09:23:44+03:00",
      "finishedAt": "2026-12-25T09:24:43+03:00",
      "tests": {
        "passed": 0,
        "failed": 0
      },
      "commit": "70275a0"
    }
  ],
  "tests": {
    "passed": 0,
    "failed": 0
  },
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
  "concerns": [
    "FirewallRuleEngine.cs:316 — _seenChildInstances.Add до ApplyCompiledPlan",
    "Ticket01CoreTests.cs:173-308 — нет теста на ResolveInheritedRulesForProcess и ProxyControl.exe в isSelfOrEssential"
  ],
  "blind": {
    "checked": 7,
    "matched": 7,
    "mismatches": []
  },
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
    "2026-12-25T09:16:05+03:00",
    "2026-12-25T09:16:17+03:00",
    "2026-12-25T09:16:23+03:00",
    "2026-12-25T09:16:29+03:00",
    "2026-12-25T09:20:08+03:00",
    "2026-12-25T09:20:14+03:00",
    "2026-12-25T09:20:20+03:00",
    "2026-12-25T09:21:04+03:00",
    "2026-12-25T09:21:09+03:00",
    "2026-12-25T09:21:47+03:00",
    "2026-12-25T09:22:30+03:00",
    "2026-12-25T09:22:36+03:00",
    "2026-12-25T09:23:21+03:00",
    "2026-12-25T09:23:38+03:00",
    "2026-12-25T09:23:44+03:00",
    "2026-12-25T09:24:43+03:00",
    "2026-12-25T09:24:49+03:00",
    "2026-12-25T09:25:43+03:00",
    "2026-12-25T09:25:49+03:00",
    "2026-12-25T09:25:59+03:00"
  ],
  "rev": 32,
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
    },
    {
      "t": "2026-12-25T09:16:23+03:00",
      "k": "stage",
      "id": "build",
      "act": "start"
    },
    {
      "t": "2026-12-25T09:16:29+03:00",
      "k": "ticket",
      "ids": [
        "01"
      ],
      "act": "start"
    },
    {
      "t": "2026-12-25T09:20:08+03:00",
      "k": "ticket",
      "ids": [
        "01"
      ],
      "act": "done",
      "tests": {
        "passed": 0,
        "failed": 0
      }
    },
    {
      "t": "2026-12-25T09:20:14+03:00",
      "k": "ticket",
      "ids": [
        "01"
      ],
      "act": "review"
    },
    {
      "t": "2026-12-25T09:20:20+03:00",
      "k": "ticket",
      "ids": [
        "02"
      ],
      "act": "start"
    },
    {
      "t": "2026-12-25T09:21:04+03:00",
      "k": "ticket",
      "ids": [
        "01"
      ],
      "act": "repair",
      "note": "AllowLocalTraffic теряется в OnProcessStarted"
    },
    {
      "t": "2026-12-25T09:21:09+03:00",
      "k": "add",
      "key": "concerns",
      "n": 2
    },
    {
      "t": "2026-12-25T09:21:47+03:00",
      "k": "ticket",
      "ids": [
        "01"
      ],
      "act": "done",
      "tests": {
        "passed": 0,
        "failed": 0
      }
    },
    {
      "t": "2026-12-25T09:22:30+03:00",
      "k": "ticket",
      "ids": [
        "02"
      ],
      "act": "done",
      "tests": {
        "passed": 0,
        "failed": 0
      }
    },
    {
      "t": "2026-12-25T09:22:36+03:00",
      "k": "stage",
      "id": "review",
      "act": "start"
    },
    {
      "t": "2026-12-25T09:23:21+03:00",
      "k": "add",
      "key": "report",
      "n": 2
    },
    {
      "t": "2026-12-25T09:23:38+03:00",
      "k": "tickets",
      "n": 3
    },
    {
      "t": "2026-12-25T09:23:44+03:00",
      "k": "ticket",
      "ids": [
        "F1"
      ],
      "act": "start"
    },
    {
      "t": "2026-12-25T09:24:43+03:00",
      "k": "ticket",
      "ids": [
        "F1"
      ],
      "act": "done",
      "tests": {
        "passed": 0,
        "failed": 0
      }
    },
    {
      "t": "2026-12-25T09:24:49+03:00",
      "k": "stage",
      "id": "final",
      "act": "start"
    },
    {
      "t": "2026-12-25T09:25:43+03:00",
      "k": "gate",
      "g": "G4",
      "ok": true,
      "checked": 7,
      "matched": 7
    },
    {
      "t": "2026-12-25T09:25:49+03:00",
      "k": "tests",
      "passed": 0,
      "failed": 0
    },
    {
      "t": "2026-12-25T09:25:59+03:00",
      "k": "finish",
      "result": "Исправлены баги Firewall/WFP: UntilSystemReboot, Minimal, isSelfOrEssential, фоновый InheritToChildren, бейджи SHA-256/WFP, Проверить хэши и уведомления (4.0.0.38)",
      "problems": 0
    }
  ],
  "reqList": [
    {
      "id": "R01",
      "text": "«Update PolicyRuleSchedule.IsActiveAt and RulesOverlap so when rule.ExpirationMode == RuleExpirationMode.UntilSystemReboot, expiration is checked against the current OS boot time... with a 30-second tolerance»",
      "status": "done"
    },
    {
      "id": "R02",
      "text": "«Add FirewallProtectionMode.Minimal => FirewallMode.Minimal, to MapProtectionMode, and add a regression test going through FirewallPlanBuilder.Build»",
      "status": "done"
    },
    {
      "id": "R03",
      "text": "«Apply the same isSelfOrEssential exemption in FirewallPlanBuilder»",
      "status": "done"
    },
    {
      "id": "R04",
      "text": "«Implement a real lightweight background tracker attached to FirewallRuleEngine (active only when the active plan has at least one rule with InheritToChildren == true). Use WMI Win32_ProcessStartTrace with automatic fallback to lightweight…",
      "status": "done"
    },
    {
      "id": "R05",
      "text": "«When a new child process matches an inheritable ancestor (and has no explicit rule of its own), automatically add its inherited WFP filter(s)»",
      "status": "done"
    },
    {
      "id": "R06",
      "text": "«Add a compact UI badge (e.g. ↳ Дочерние) on parent rules with InheritToChildren = true»",
      "status": "done"
    },
    {
      "id": "R07",
      "text": "«Always show a clear status badge in SHA-256 / Статус: green SHA-256 OK (full hash in tooltip), red Хэш изменён + button Принять новый хэш, amber Файл не найден, and warning badge Не применено в WFP (diagnostic reason in tooltip)»",
      "status": "done"
    },
    {
      "id": "R08",
      "text": "«Add a \"Проверить хэши\" button on the Firewall rules toolbar that clears/refreshes the hash cache for all App rules, updates row badges, and shows a summary notification»",
      "status": "done"
    },
    {
      "id": "R09",
      "text": "«Emit a toast/notification automatically when a plan apply skips any user rule (ExecutableHashMismatch / UserAppRuleSkippedInvalidPath)»",
      "status": "done"
    },
    {
      "id": "R10",
      "text": "«show an explicit badge Только через локальный прокси in the UI table» (Bug 6 — safe UI disclosure without changing WFP behavior)",
      "status": "done"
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
      "status": "done"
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
    },
    "G4": {
      "ok": true,
      "at": "2026-12-25T09:25:43+03:00",
      "checked": 7,
      "matched": 7
    }
  },
  "result": "Исправлены баги Firewall/WFP: UntilSystemReboot, Minimal, isSelfOrEssential, фоновый InheritToChildren, бейджи SHA-256/WFP, Проверить хэши и уведомления (4.0.0.38)",
  "report": [
    "Тесты: нет unit-теста на ChildProcessInheritanceTracker.ResolveInheritedRulesForProcess и ветку ProxyControl.exe в isSelfOrEssential (FirewallPlanBuilder).",
    "UI (кнопка Проверить хэши): статус PendingCapture считается вместе с Mismatch в счётчике «изменён»."
  ],
  "blindRounds": 1
}
