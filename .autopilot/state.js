window.STATE =
{
  "version": 2,
  "slug": "firewall-hash-ui-logs",
  "dir": "2026-12-23-firewall-hash-ui-logs--wip",
  "title": "ProxyControl: обход прокси, хэш, UI и логи",
  "mode": "semi",
  "depth": "strict",
  "tier": "T2",
  "briefFile": "2026-12-23-brief.md",
  "memoryFile": "AGENTS.md",
  "memoryOwner": "user",
  "skillDir": "d:/Antigravity projects/ProxyControl NEXT/.agents/skills/autopilot",
  "baseCommit": null,
  "startedAt": "2026-12-23T20:46:21+03:00",
  "updatedAt": "2026-12-23T20:54:30+03:00",
  "finishedAt": null,
  "stages": [
    {
      "id": "preflight",
      "status": "done",
      "startedAt": "2026-12-23T20:46:21+03:00",
      "finishedAt": "2026-12-23T20:46:31+03:00"
    },
    {
      "id": "manifest",
      "status": "done",
      "startedAt": "2026-12-23T20:46:31+03:00",
      "finishedAt": "2026-12-23T20:46:49+03:00"
    },
    {
      "id": "briefing",
      "status": "done",
      "startedAt": "2026-12-23T20:46:49+03:00",
      "finishedAt": "2026-12-23T20:49:28+03:00"
    },
    {
      "id": "spec",
      "status": "done",
      "startedAt": "2026-12-23T20:49:28+03:00",
      "finishedAt": "2026-12-23T20:53:55+03:00"
    },
    {
      "id": "plan",
      "status": "active",
      "startedAt": "2026-12-23T20:53:55+03:00"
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
    "total": 8,
    "done": 0,
    "inTicket": 8,
    "inSpec": 0,
    "placeholder": 0,
    "deferred": 0,
    "dropped": 0
  },
  "tickets": [
    {
      "id": "01",
      "title": "Маршрутизация по списку (WhiteList/BlackList) и проверка SHA-256 в ядре Firewall",
      "requirements": [
        "R01",
        "G02",
        "R02",
        "R03"
      ],
      "blockedBy": [],
      "wave": 1,
      "zone": [
        "src/ProxyControl.Contracts/",
        "src/ProxyControl.Domain/",
        "src/ProxyControl.Policy/",
        "src/ProxyControl.Cores/",
        "src/ProxyControl.Network.Service/",
        "src/ProxyControl.Firewall.Service/",
        "ProxyControl/Models/SaveData.cs",
        "ProxyControl/Services/UiPolicySynchronizer.cs",
        "ProxyControl/Services/TcpProxyService.cs",
        "tests/ProxyControl.Tests/"
      ],
      "review": "да — фундамент",
      "model": "сильная",
      "status": "pending",
      "retries": 0,
      "repairs": 0
    },
    {
      "id": "02",
      "title": "Полнота логов: sing-box/Xray, UDP, буфер WFP и фоновый сбор",
      "requirements": [
        "R06"
      ],
      "blockedBy": [
        "01"
      ],
      "wave": 2,
      "zone": [
        "src/ProxyControl.Contracts/RealOperationsDtos.cs",
        "src/ProxyControl.Cores/",
        "src/ProxyControl.Network.Service/",
        "src/ProxyControl.Firewall.Wfp/",
        "src/ProxyControl.Firewall.Service/",
        "ProxyControl/Services/TcpProxyService.cs",
        "ProxyControl/ViewModels/MainViewModel.cs",
        "tests/ProxyControl.Tests/"
      ],
      "review": "нет",
      "model": "обычная",
      "status": "pending",
      "retries": 0,
      "repairs": 0
    },
    {
      "id": "03",
      "title": "UI: статусы хэша и «Принять новый хэш», проблемные правила BlackList и отзывчивость интерфейса",
      "requirements": [
        "R04",
        "G01",
        "R05",
        "G02",
        "R02"
      ],
      "blockedBy": [
        "01",
        "02"
      ],
      "wave": 3,
      "zone": [
        "ProxyControl/ViewModels/",
        "ProxyControl/Views/",
        "ProxyControl/Services/AppLoggerService.cs",
        "ProxyControl/Services/TrafficMonitorService.cs",
        "ProxyControl/Services/UiPolicySynchronizer.cs",
        "src/ProxyControl.Network.Service/PolicyCoordinator.cs",
        "tests/ProxyControl.Tests/"
      ],
      "review": "нет",
      "model": "обычная",
      "status": "pending",
      "retries": 0,
      "repairs": 0
    }
  ],
  "tests": null,
  "debt": {
    "placeholders": [],
    "assumptions": [],
    "emptyEnv": []
  },
  "additions": [],
  "coverage": {
    "found": 8,
    "fixed": 8,
    "deferred": 0,
    "items": []
  },
  "concerns": [],
  "blind": null,
  "beats": [
    "2026-12-23T20:46:21+03:00",
    "2026-12-23T20:46:31+03:00",
    "2026-12-23T20:46:43+03:00",
    "2026-12-23T20:46:49+03:00",
    "2026-12-23T20:47:11+03:00",
    "2026-12-23T20:49:28+03:00",
    "2026-12-23T20:53:49+03:00",
    "2026-12-23T20:53:55+03:00",
    "2026-12-23T20:54:18+03:00",
    "2026-12-23T20:54:24+03:00",
    "2026-12-23T20:54:30+03:00"
  ],
  "rev": 12,
  "waiting": null,
  "waits": [
    {
      "kind": "briefing",
      "from": "2026-12-23T20:47:11+03:00",
      "to": "2026-12-23T20:49:28+03:00"
    }
  ],
  "log": [
    {
      "t": "2026-12-23T20:46:21+03:00",
      "k": "init"
    },
    {
      "t": "2026-12-23T20:46:31+03:00",
      "k": "stage",
      "id": "manifest",
      "act": "start"
    },
    {
      "t": "2026-12-23T20:46:49+03:00",
      "k": "stage",
      "id": "briefing",
      "act": "start"
    },
    {
      "t": "2026-12-23T20:47:11+03:00",
      "k": "ask",
      "kind": "briefing",
      "note": "три вопроса: старые правила без хэша, кнопка обновления хэша, поведение прокси для разблокированных приложений"
    },
    {
      "t": "2026-12-23T20:49:28+03:00",
      "k": "answered",
      "kind": "briefing"
    },
    {
      "t": "2026-12-23T20:49:28+03:00",
      "k": "gate",
      "g": "G1",
      "ok": true,
      "open": 0,
      "total": 8
    },
    {
      "t": "2026-12-23T20:49:28+03:00",
      "k": "stage",
      "id": "spec",
      "act": "start"
    },
    {
      "t": "2026-12-23T20:53:49+03:00",
      "k": "gate",
      "g": "G2",
      "ok": true,
      "found": 8,
      "fixed": 8,
      "deferred": 0
    },
    {
      "t": "2026-12-23T20:53:55+03:00",
      "k": "stage",
      "id": "plan",
      "act": "start"
    },
    {
      "t": "2026-12-23T20:54:18+03:00",
      "k": "tier",
      "v": "T2"
    },
    {
      "t": "2026-12-23T20:54:24+03:00",
      "k": "tickets",
      "n": 3
    },
    {
      "t": "2026-12-23T20:54:30+03:00",
      "k": "gate",
      "g": "G3",
      "ok": true,
      "problems": 0
    }
  ],
  "reqList": [
    {
      "id": "R01",
      "text": "«исправил проблем с тем, что даже если я разблокировал какое либо приложения в правилах firewall, то там интернет не работает, пока не будет выключен режим прокси (но проблема в том что я не обязательно должен хотетть его включать)»",
      "status": "in-ticket"
    },
    {
      "id": "R02",
      "text": "«приложения проверялись по хэшу (по крайней мере в firewall)»",
      "status": "in-ticket"
    },
    {
      "id": "R03",
      "text": "«если хэш не совпадал, то интернет не разрешался»",
      "status": "in-ticket"
    },
    {
      "id": "R04",
      "text": "«и приложения помечалось как-то типо как не валидное правило»",
      "status": "in-ticket"
    },
    {
      "id": "R05",
      "text": "«в целом хотелось бы улучшить скорость и отзывчивость UI»",
      "status": "in-ticket"
    },
    {
      "id": "R06",
      "text": "«исправить что кучи запросов и обращений к интернету просто нету в логах»",
      "status": "in-ticket"
    },
    {
      "id": "G01",
      "text": "«Должна быть рядом кнопка Принять новый хэш.»",
      "status": "in-ticket"
    },
    {
      "id": "G02",
      "text": "«Если в блэклисте нет никакого прокси, тогда пускай блокируется, и в целом тогда помечай как-то, возможно, что правило проблемное.»",
      "status": "in-ticket"
    }
  ],
  "gates": {
    "G1": {
      "ok": true,
      "at": "2026-12-23T20:49:28+03:00",
      "open": 0,
      "total": 8
    },
    "G2": {
      "ok": true,
      "at": "2026-12-23T20:53:49+03:00",
      "found": 8,
      "fixed": 8,
      "deferred": 0
    },
    "G3": {
      "ok": true,
      "at": "2026-12-23T20:54:30+03:00",
      "problems": 0
    }
  },
  "result": null
}
