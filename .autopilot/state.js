window.STATE =
{
  "version": 2,
  "slug": "smooth-ui-rearch",
  "dir": "2026-12-27-smooth-ui-rearch--wip",
  "title": "Полный редизайн с нуля (новая архитектура UI в стиле Smooth)",
  "mode": "full",
  "depth": "deep",
  "tier": "T1",
  "briefFile": "2026-12-27-brief.md",
  "memoryFile": "AGENTS.md",
  "memoryOwner": "user",
  "skillDir": "D:/Antigravity projects/ProxyControl NEXT/.agents/skills/autopilot",
  "baseCommit": null,
  "startedAt": "2026-12-27T01:09:27+03:00",
  "updatedAt": "2026-12-27T01:10:43+03:00",
  "finishedAt": null,
  "stages": [
    {
      "id": "preflight",
      "status": "done",
      "startedAt": "2026-12-27T01:09:27+03:00",
      "finishedAt": "2026-12-27T01:09:41+03:00"
    },
    {
      "id": "manifest",
      "status": "done",
      "startedAt": "2026-12-27T01:09:41+03:00",
      "finishedAt": "2026-12-27T01:09:54+03:00"
    },
    {
      "id": "briefing",
      "status": "skipped",
      "startedAt": "2026-12-27T01:09:50+03:00",
      "finishedAt": "2026-12-27T01:09:50+03:00",
      "note": "полный автомат — самобрифинг"
    },
    {
      "id": "spec",
      "status": "done",
      "startedAt": "2026-12-27T01:09:54+03:00",
      "finishedAt": "2026-12-27T01:10:32+03:00"
    },
    {
      "id": "plan",
      "status": "active",
      "startedAt": "2026-12-27T01:10:32+03:00"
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
    "total": 6,
    "done": 0,
    "inTicket": 6,
    "inSpec": 0,
    "placeholder": 0,
    "deferred": 0,
    "dropped": 0
  },
  "tickets": [
    {
      "id": "01",
      "title": "Локализация и стили для новой архитектуры (док-рейл, Overview, Flyout, Settings Bento)",
      "requirements": [
        "R01",
        "R02",
        "R04",
        "R05i",
        "R06i"
      ],
      "blockedBy": [],
      "wave": 1,
      "zone": [
        "ProxyControl/Resources/Strings.resx",
        "ProxyControl/Resources/Strings.ru.resx",
        "ProxyControl/Themes/DarkTheme.xaml",
        "ProxyControl/Themes/LightTheme.xaml",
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
      "title": "Новая архитектура MainWindow: 3-островковый топ-бар, левый док-рейл, Quick Proxy Flyout, Overview и Bento Settings",
      "requirements": [
        "R01",
        "R02",
        "R03",
        "R04",
        "R05i",
        "R06i"
      ],
      "blockedBy": [
        "01"
      ],
      "wave": 2,
      "zone": [
        "ProxyControl/MainWindow.xaml",
        "ProxyControl/MainWindow.xaml.cs",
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
    "assumptions": [],
    "emptyEnv": []
  },
  "additions": [],
  "coverage": {
    "found": 0,
    "fixed": 0,
    "deferred": 0,
    "items": []
  },
  "concerns": [],
  "blind": null,
  "beats": [
    "2026-12-27T01:09:27+03:00",
    "2026-12-27T01:09:41+03:00",
    "2026-12-27T01:09:46+03:00",
    "2026-12-27T01:09:50+03:00",
    "2026-12-27T01:09:54+03:00",
    "2026-12-27T01:10:27+03:00",
    "2026-12-27T01:10:32+03:00",
    "2026-12-27T01:10:36+03:00",
    "2026-12-27T01:10:40+03:00",
    "2026-12-27T01:10:43+03:00"
  ],
  "rev": 11,
  "waiting": null,
  "waits": [],
  "log": [
    {
      "t": "2026-12-27T01:09:27+03:00",
      "k": "init"
    },
    {
      "t": "2026-12-27T01:09:41+03:00",
      "k": "stage",
      "id": "manifest",
      "act": "start"
    },
    {
      "t": "2026-12-27T01:09:50+03:00",
      "k": "stage",
      "id": "briefing",
      "act": "skip",
      "note": "полный автомат — самобрифинг"
    },
    {
      "t": "2026-12-27T01:09:54+03:00",
      "k": "gate",
      "g": "G1",
      "ok": true,
      "open": 0,
      "total": 6
    },
    {
      "t": "2026-12-27T01:09:54+03:00",
      "k": "stage",
      "id": "spec",
      "act": "start"
    },
    {
      "t": "2026-12-27T01:10:27+03:00",
      "k": "gate",
      "g": "G2",
      "ok": true,
      "found": 0,
      "fixed": 0,
      "deferred": 0
    },
    {
      "t": "2026-12-27T01:10:32+03:00",
      "k": "stage",
      "id": "plan",
      "act": "start"
    },
    {
      "t": "2026-12-27T01:10:36+03:00",
      "k": "tier",
      "v": "T1"
    },
    {
      "t": "2026-12-27T01:10:40+03:00",
      "k": "tickets",
      "n": 2
    },
    {
      "t": "2026-12-27T01:10:43+03:00",
      "k": "gate",
      "g": "G3",
      "ok": true,
      "problems": 0
    }
  ],
  "reqList": [
    {
      "id": "R01",
      "text": "«функционально посмотрел что и зачем было создано»",
      "status": "in-ticket"
    },
    {
      "id": "R02",
      "text": "«с нуля по новому и лушче создал интерфейс ПО по скиллу»",
      "status": "in-ticket"
    },
    {
      "id": "R03",
      "text": "«так что бы когда я смотрел на ПО думал что это новое ПО»",
      "status": "in-ticket"
    },
    {
      "id": "R04",
      "text": "«но при этом что бы там был весь функционал который был раньше»",
      "status": "in-ticket"
    },
    {
      "id": "R05i",
      "text": "(подразумевается) плавающие стеклянные островки с большими зазорами (10–12px), живая центральная пилюля 46px, мягкие тени, tabular-nums, плавные 60 fps анимации, Dark/Light + Glass/Solid + Reduced Motion",
      "status": "in-ticket"
    },
    {
      "id": "R06i",
      "text": "(подразумевается) сохранение контрактов XAML-тестов и локализации EN/RU, повышение BuildNumber, чистая Release-сборка и прогон тестов",
      "status": "in-ticket"
    }
  ],
  "gates": {
    "G1": {
      "ok": true,
      "at": "2026-12-27T01:09:54+03:00",
      "open": 0,
      "total": 6
    },
    "G2": {
      "ok": true,
      "at": "2026-12-27T01:10:27+03:00",
      "found": 0,
      "fixed": 0,
      "deferred": 0
    },
    "G3": {
      "ok": true,
      "at": "2026-12-27T01:10:43+03:00",
      "problems": 0
    }
  },
  "result": null
}
