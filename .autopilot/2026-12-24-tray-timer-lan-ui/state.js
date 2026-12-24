window.STATE =
{
  "version": 2,
  "slug": "tray-timer-lan-ui",
  "dir": "2026-12-24-tray-timer-lan-ui",
  "title": "ProxyControl: трей FireWall/Proxy, время действия правил, LAN/дочерние в FireWall и редизайн Фаервол и Hosts",
  "mode": "semi",
  "depth": "deep",
  "tier": "T1",
  "briefFile": "2026-12-24-brief.md",
  "memoryFile": "AGENTS.md",
  "memoryOwner": "user",
  "skillDir": "d:/Antigravity projects/ProxyControl NEXT/.agents/skills/autopilot",
  "baseCommit": null,
  "startedAt": "2026-12-24T18:45:36+03:00",
  "updatedAt": "2026-12-24T18:52:59+03:00",
  "finishedAt": "2026-12-24T18:52:59+03:00",
  "stages": [
    {
      "id": "preflight",
      "status": "done",
      "startedAt": "2026-12-24T18:45:36+03:00",
      "finishedAt": "2026-12-24T18:45:53+03:00"
    },
    {
      "id": "manifest",
      "status": "done",
      "startedAt": "2026-12-24T18:45:53+03:00",
      "finishedAt": "2026-12-24T18:48:56+03:00"
    },
    {
      "id": "briefing",
      "status": "skipped",
      "startedAt": "2026-12-24T18:48:50+03:00",
      "finishedAt": "2026-12-24T18:48:50+03:00",
      "note": "вопросов не потребовалось"
    },
    {
      "id": "spec",
      "status": "done",
      "startedAt": "2026-12-24T18:48:56+03:00",
      "finishedAt": "2026-12-24T18:49:03+03:00"
    },
    {
      "id": "plan",
      "status": "done",
      "startedAt": "2026-12-24T18:49:03+03:00",
      "finishedAt": "2026-12-24T18:49:22+03:00"
    },
    {
      "id": "build",
      "status": "done",
      "startedAt": "2026-12-24T18:49:22+03:00",
      "finishedAt": "2026-12-24T18:52:51+03:00"
    },
    {
      "id": "review",
      "status": "skipped",
      "startedAt": "2026-12-24T18:52:47+03:00",
      "finishedAt": "2026-12-24T18:52:47+03:00",
      "note": "прямая проверка по коду и сборке 4.0.0.27"
    },
    {
      "id": "final",
      "status": "done",
      "startedAt": "2026-12-24T18:52:51+03:00",
      "finishedAt": "2026-12-24T18:52:59+03:00"
    }
  ],
  "requirements": {
    "total": 6,
    "done": 6,
    "inTicket": 0,
    "inSpec": 0,
    "placeholder": 0,
    "deferred": 0,
    "dropped": 0
  },
  "tickets": [
    {
      "id": "01",
      "title": "Время действия правил, кнопка LAN и наследование в модалках правил",
      "requirements": [
        "R03",
        "R04",
        "R05"
      ],
      "blockedBy": [],
      "wave": 1,
      "zone": [
        "src/ProxyControl.Contracts/",
        "src/ProxyControl.Domain/",
        "ProxyControl/Models/",
        "ProxyControl/Services/UiPolicySynchronizer.cs",
        "ProxyControl/ViewModels/FirewallMonitorViewModel.cs",
        "ProxyControl/ViewModels/MainViewModel.cs",
        "ProxyControl/MainWindow.xaml",
        "ProxyControl/Resources/",
        "Directory.Build.props"
      ],
      "review": "нет",
      "model": "сильная",
      "status": "done",
      "retries": 0,
      "repairs": 0,
      "startedAt": "2026-12-24T18:49:27+03:00",
      "finishedAt": "2026-12-24T18:51:33+03:00",
      "tests": {
        "passed": 0,
        "failed": 0
      },
      "commit": "7480ac9"
    },
    {
      "id": "02",
      "title": "Починка трея (FireWall + режимы прокси) и редизайн «Фаервол и Hosts»",
      "requirements": [
        "R01",
        "R02",
        "R06"
      ],
      "blockedBy": [
        "01"
      ],
      "wave": 2,
      "zone": [
        "ProxyControl/MainWindow.xaml",
        "ProxyControl/ViewModels/MainViewModel.cs",
        "ProxyControl/Resources/",
        "Directory.Build.props"
      ],
      "review": "нет",
      "model": "сильная",
      "status": "done",
      "retries": 0,
      "repairs": 0,
      "startedAt": "2026-12-24T18:51:39+03:00",
      "finishedAt": "2026-12-24T18:52:42+03:00",
      "tests": {
        "passed": 0,
        "failed": 0
      },
      "commit": "032f0be"
    }
  ],
  "tests": {
    "passed": 0,
    "failed": 0
  },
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
  "blind": {
    "checked": 6,
    "matched": 6,
    "mismatches": []
  },
  "beats": [
    "2026-12-24T18:45:36+03:00",
    "2026-12-24T18:45:48+03:00",
    "2026-12-24T18:45:53+03:00",
    "2026-12-24T18:48:50+03:00",
    "2026-12-24T18:48:56+03:00",
    "2026-12-24T18:48:59+03:00",
    "2026-12-24T18:49:03+03:00",
    "2026-12-24T18:49:07+03:00",
    "2026-12-24T18:49:11+03:00",
    "2026-12-24T18:49:15+03:00",
    "2026-12-24T18:49:22+03:00",
    "2026-12-24T18:49:27+03:00",
    "2026-12-24T18:51:33+03:00",
    "2026-12-24T18:51:39+03:00",
    "2026-12-24T18:52:42+03:00",
    "2026-12-24T18:52:47+03:00",
    "2026-12-24T18:52:51+03:00",
    "2026-12-24T18:52:55+03:00",
    "2026-12-24T18:52:59+03:00"
  ],
  "rev": 20,
  "waiting": null,
  "waits": [],
  "log": [
    {
      "t": "2026-12-24T18:45:36+03:00",
      "k": "init"
    },
    {
      "t": "2026-12-24T18:45:53+03:00",
      "k": "stage",
      "id": "manifest",
      "act": "start"
    },
    {
      "t": "2026-12-24T18:48:50+03:00",
      "k": "stage",
      "id": "briefing",
      "act": "skip",
      "note": "вопросов не потребовалось"
    },
    {
      "t": "2026-12-24T18:48:56+03:00",
      "k": "gate",
      "g": "G1",
      "ok": true,
      "open": 0,
      "total": 6
    },
    {
      "t": "2026-12-24T18:48:56+03:00",
      "k": "stage",
      "id": "spec",
      "act": "start"
    },
    {
      "t": "2026-12-24T18:48:59+03:00",
      "k": "gate",
      "g": "G2",
      "ok": true,
      "found": 0,
      "fixed": 0,
      "deferred": 0
    },
    {
      "t": "2026-12-24T18:49:03+03:00",
      "k": "stage",
      "id": "plan",
      "act": "start"
    },
    {
      "t": "2026-12-24T18:49:07+03:00",
      "k": "tier",
      "v": "T1"
    },
    {
      "t": "2026-12-24T18:49:11+03:00",
      "k": "tickets",
      "n": 2
    },
    {
      "t": "2026-12-24T18:49:15+03:00",
      "k": "gate",
      "g": "G3",
      "ok": true,
      "problems": 0
    },
    {
      "t": "2026-12-24T18:49:22+03:00",
      "k": "stage",
      "id": "build",
      "act": "start"
    },
    {
      "t": "2026-12-24T18:49:27+03:00",
      "k": "ticket",
      "ids": [
        "01"
      ],
      "act": "start"
    },
    {
      "t": "2026-12-24T18:51:33+03:00",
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
      "t": "2026-12-24T18:51:39+03:00",
      "k": "ticket",
      "ids": [
        "02"
      ],
      "act": "start"
    },
    {
      "t": "2026-12-24T18:52:42+03:00",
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
      "t": "2026-12-24T18:52:47+03:00",
      "k": "stage",
      "id": "review",
      "act": "skip",
      "note": "прямая проверка по коду и сборке 4.0.0.27"
    },
    {
      "t": "2026-12-24T18:52:51+03:00",
      "k": "stage",
      "id": "final",
      "act": "start"
    },
    {
      "t": "2026-12-24T18:52:55+03:00",
      "k": "gate",
      "g": "G4",
      "ok": true,
      "checked": 6,
      "matched": 6
    },
    {
      "t": "2026-12-24T18:52:59+03:00",
      "k": "finish",
      "result": "Трей FireWall/Proxy, время действия правил, кнопка LAN, InheritToChildren и редизайн Фаервол и Hosts готовы (4.0.0.27)",
      "problems": 0
    }
  ],
  "reqList": [
    {
      "id": "R01",
      "text": "«Нужно исправить кнопки в контекстном меню в трее, там просто надпись FireWall, хотя должны быть полноценные настройки для FireWall (Нужно повторять за TinyWall, а именно: 1. Добавить кнопку показать соединения (которая будет открывать ПО…",
      "status": "done"
    },
    {
      "id": "R02",
      "text": "«и настройки для управления проксированием (1. Выбор режима проксирования белый список или чёрный список, 2. Выбор режима прокси миксед системное прокси или тан)»",
      "status": "done"
    },
    {
      "id": "R03",
      "text": "«Добавить для правил настройку времени действия (по аналогии с TinyWall) то есть например Постоянное, До перезагрузки (ПО, и отдельно ПК), на определённые промежутки времени как в TinyWall»",
      "status": "done"
    },
    {
      "id": "R04",
      "text": "«В настройках правил FireWall нету кнопки разрешить локальные адреса (LAN)(Не минуя остальные правила, что бы через прокси или singbox нельзя было обойти правила) для ПО»",
      "status": "done"
    },
    {
      "id": "R05",
      "text": "«Нету кнопки для того что бы разрешить теже правила для дочерних процессов разрешённого ПО»",
      "status": "done"
    },
    {
      "id": "R06",
      "text": "«Необходимо в настройках исправить/улучшить раздел \"Фаервол и Hosts\", ибо этот раздел не красивый с точки зрения UI и не удобный с точки зрения UX»",
      "status": "done"
    }
  ],
  "gates": {
    "G1": {
      "ok": true,
      "at": "2026-12-24T18:48:56+03:00",
      "open": 0,
      "total": 6
    },
    "G2": {
      "ok": true,
      "at": "2026-12-24T18:48:59+03:00",
      "found": 0,
      "fixed": 0,
      "deferred": 0
    },
    "G3": {
      "ok": true,
      "at": "2026-12-24T18:49:15+03:00",
      "problems": 0
    },
    "G4": {
      "ok": true,
      "at": "2026-12-24T18:52:55+03:00",
      "checked": 6,
      "matched": 6
    }
  },
  "result": "Трей FireWall/Proxy, время действия правил, кнопка LAN, InheritToChildren и редизайн Фаервол и Hosts готовы (4.0.0.27)",
  "blindRounds": 1
}
