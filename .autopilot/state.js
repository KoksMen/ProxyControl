window.STATE =
{
  "version": 2,
  "slug": "firewall-ux-blocklist",
  "dir": "2026-12-24-firewall-ux-blocklist--wip",
  "title": "ProxyControl: регистр логов, дочерние процессы, окно выбора, трей, минимальный режим и окно обновления",
  "mode": "semi",
  "depth": "strict",
  "tier": "T2",
  "briefFile": "2026-12-24-brief.md",
  "memoryFile": "AGENTS.md",
  "memoryOwner": "user",
  "skillDir": "d:/Antigravity projects/ProxyControl NEXT/.agents/skills/autopilot",
  "baseCommit": null,
  "startedAt": "2026-12-24T06:46:01+03:00",
  "updatedAt": "2026-12-24T06:51:44+03:00",
  "finishedAt": null,
  "stages": [
    {
      "id": "preflight",
      "status": "done",
      "startedAt": "2026-12-24T06:46:01+03:00",
      "finishedAt": "2026-12-24T06:46:10+03:00"
    },
    {
      "id": "manifest",
      "status": "done",
      "startedAt": "2026-12-24T06:46:10+03:00",
      "finishedAt": "2026-12-24T06:46:30+03:00"
    },
    {
      "id": "briefing",
      "status": "skipped",
      "startedAt": "2026-12-24T06:46:30+03:00",
      "finishedAt": "2026-12-24T06:46:38+03:00",
      "note": "вопросов не потребовалось"
    },
    {
      "id": "spec",
      "status": "done",
      "startedAt": "2026-12-24T06:46:44+03:00",
      "finishedAt": "2026-12-24T06:51:14+03:00"
    },
    {
      "id": "plan",
      "status": "active",
      "startedAt": "2026-12-24T06:51:14+03:00"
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
    "total": 10,
    "done": 1,
    "inTicket": 9,
    "inSpec": 0,
    "placeholder": 0,
    "deferred": 0,
    "dropped": 0
  },
  "tickets": [
    {
      "id": "01",
      "title": "Ядро: регистр путей, режим Minimal, локальный трафик и наследование дочерних процессов",
      "requirements": [
        "R01",
        "R02",
        "R06",
        "R08"
      ],
      "blockedBy": [],
      "wave": 1,
      "zone": [
        "src/ProxyControl.Contracts/",
        "src/ProxyControl.Domain/",
        "src/ProxyControl.Policy/",
        "src/ProxyControl.Cores/",
        "src/ProxyControl.Network.Service/",
        "src/ProxyControl.Firewall.Wfp/",
        "src/ProxyControl.Firewall.Service/",
        "ProxyControl/Services/TrafficMonitorService.cs",
        "ProxyControl/Models/SaveData.cs",
        "ProxyControl/Models/RuleModels.cs",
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
      "title": "UI: окно выбора процесса с иконками, список блок-листа, Minimal и меню в трее",
      "requirements": [
        "R02",
        "R03",
        "R04",
        "R05",
        "R06",
        "R07",
        "R08"
      ],
      "blockedBy": [
        "01"
      ],
      "wave": 2,
      "zone": [
        "ProxyControl/Views/ProcessPickerWindow.xaml",
        "ProxyControl/Views/ProcessPickerWindow.xaml.cs",
        "ProxyControl/Views/FirewallMonitorView.xaml",
        "ProxyControl/Views/FirewallMonitorView.xaml.cs",
        "ProxyControl/ViewModels/FirewallMonitorViewModel.cs",
        "ProxyControl/ViewModels/MainViewModel.cs",
        "ProxyControl/Services/UiPolicySynchronizer.cs",
        "ProxyControl/Services/ProcessCatalogService.cs",
        "ProxyControl/MainWindow.xaml",
        "ProxyControl/Resources/Strings.resx",
        "ProxyControl/Resources/Strings.ru.resx"
      ],
      "review": "нет",
      "model": "обычная",
      "status": "pending",
      "retries": 0,
      "repairs": 0
    },
    {
      "id": "03",
      "title": "Окно «Что нового» и уведомление об обновлении: иконки и отображение текста",
      "requirements": [
        "R09"
      ],
      "blockedBy": [
        "02"
      ],
      "wave": 3,
      "zone": [
        "ProxyControl/MainWindow.xaml",
        "ProxyControl/Views/UpdateToast.xaml",
        "ProxyControl/Services/ChangelogService.cs"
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
    "found": 1,
    "fixed": 1,
    "deferred": 0,
    "items": []
  },
  "concerns": [],
  "blind": null,
  "beats": [
    "2026-12-24T06:46:01+03:00",
    "2026-12-24T06:46:10+03:00",
    "2026-12-24T06:46:24+03:00",
    "2026-12-24T06:46:30+03:00",
    "2026-12-24T06:46:38+03:00",
    "2026-12-24T06:46:44+03:00",
    "2026-12-24T06:51:08+03:00",
    "2026-12-24T06:51:14+03:00",
    "2026-12-24T06:51:32+03:00",
    "2026-12-24T06:51:38+03:00",
    "2026-12-24T06:51:44+03:00"
  ],
  "rev": 12,
  "waiting": null,
  "waits": [],
  "log": [
    {
      "t": "2026-12-24T06:46:01+03:00",
      "k": "init"
    },
    {
      "t": "2026-12-24T06:46:10+03:00",
      "k": "stage",
      "id": "manifest",
      "act": "start"
    },
    {
      "t": "2026-12-24T06:46:30+03:00",
      "k": "stage",
      "id": "briefing",
      "act": "start"
    },
    {
      "t": "2026-12-24T06:46:38+03:00",
      "k": "stage",
      "id": "briefing",
      "act": "skip",
      "note": "вопросов не потребовалось"
    },
    {
      "t": "2026-12-24T06:46:44+03:00",
      "k": "gate",
      "g": "G1",
      "ok": false,
      "open": 9,
      "total": 10
    },
    {
      "t": "2026-12-24T06:46:44+03:00",
      "k": "stage",
      "id": "spec",
      "act": "start"
    },
    {
      "t": "2026-12-24T06:51:08+03:00",
      "k": "gate",
      "g": "G2",
      "ok": true,
      "found": 1,
      "fixed": 1,
      "deferred": 0
    },
    {
      "t": "2026-12-24T06:51:08+03:00",
      "k": "gate",
      "g": "G1",
      "ok": true,
      "open": 0,
      "total": 10
    },
    {
      "t": "2026-12-24T06:51:14+03:00",
      "k": "stage",
      "id": "plan",
      "act": "start"
    },
    {
      "t": "2026-12-24T06:51:32+03:00",
      "k": "tier",
      "v": "T2"
    },
    {
      "t": "2026-12-24T06:51:38+03:00",
      "k": "tickets",
      "n": 3
    },
    {
      "t": "2026-12-24T06:51:44+03:00",
      "k": "gate",
      "g": "G3",
      "ok": true,
      "problems": 0
    }
  ],
  "reqList": [
    {
      "id": "R01",
      "text": "«Нужно исправить проблему из-за которой как по мне, может блокироваться трафик у приложения которое уже разблокировано, я заметил что я могу разблокировать приложение, но это же приложение в логах появляется с разным размером букв, то все…",
      "status": "in-ticket"
    },
    {
      "id": "R02",
      "text": "«правила не распространяются на дочерние процессы - нужно это доработать и сделать настройку как в TinyWall»",
      "status": "in-ticket"
    },
    {
      "id": "R03",
      "text": "«Выбор процесса сейчас в выпадающем списке не удобный, нужно что было сразу в нормальном окне видно все процессы, а также их иконки»",
      "status": "in-ticket"
    },
    {
      "id": "R04",
      "text": "«в контекстном меню в трее, были дополнительно удобные пункты меню по FireWall - где будет смена режима FireWall»",
      "status": "in-ticket"
    },
    {
      "id": "R05",
      "text": "«возможность сразу перейти в раздел просмотра соединений»",
      "status": "in-ticket"
    },
    {
      "id": "R06",
      "text": "«и функция разблокировать локальный трафик»",
      "status": "in-ticket"
    },
    {
      "id": "R07",
      "text": "«добавить отдельный список блокирующихся приложений»",
      "status": "in-ticket"
    },
    {
      "id": "R08",
      "text": "«и режим минимальный, что бы когда я его включал, весь трафик работал, кроме того ПО что я явно отметил под блокировку - и это тоже в трей добавить»",
      "status": "in-ticket"
    },
    {
      "id": "R09",
      "text": "«Исправить иконки и отображение текста в том окне которое появляется тогда когда выходит описание того что нового в обновлении»",
      "status": "in-ticket"
    },
    {
      "id": "R10",
      "text": "«До этого нужно сделать коммиты, и создать новую отдельную ветку для разработки»",
      "status": "done"
    }
  ],
  "gates": {
    "G1": {
      "ok": true,
      "at": "2026-12-24T06:51:08+03:00",
      "open": 0,
      "total": 10
    },
    "G2": {
      "ok": true,
      "at": "2026-12-24T06:51:08+03:00",
      "found": 1,
      "fixed": 1,
      "deferred": 0
    },
    "G3": {
      "ok": true,
      "at": "2026-12-24T06:51:44+03:00",
      "problems": 0
    }
  },
  "result": null
}
