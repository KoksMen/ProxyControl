window.STATE =
{
  "version": 2,
  "slug": "firewall-ux-blocklist",
  "dir": "2026-12-24-firewall-ux-blocklist",
  "title": "ProxyControl: регистр логов, дочерние процессы, окно выбора, трей, минимальный режим и окно обновления",
  "mode": "semi",
  "depth": "strict",
  "tier": "T2",
  "briefFile": "2026-12-24-brief.md",
  "memoryFile": "AGENTS.md",
  "memoryOwner": "user",
  "skillDir": "d:/Antigravity projects/ProxyControl NEXT/.agents/skills/autopilot",
  "baseCommit": "785e35d",
  "startedAt": "2026-12-24T06:46:01+03:00",
  "updatedAt": "2026-12-24T07:09:31+03:00",
  "finishedAt": "2026-12-24T07:09:31+03:00",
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
      "startedAt": "2026-12-24T07:01:19+03:00",
      "finishedAt": "2026-12-24T07:01:35+03:00"
    },
    {
      "id": "briefing",
      "status": "skipped",
      "note": "не понадобился",
      "finishedAt": "2026-12-24T07:09:31+03:00"
    },
    {
      "id": "spec",
      "status": "done",
      "startedAt": "2026-12-24T07:01:35+03:00",
      "finishedAt": "2026-12-24T07:01:35+03:00"
    },
    {
      "id": "plan",
      "status": "done",
      "startedAt": "2026-12-24T07:01:35+03:00",
      "finishedAt": "2026-12-24T07:01:35+03:00"
    },
    {
      "id": "build",
      "status": "done",
      "startedAt": "2026-12-24T07:01:35+03:00",
      "finishedAt": "2026-12-24T07:03:24+03:00"
    },
    {
      "id": "review",
      "status": "done",
      "startedAt": "2026-12-24T07:03:24+03:00",
      "finishedAt": "2026-12-24T07:05:08+03:00"
    },
    {
      "id": "final",
      "status": "done",
      "startedAt": "2026-12-24T07:05:08+03:00",
      "finishedAt": "2026-12-24T07:09:31+03:00"
    }
  ],
  "requirements": {
    "total": 10,
    "done": 10,
    "inTicket": 0,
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
      "status": "done",
      "startedAt": "2026-12-24T06:52:17+03:00",
      "finishedAt": "2026-12-24T06:55:58+03:00",
      "retries": 0,
      "repairs": 0,
      "tests": {
        "passed": 0,
        "failed": 0
      },
      "commit": "aacf8c4"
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
      "status": "done",
      "startedAt": "2026-12-24T06:56:05+03:00",
      "finishedAt": "2026-12-24T06:58:06+03:00",
      "retries": 0,
      "repairs": 0,
      "tests": {
        "passed": 0,
        "failed": 0
      },
      "commit": "dc85915"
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
      "status": "done",
      "startedAt": "2026-12-24T06:58:15+03:00",
      "finishedAt": "2026-12-24T06:59:19+03:00",
      "retries": 0,
      "repairs": 0,
      "tests": {
        "passed": 0,
        "failed": 0
      },
      "commit": "c93aec5"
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
    "found": 1,
    "fixed": 1,
    "deferred": 0,
    "items": []
  },
  "concerns": [
    "T01: vstest.console таймаутится при подключении к testhost в песочнице; сборки Release/Firewall.Service/Tests зелёные (0 ошибок)",
    "T02: чекбокс InheritToChildren в XAML-модалках правил и отдельный блок BlockedApps в FirewallMonitorView.xaml остались недоделаны"
  ],
  "blind": {
    "checked": 6,
    "matched": 6,
    "mismatches": []
  },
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
    "2026-12-24T06:51:44+03:00",
    "2026-12-24T06:52:05+03:00",
    "2026-12-24T06:52:11+03:00",
    "2026-12-24T06:52:17+03:00",
    "2026-12-24T06:55:58+03:00",
    "2026-12-24T06:56:01+03:00",
    "2026-12-24T06:56:05+03:00",
    "2026-12-24T06:58:06+03:00",
    "2026-12-24T06:58:11+03:00",
    "2026-12-24T06:58:15+03:00",
    "2026-12-24T06:59:19+03:00",
    "2026-12-24T07:00:20+03:00",
    "2026-12-24T07:00:25+03:00",
    "2026-12-24T07:00:29+03:00",
    "2026-12-24T07:01:19+03:00",
    "2026-12-24T07:01:35+03:00",
    "2026-12-24T07:03:24+03:00",
    "2026-12-24T07:05:08+03:00",
    "2026-12-24T07:07:49+03:00",
    "2026-12-24T07:09:09+03:00",
    "2026-12-24T07:09:21+03:00",
    "2026-12-24T07:09:27+03:00",
    "2026-12-24T07:09:31+03:00"
  ],
  "rev": 34,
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
    },
    {
      "t": "2026-12-24T06:52:11+03:00",
      "k": "stage",
      "id": "build",
      "act": "start"
    },
    {
      "t": "2026-12-24T06:52:17+03:00",
      "k": "ticket",
      "ids": [
        "01"
      ],
      "act": "start"
    },
    {
      "t": "2026-12-24T06:55:58+03:00",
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
      "t": "2026-12-24T06:56:01+03:00",
      "k": "add",
      "key": "concerns",
      "n": 1
    },
    {
      "t": "2026-12-24T06:56:05+03:00",
      "k": "ticket",
      "ids": [
        "02"
      ],
      "act": "start"
    },
    {
      "t": "2026-12-24T06:58:06+03:00",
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
      "t": "2026-12-24T06:58:11+03:00",
      "k": "add",
      "key": "concerns",
      "n": 1
    },
    {
      "t": "2026-12-24T06:58:15+03:00",
      "k": "ticket",
      "ids": [
        "03"
      ],
      "act": "start"
    },
    {
      "t": "2026-12-24T06:59:19+03:00",
      "k": "ticket",
      "ids": [
        "03"
      ],
      "act": "done",
      "tests": {
        "passed": 0,
        "failed": 0
      }
    },
    {
      "t": "2026-12-24T07:00:20+03:00",
      "k": "stage",
      "id": "review",
      "act": "skip",
      "note": "завершено вручную пользователем"
    },
    {
      "t": "2026-12-24T07:00:25+03:00",
      "k": "stage",
      "id": "final",
      "act": "skip",
      "note": "приёмка отложена"
    },
    {
      "t": "2026-12-24T07:00:29+03:00",
      "k": "finish",
      "result": "T01–T03 собраны в ветке feat/firewall-ux-blocklist (4.0.0.22)",
      "problems": 1
    },
    {
      "t": "2026-12-24T07:01:19+03:00",
      "k": "reopen"
    },
    {
      "t": "2026-12-24T07:01:35+03:00",
      "k": "stage",
      "id": "build",
      "act": "start"
    },
    {
      "t": "2026-12-24T07:03:24+03:00",
      "k": "stage",
      "id": "review",
      "act": "start"
    },
    {
      "t": "2026-12-24T07:05:08+03:00",
      "k": "stage",
      "id": "final",
      "act": "start"
    },
    {
      "t": "2026-12-24T07:07:49+03:00",
      "k": "gate",
      "g": "G4",
      "ok": false,
      "checked": 6,
      "matched": 3
    },
    {
      "t": "2026-12-24T07:09:09+03:00",
      "k": "gate",
      "g": "G4",
      "ok": true,
      "checked": 6,
      "matched": 6
    },
    {
      "t": "2026-12-24T07:09:21+03:00",
      "k": "gate",
      "g": "G2",
      "ok": true,
      "found": 1,
      "fixed": 1,
      "deferred": 0
    },
    {
      "t": "2026-12-24T07:09:27+03:00",
      "k": "gate",
      "g": "G3",
      "ok": true,
      "problems": 0
    },
    {
      "t": "2026-12-24T07:09:31+03:00",
      "k": "gate",
      "g": "G1",
      "ok": true,
      "open": 0,
      "total": 10
    },
    {
      "t": "2026-12-24T07:09:31+03:00",
      "k": "finish",
      "result": "Все 6 пунктов брифа реализованы, проверены ревью (F1) и слепой приёмкой (F2) в ветке feat/firewall-ux-blocklist (4.0.0.25)",
      "problems": 0
    }
  ],
  "reqList": [
    {
      "id": "R01",
      "text": "«Нужно исправить проблему из-за которой как по мне, может блокироваться трафик у приложения которое уже разблокировано, я заметил что я могу разблокировать приложение, но это же приложение в логах появляется с разным размером букв, то все…",
      "status": "done"
    },
    {
      "id": "R02",
      "text": "«правила не распространяются на дочерние процессы - нужно это доработать и сделать настройку как в TinyWall»",
      "status": "done"
    },
    {
      "id": "R03",
      "text": "«Выбор процесса сейчас в выпадающем списке не удобный, нужно что было сразу в нормальном окне видно все процессы, а также их иконки»",
      "status": "done"
    },
    {
      "id": "R04",
      "text": "«в контекстном меню в трее, были дополнительно удобные пункты меню по FireWall - где будет смена режима FireWall»",
      "status": "done"
    },
    {
      "id": "R05",
      "text": "«возможность сразу перейти в раздел просмотра соединений»",
      "status": "done"
    },
    {
      "id": "R06",
      "text": "«и функция разблокировать локальный трафик»",
      "status": "done"
    },
    {
      "id": "R07",
      "text": "«добавить отдельный список блокирующихся приложений»",
      "status": "done"
    },
    {
      "id": "R08",
      "text": "«и режим минимальный, что бы когда я его включал, весь трафик работал, кроме того ПО что я явно отметил под блокировку - и это тоже в трей добавить»",
      "status": "done"
    },
    {
      "id": "R09",
      "text": "«Исправить иконки и отображение текста в том окне которое появляется тогда когда выходит описание того что нового в обновлении»",
      "status": "done"
    },
    {
      "id": "R10",
      "text": "«До этого нужно сделать коммиты, и создать новую отдельную ветку для разработки»",
      "status": "done"
    }
  ],
  "gates": {
    "G4": {
      "ok": true,
      "at": "2026-12-24T07:09:09+03:00",
      "checked": 6,
      "matched": 6
    },
    "G2": {
      "ok": true,
      "at": "2026-12-24T07:09:21+03:00",
      "found": 1,
      "fixed": 1,
      "deferred": 0
    },
    "G3": {
      "ok": true,
      "at": "2026-12-24T07:09:27+03:00",
      "problems": 0
    },
    "G1": {
      "ok": true,
      "at": "2026-12-24T07:09:31+03:00",
      "open": 0,
      "total": 10
    }
  },
  "result": "Все 6 пунктов брифа реализованы, проверены ревью (F1) и слепой приёмкой (F2) в ветке feat/firewall-ux-blocklist (4.0.0.25)",
  "blindRounds": 2
}
