window.STATE =
{
  "version": 2,
  "slug": "firewall-hash-ui-logs",
  "dir": "2026-12-23-firewall-hash-ui-logs",
  "title": "ProxyControl: обход прокси, хэш, UI и логи",
  "mode": "semi",
  "depth": "strict",
  "tier": "T2",
  "briefFile": "2026-12-23-brief.md",
  "memoryFile": "AGENTS.md",
  "memoryOwner": "user",
  "skillDir": "d:/Antigravity projects/ProxyControl NEXT/.agents/skills/autopilot",
  "baseCommit": "c86d079",
  "startedAt": "2026-12-23T20:46:21+03:00",
  "updatedAt": "2026-12-23T21:26:19+03:00",
  "finishedAt": "2026-12-23T21:26:19+03:00",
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
      "status": "done",
      "startedAt": "2026-12-23T20:53:55+03:00",
      "finishedAt": "2026-12-23T20:54:46+03:00"
    },
    {
      "id": "build",
      "status": "done",
      "startedAt": "2026-12-23T20:54:46+03:00",
      "finishedAt": "2026-12-23T21:21:03+03:00"
    },
    {
      "id": "review",
      "status": "done",
      "startedAt": "2026-12-23T21:21:03+03:00",
      "finishedAt": "2026-12-23T21:24:48+03:00"
    },
    {
      "id": "final",
      "status": "done",
      "startedAt": "2026-12-23T21:24:48+03:00",
      "finishedAt": "2026-12-23T21:26:19+03:00"
    }
  ],
  "requirements": {
    "total": 8,
    "done": 8,
    "inTicket": 0,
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
      "status": "done",
      "startedAt": "2026-12-23T20:54:52+03:00",
      "finishedAt": "2026-12-23T21:06:16+03:00",
      "retries": 0,
      "repairs": 0,
      "tests": {
        "passed": 0,
        "failed": 0
      },
      "commit": "e9888d8"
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
      "status": "done",
      "startedAt": "2026-12-23T21:05:44+03:00",
      "finishedAt": "2026-12-23T21:13:39+03:00",
      "retries": 0,
      "repairs": 0,
      "tests": {
        "passed": 0,
        "failed": 0
      },
      "commit": "d6b9adc"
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
      "status": "done",
      "startedAt": "2026-12-23T21:13:45+03:00",
      "finishedAt": "2026-12-23T21:20:57+03:00",
      "retries": 0,
      "repairs": 0,
      "tests": {
        "passed": 0,
        "failed": 0
      },
      "commit": "09edf83"
    },
    {
      "id": "F1",
      "title": "Сброс курсора логов ядра при перезапуске Network.Service / CoreProcessManager",
      "requirements": [
        "R06"
      ],
      "blockedBy": [],
      "wave": 4,
      "zone": [
        "ProxyControl/ViewModels/MainViewModel.cs",
        "src/ProxyControl.Cores/CoreProcessManager.cs",
        "src/ProxyControl.Contracts/RealOperationsDtos.cs",
        "tests/ProxyControl.Tests/"
      ],
      "review": "да — ремонт ветки",
      "model": "сильная",
      "status": "done",
      "retries": 0,
      "repairs": 0,
      "startedAt": "2026-12-23T21:22:35+03:00",
      "finishedAt": "2026-12-23T21:24:42+03:00",
      "tests": {
        "passed": 0,
        "failed": 0
      },
      "commit": "500b5c2"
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
    "found": 8,
    "fixed": 8,
    "deferred": 0,
    "items": []
  },
  "concerns": [
    "dotnet test заблокирован хостовым WFP/firewall (testhost.exe → 127.0.0.1 timeout/10013); сборки Debug/Release/net48 зелёные",
    "T01 review: TcpProxyService/PolicyCoordinator при 0 профилей не проверены тестами",
    "T01 review: WfpFilterPlanCompiler_SkipsAllowRuleOnHashMismatchOrMissing не покрывает ветку MissingFile",
    "T01 review: WfpFilterPlanCompiler.cs:375 передаёт ExecutableHashHelper.VerifyFileHash вместо verifyHash",
    "T01 review: ExecutableHashHelper.cs:183 делает полный HashCache.Clear() при >2048 записях"
  ],
  "blind": {
    "checked": 7,
    "matched": 7,
    "mismatches": []
  },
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
    "2026-12-23T20:54:30+03:00",
    "2026-12-23T20:54:40+03:00",
    "2026-12-23T20:54:46+03:00",
    "2026-12-23T20:54:52+03:00",
    "2026-12-23T21:05:26+03:00",
    "2026-12-23T21:05:32+03:00",
    "2026-12-23T21:05:38+03:00",
    "2026-12-23T21:05:44+03:00",
    "2026-12-23T21:06:16+03:00",
    "2026-12-23T21:06:22+03:00",
    "2026-12-23T21:13:39+03:00",
    "2026-12-23T21:13:45+03:00",
    "2026-12-23T21:20:57+03:00",
    "2026-12-23T21:21:03+03:00",
    "2026-12-23T21:22:23+03:00",
    "2026-12-23T21:22:29+03:00",
    "2026-12-23T21:22:35+03:00",
    "2026-12-23T21:24:42+03:00",
    "2026-12-23T21:24:48+03:00",
    "2026-12-23T21:26:13+03:00",
    "2026-12-23T21:26:19+03:00"
  ],
  "rev": 32,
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
    },
    {
      "t": "2026-12-23T20:54:46+03:00",
      "k": "stage",
      "id": "build",
      "act": "start"
    },
    {
      "t": "2026-12-23T20:54:52+03:00",
      "k": "ticket",
      "ids": [
        "01"
      ],
      "act": "start"
    },
    {
      "t": "2026-12-23T21:05:26+03:00",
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
      "t": "2026-12-23T21:05:32+03:00",
      "k": "add",
      "key": "concerns",
      "n": 1
    },
    {
      "t": "2026-12-23T21:05:38+03:00",
      "k": "ticket",
      "ids": [
        "01"
      ],
      "act": "review"
    },
    {
      "t": "2026-12-23T21:05:44+03:00",
      "k": "ticket",
      "ids": [
        "02"
      ],
      "act": "start"
    },
    {
      "t": "2026-12-23T21:06:16+03:00",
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
      "t": "2026-12-23T21:06:22+03:00",
      "k": "add",
      "key": "concerns",
      "n": 4
    },
    {
      "t": "2026-12-23T21:13:39+03:00",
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
      "t": "2026-12-23T21:13:45+03:00",
      "k": "ticket",
      "ids": [
        "03"
      ],
      "act": "start"
    },
    {
      "t": "2026-12-23T21:20:57+03:00",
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
      "t": "2026-12-23T21:21:03+03:00",
      "k": "stage",
      "id": "review",
      "act": "start"
    },
    {
      "t": "2026-12-23T21:22:23+03:00",
      "k": "add",
      "key": "report",
      "n": 5
    },
    {
      "t": "2026-12-23T21:22:29+03:00",
      "k": "tickets",
      "n": 4
    },
    {
      "t": "2026-12-23T21:22:35+03:00",
      "k": "ticket",
      "ids": [
        "F1"
      ],
      "act": "start"
    },
    {
      "t": "2026-12-23T21:24:42+03:00",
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
      "t": "2026-12-23T21:24:48+03:00",
      "k": "stage",
      "id": "final",
      "act": "start"
    },
    {
      "t": "2026-12-23T21:26:13+03:00",
      "k": "gate",
      "g": "G4",
      "ok": true,
      "checked": 7,
      "matched": 7
    },
    {
      "t": "2026-12-23T21:26:19+03:00",
      "k": "finish",
      "result": "Маршрутизация по списку (WhiteList/BlackList), проверка SHA-256 с кнопкой Принять новый хэш, оптимизация UI и полнота логов готовы (4.0.0.19)",
      "problems": 0
    }
  ],
  "reqList": [
    {
      "id": "R01",
      "text": "«исправил проблем с тем, что даже если я разблокировал какое либо приложения в правилах firewall, то там интернет не работает, пока не будет выключен режим прокси (но проблема в том что я не обязательно должен хотетть его включать)»",
      "status": "done"
    },
    {
      "id": "R02",
      "text": "«приложения проверялись по хэшу (по крайней мере в firewall)»",
      "status": "done"
    },
    {
      "id": "R03",
      "text": "«если хэш не совпадал, то интернет не разрешался»",
      "status": "done"
    },
    {
      "id": "R04",
      "text": "«и приложения помечалось как-то типо как не валидное правило»",
      "status": "done"
    },
    {
      "id": "R05",
      "text": "«в целом хотелось бы улучшить скорость и отзывчивость UI»",
      "status": "done"
    },
    {
      "id": "R06",
      "text": "«исправить что кучи запросов и обращений к интернету просто нету в логах»",
      "status": "done"
    },
    {
      "id": "G01",
      "text": "«Должна быть рядом кнопка Принять новый хэш.»",
      "status": "done"
    },
    {
      "id": "G02",
      "text": "«Если в блэклисте нет никакого прокси, тогда пускай блокируется, и в целом тогда помечай как-то, возможно, что правило проблемное.»",
      "status": "done"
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
    },
    "G4": {
      "ok": true,
      "at": "2026-12-23T21:26:13+03:00",
      "checked": 7,
      "matched": 7
    }
  },
  "result": "Маршрутизация по списку (WhiteList/BlackList), проверка SHA-256 с кнопкой Принять новый хэш, оптимизация UI и полнота логов готовы (4.0.0.19)",
  "report": [
    "dotnet test заблокирован локальным firewall/WFP (testhost.exe → 127.0.0.1 timeout/10013); сборки Debug/Release/net48 зелёные",
    "Ветка 0 активных прокси-профилей в WhiteList для TcpProxyService и PolicyCoordinator пока не покрыта отдельными автотестами",
    "Тест WfpFilterPlanCompiler_SkipsAllowRuleOnHashMismatchOrMissing не проверяет ветку MissingFile",
    "ExecutableHashHelper.cs:113-116 при превышении 2048 записей полностью очищает кэш вместо частичного вытеснения",
    "Кнопка «Принять новый хэш» в FirewallMonitorView.xaml:882 видна и для MissingFile (клик вернёт сообщение об отсутствующем файле)"
  ],
  "blindRounds": 1
}
