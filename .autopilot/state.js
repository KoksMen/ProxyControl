window.STATE =
{
  "version": 2,
  "slug": "audit-fw-proxy-ui-ux",
  "dir": "2026-12-30-audit-fw-proxy-ui-ux--wip",
  "title": "Аудит и исправление проблем FireWall, Прокси и понятности UI",
  "mode": "semi",
  "depth": "deep",
  "tier": "T2",
  "briefFile": "2026-12-30-brief.md",
  "memoryFile": "AGENTS.md",
  "memoryOwner": "user",
  "skillDir": "D:/Antigravity-Projects/ProxyControl-NEXT/.agents/skills/autopilot",
  "baseCommit": null,
  "startedAt": "2026-12-30T13:18:16+03:00",
  "updatedAt": "2026-12-30T13:54:32+03:00",
  "finishedAt": null,
  "stages": [
    {
      "id": "preflight",
      "status": "done",
      "startedAt": "2026-12-30T13:18:16+03:00",
      "finishedAt": "2026-12-30T13:18:42+03:00"
    },
    {
      "id": "manifest",
      "status": "done",
      "startedAt": "2026-12-30T13:18:42+03:00",
      "finishedAt": "2026-12-30T13:18:55+03:00"
    },
    {
      "id": "briefing",
      "status": "done",
      "startedAt": "2026-12-30T13:18:55+03:00",
      "finishedAt": "2026-12-30T13:21:12+03:00"
    },
    {
      "id": "spec",
      "status": "done",
      "startedAt": "2026-12-30T13:21:12+03:00",
      "finishedAt": "2026-12-30T13:53:06+03:00"
    },
    {
      "id": "plan",
      "status": "done",
      "startedAt": "2026-12-30T13:53:06+03:00",
      "finishedAt": "2026-12-30T13:53:41+03:00"
    },
    {
      "id": "build",
      "status": "active",
      "startedAt": "2026-12-30T13:53:41+03:00"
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
    "total": 21,
    "done": 0,
    "inTicket": 19,
    "inSpec": 0,
    "placeholder": 0,
    "deferred": 2,
    "dropped": 0
  },
  "tickets": [
    {
      "id": "01",
      "title": "Исправления логики FireWall и монитора соединений",
      "requirements": [
        "R01",
        "R03",
        "R04",
        "R05"
      ],
      "blockedBy": [],
      "wave": 1,
      "zone": [
        "src/ProxyControl.Policy/",
        "src/ProxyControl.Contracts/WfpFilterPlanCompiler.cs",
        "ProxyControl/Services/LiveOsConnectionScanner.cs",
        "ProxyControl/Views/Hub/HubFirewallPanel.xaml.cs",
        "ProxyControl/ViewModels/FirewallMonitorViewModel.cs",
        "ProxyControl/ViewModels/MainViewModel.cs",
        "Directory.Build.props",
        "tests/ProxyControl.Tests/"
      ],
      "review": "да — фундамент",
      "model": "сильная",
      "status": "in-progress",
      "startedAt": "2026-12-30T13:54:09+03:00",
      "retries": 0,
      "repairs": 0
    },
    {
      "id": "02",
      "title": "Исправления Прокси, ядер sing-box/Xray и DNS",
      "requirements": [
        "R06",
        "R07",
        "R09",
        "R10",
        "R11",
        "R12"
      ],
      "blockedBy": [
        "01"
      ],
      "wave": 2,
      "zone": [
        "src/ProxyControl.Cores/SingBoxConfigGenerator.cs",
        "src/ProxyControl.Cores/XrayConfigGenerator.cs",
        "src/ProxyControl.Cores/CorePolicyCompilationHelper.cs",
        "src/ProxyControl.Network.Service/PolicyCoordinator.cs",
        "ProxyControl/Services/TcpProxyService.cs",
        "ProxyControl/ViewModels/MainViewModel.cs",
        "Directory.Build.props",
        "tests/ProxyControl.Tests/"
      ],
      "review": "нет",
      "model": "сильная",
      "status": "pending",
      "retries": 0,
      "repairs": 0
    },
    {
      "id": "03",
      "title": "Понятность интерфейса, плашка «Применить», DoH и переводы",
      "requirements": [
        "R13",
        "R14",
        "R15",
        "R16"
      ],
      "blockedBy": [
        "02"
      ],
      "wave": 3,
      "zone": [
        "ProxyControl/Views/Hub/HubWindow.xaml",
        "ProxyControl/Views/Hub/HubRulesPanel.xaml",
        "ProxyControl/Views/Hub/HubSettingsPanel.xaml",
        "ProxyControl/Views/Hub/HubProxiesPanel.xaml",
        "ProxyControl/Views/Hub/HubActivityPanel.xaml",
        "ProxyControl/Views/Hub/HubLogsPanel.xaml",
        "ProxyControl/Resources/Strings.resx",
        "ProxyControl/Resources/Strings.ru.resx",
        "ProxyControl/ViewModels/MainViewModel.cs",
        "Directory.Build.props"
      ],
      "review": "нет",
      "model": "обычная",
      "status": "pending",
      "retries": 0,
      "repairs": 0
    },
    {
      "id": "04",
      "title": "Флаг страны у прокси, окна объяснений, скролл событий и ровные бейджи",
      "requirements": [
        "G01",
        "G02",
        "G03",
        "G04",
        "G05"
      ],
      "blockedBy": [
        "03"
      ],
      "wave": 4,
      "zone": [
        "ProxyControl/Views/Hub/HubProxiesPanel.xaml",
        "ProxyControl/Views/Hub/HubProxiesPanel.xaml.cs",
        "ProxyControl/Views/Hub/HubFirewallPanel.xaml",
        "ProxyControl/Views/Hub/HubFirewallPanel.xaml.cs",
        "ProxyControl/Views/Hub/HubActivityPanel.xaml",
        "ProxyControl/Views/Hub/HubLogsPanel.xaml",
        "ProxyControl/Views/Hub/HubRulesPanel.xaml",
        "ProxyControl/ViewModels/FirewallMonitorViewModel.cs",
        "ProxyControl/Models/",
        "ProxyControl/Resources/Strings.resx",
        "ProxyControl/Resources/Strings.ru.resx",
        "Directory.Build.props"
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
    "found": 5,
    "fixed": 5,
    "deferred": 0,
    "items": [
      "G01: гарантировать отображение флага страны (эмодзи/иконка)",
      "R09: показ плашки Нужно применить при смене режима FireWall в TUN/Mixed",
      "G03: фиксировать позицию скролла при VerticalOffset > 0",
      "G04: кликабельный баннер/тост пропущенного правила",
      "R11: явный отказ 403/SOCKS5 вместо прямого соединения"
    ]
  },
  "concerns": [],
  "blind": null,
  "beats": [
    "2026-12-30T13:18:16+03:00",
    "2026-12-30T13:18:42+03:00",
    "2026-12-30T13:18:55+03:00",
    "2026-12-30T13:19:11+03:00",
    "2026-12-30T13:19:24+03:00",
    "2026-12-30T13:21:12+03:00",
    "2026-12-30T13:52:21+03:00",
    "2026-12-30T13:52:50+03:00",
    "2026-12-30T13:53:06+03:00",
    "2026-12-30T13:53:30+03:00",
    "2026-12-30T13:53:37+03:00",
    "2026-12-30T13:53:41+03:00",
    "2026-12-30T13:54:05+03:00",
    "2026-12-30T13:54:09+03:00",
    "2026-12-30T13:54:32+03:00"
  ],
  "rev": 16,
  "waiting": null,
  "waits": [
    {
      "kind": "briefing",
      "from": "2026-12-30T13:19:24+03:00",
      "to": "2026-12-30T13:21:12+03:00"
    }
  ],
  "log": [
    {
      "t": "2026-12-30T13:18:16+03:00",
      "k": "init"
    },
    {
      "t": "2026-12-30T13:18:42+03:00",
      "k": "stage",
      "id": "manifest",
      "act": "start"
    },
    {
      "t": "2026-12-30T13:18:55+03:00",
      "k": "stage",
      "id": "briefing",
      "act": "start"
    },
    {
      "t": "2026-12-30T13:19:24+03:00",
      "k": "ask",
      "kind": "briefing",
      "note": "три вопроса — глубина правок, старые баги из PROGRESS.md, фокус понятности UI"
    },
    {
      "t": "2026-12-30T13:21:12+03:00",
      "k": "answered",
      "kind": "briefing"
    },
    {
      "t": "2026-12-30T13:21:12+03:00",
      "k": "gate",
      "g": "G1",
      "ok": true,
      "open": 0,
      "total": 9
    },
    {
      "t": "2026-12-30T13:21:12+03:00",
      "k": "stage",
      "id": "spec",
      "act": "start"
    },
    {
      "t": "2026-12-30T13:52:50+03:00",
      "k": "stage",
      "id": "spec",
      "act": "start"
    },
    {
      "t": "2026-12-30T13:53:06+03:00",
      "k": "stage",
      "id": "plan",
      "act": "start"
    },
    {
      "t": "2026-12-30T13:53:30+03:00",
      "k": "gate",
      "g": "G2",
      "ok": true,
      "found": 5,
      "fixed": 5,
      "deferred": 0
    },
    {
      "t": "2026-12-30T13:53:37+03:00",
      "k": "tier",
      "v": "T2"
    },
    {
      "t": "2026-12-30T13:53:41+03:00",
      "k": "stage",
      "id": "build",
      "act": "start"
    },
    {
      "t": "2026-12-30T13:54:05+03:00",
      "k": "tickets",
      "n": 4
    },
    {
      "t": "2026-12-30T13:54:09+03:00",
      "k": "ticket",
      "ids": [
        "01"
      ],
      "act": "start"
    },
    {
      "t": "2026-12-30T13:54:32+03:00",
      "k": "gate",
      "g": "G3",
      "ok": true,
      "problems": 0
    }
  ],
  "reqList": [
    {
      "id": "R01",
      "text": "FireWall #2: Правило «До перезагрузки ПК» сразу считается истёкшим",
      "status": "in-ticket"
    },
    {
      "id": "R02",
      "text": "FireWall #3: В режиме «Прокси» глобальное правило Allow  (для всех программ) не пускает к локальному прокси",
      "status": "deferred",
      "why": "пользователь: «пока в отложенное»"
    },
    {
      "id": "R03",
      "text": "FireWall #4: «Только локальная сеть» в минимальном режиме пропускает в интернет",
      "status": "in-ticket"
    },
    {
      "id": "R04",
      "text": "FireWall #5: Временные правила продолжают действовать после окончания времени",
      "status": "in-ticket"
    },
    {
      "id": "R05",
      "text": "FireWall #6: В мониторе соединений перепутаны статусы (LAN → Blocked Internet, закрытые висят как активные)",
      "status": "in-ticket"
    },
    {
      "id": "R06",
      "text": "Proxy #1: Бесконечная петля DNS (sing-box + DNS через ProxyControl)",
      "status": "in-ticket"
    },
    {
      "id": "R07",
      "text": "Proxy #2: Утечка DNS мимо прокси (sing-box) и неработающий DoH (Xray TUN)",
      "status": "in-ticket"
    },
    {
      "id": "R08",
      "text": "Proxy #3: В обычном режиме FireWall DNS идёт напрямую вместо прокси",
      "status": "deferred",
      "why": "пользователь: «добавь в список пока отложенное»"
    },
    {
      "id": "R09",
      "text": "Proxy #4: Смена режима FireWall в TUN/Смешанном не просит перезапуска (нужно писать, что нужно применить)",
      "status": "in-ticket"
    },
    {
      "id": "R10",
      "text": "Proxy #5: Тумблер «Разрешить локальный трафик» не обновляет WFP сразу и не учитывается в sing-box/Xray",
      "status": "in-ticket"
    },
    {
      "id": "R11",
      "text": "Proxy #6: Частичная блокировка (Outbound/Inbound) в legacy-режиме открывает прямое соединение",
      "status": "in-ticket"
    },
    {
      "id": "R12",
      "text": "Proxy #7: В ImmediateV350 при ошибке старта ядра пишется «Активно» вместо ошибки",
      "status": "in-ticket"
    },
    {
      "id": "R13",
      "text": "UI #1: На главном экране непонятно, почему нет интернета при выключенном прокси (активен FireWall)",
      "status": "in-ticket"
    },
    {
      "id": "R14",
      "text": "UI #2: Спрятанная кнопка «Применить» и обманчивая кнопка «Сохранить»",
      "status": "in-ticket"
    },
    {
      "id": "R15",
      "text": "UI #6: Поле «Адрес DoH» молча стирает ввод из-за скрытого авто-режима",
      "status": "in-ticket"
    },
    {
      "id": "R16",
      "text": "UI #7: Пустые экраны без заглушек, английские слова в русском UI, нет прогресса проверки прокси",
      "status": "in-ticket"
    },
    {
      "id": "G01",
      "text": "У добавленных прокси нету флага страны этого прокси",
      "status": "in-ticket"
    },
    {
      "id": "G02",
      "text": "Рядом с надписью Blocked сделать информационный кружок → модальное окно с понятным объяснением причины блокировки",
      "status": "in-ticket"
    },
    {
      "id": "G03",
      "text": "События двигаются при небольшом скролле вместо обновления поверх скролла",
      "status": "in-ticket"
    },
    {
      "id": "G04",
      "text": "Уведомления «FireWall пропустил правило» → кликабельные, открывают модальное окно с понятным объяснением",
      "status": "in-ticket"
    },
    {
      "id": "G05",
      "text": "Из-за разной длины доменов и действий съезжают badge с действием (Блок / Прокси / Директ)",
      "status": "in-ticket"
    }
  ],
  "gates": {
    "G1": {
      "ok": true,
      "at": "2026-12-30T13:21:12+03:00",
      "open": 0,
      "total": 21
    },
    "G2": {
      "ok": true,
      "at": "2026-12-30T13:53:30+03:00",
      "found": 5,
      "fixed": 5,
      "deferred": 0
    },
    "G3": {
      "ok": true,
      "at": "2026-12-30T13:54:32+03:00",
      "problems": 0
    }
  },
  "result": null
}
