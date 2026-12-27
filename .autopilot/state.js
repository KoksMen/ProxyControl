window.STATE =
{
  "version": 2,
  "slug": "hub-ui-polish-fixes",
  "dir": "2026-12-27-hub-ui-polish-fixes--wip",
  "title": "Исправление 8 проблем и доработок в Hub UI",
  "mode": "full",
  "depth": "strict",
  "tier": "T2",
  "briefFile": "2026-12-27-brief.md",
  "memoryFile": "AGENTS.md",
  "memoryOwner": "user",
  "skillDir": "D:/Antigravity projects/ProxyControl NEXT/.agents/skills/autopilot",
  "baseCommit": null,
  "startedAt": "2026-12-27T13:55:29+03:00",
  "updatedAt": "2026-12-27T13:58:36+03:00",
  "finishedAt": null,
  "stages": [
    {
      "id": "preflight",
      "status": "done",
      "startedAt": "2026-12-27T13:55:29+03:00",
      "finishedAt": "2026-12-27T13:55:41+03:00"
    },
    {
      "id": "manifest",
      "status": "done",
      "startedAt": "2026-12-27T13:55:41+03:00",
      "finishedAt": "2026-12-27T13:56:08+03:00"
    },
    {
      "id": "briefing",
      "status": "skipped",
      "startedAt": "2026-12-27T13:56:04+03:00",
      "finishedAt": "2026-12-27T13:56:04+03:00",
      "note": "полный автомат — самобрифинг"
    },
    {
      "id": "spec",
      "status": "done",
      "startedAt": "2026-12-27T13:56:08+03:00",
      "finishedAt": "2026-12-27T13:58:05+03:00"
    },
    {
      "id": "plan",
      "status": "active",
      "startedAt": "2026-12-27T13:58:05+03:00"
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
      "title": "Трей, пауза фона, плавные переключатели и кнопка «Применить» в HubWindow",
      "requirements": [
        "R02",
        "R03",
        "R05",
        "R08"
      ],
      "blockedBy": [],
      "wave": 1,
      "zone": [
        "ProxyControl/Views/Hub/HubWindow.xaml",
        "ProxyControl/Views/Hub/HubWindow.xaml.cs",
        "ProxyControl/App.xaml.cs"
      ],
      "review": "нет",
      "model": "обычная",
      "status": "pending",
      "retries": 0,
      "repairs": 0
    },
    {
      "id": "02",
      "title": "Inline-переключатель включения/выключения правил FireWall",
      "requirements": [
        "R04"
      ],
      "blockedBy": [],
      "wave": 1,
      "zone": [
        "ProxyControl/ViewModels/FirewallMonitorViewModel.cs",
        "ProxyControl/Views/Hub/HubFirewallPanel.xaml",
        "ProxyControl/Views/Hub/HubFirewallPanel.xaml.cs",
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
      "title": "Клавиатурная навигация в списке прокси (HubProxiesPanel)",
      "requirements": [
        "R07"
      ],
      "blockedBy": [],
      "wave": 1,
      "zone": [
        "ProxyControl/Views/Hub/HubProxiesPanel.xaml",
        "ProxyControl/Views/Hub/HubProxiesPanel.xaml.cs"
      ],
      "review": "нет",
      "model": "обычная",
      "status": "pending",
      "retries": 0,
      "repairs": 0
    },
    {
      "id": "04",
      "title": "Единый стеклянный вид ComboBox и Slider",
      "requirements": [
        "R06"
      ],
      "blockedBy": [
        "01",
        "02"
      ],
      "wave": 2,
      "zone": [
        "ProxyControl/Themes/DarkTheme.xaml",
        "ProxyControl/Themes/LightTheme.xaml",
        "ProxyControl/Views/Hub/HubWindow.xaml",
        "ProxyControl/Views/Hub/HubSettingsPanel.xaml",
        "ProxyControl/Views/Hub/HubFirewallPanel.xaml",
        "ProxyControl/Views/Hub/HubRulesPanel.xaml"
      ],
      "review": "нет",
      "model": "обычная",
      "status": "pending",
      "retries": 0,
      "repairs": 0
    },
    {
      "id": "05",
      "title": "Полная RU/EN локализация Views/Hub/*",
      "requirements": [
        "R01"
      ],
      "blockedBy": [
        "01",
        "02",
        "03",
        "04"
      ],
      "wave": 3,
      "zone": [
        "ProxyControl/Resources/Strings.resx",
        "ProxyControl/Resources/Strings.ru.resx",
        "ProxyControl/Views/Hub/"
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
    "2026-12-27T13:55:29+03:00",
    "2026-12-27T13:55:41+03:00",
    "2026-12-27T13:55:58+03:00",
    "2026-12-27T13:56:04+03:00",
    "2026-12-27T13:56:08+03:00",
    "2026-12-27T13:57:59+03:00",
    "2026-12-27T13:58:05+03:00",
    "2026-12-27T13:58:27+03:00",
    "2026-12-27T13:58:32+03:00",
    "2026-12-27T13:58:36+03:00"
  ],
  "rev": 11,
  "waiting": null,
  "waits": [],
  "log": [
    {
      "t": "2026-12-27T13:55:29+03:00",
      "k": "init"
    },
    {
      "t": "2026-12-27T13:55:41+03:00",
      "k": "stage",
      "id": "manifest",
      "act": "start"
    },
    {
      "t": "2026-12-27T13:56:04+03:00",
      "k": "stage",
      "id": "briefing",
      "act": "skip",
      "note": "полный автомат — самобрифинг"
    },
    {
      "t": "2026-12-27T13:56:08+03:00",
      "k": "gate",
      "g": "G1",
      "ok": false,
      "open": 8,
      "total": 8
    },
    {
      "t": "2026-12-27T13:56:08+03:00",
      "k": "stage",
      "id": "spec",
      "act": "start"
    },
    {
      "t": "2026-12-27T13:57:59+03:00",
      "k": "gate",
      "g": "G2",
      "ok": true,
      "found": 1,
      "fixed": 1,
      "deferred": 0
    },
    {
      "t": "2026-12-27T13:57:59+03:00",
      "k": "gate",
      "g": "G1",
      "ok": true,
      "open": 0,
      "total": 8
    },
    {
      "t": "2026-12-27T13:58:05+03:00",
      "k": "stage",
      "id": "plan",
      "act": "start"
    },
    {
      "t": "2026-12-27T13:58:27+03:00",
      "k": "tier",
      "v": "T2"
    },
    {
      "t": "2026-12-27T13:58:32+03:00",
      "k": "tickets",
      "n": 5
    },
    {
      "t": "2026-12-27T13:58:36+03:00",
      "k": "gate",
      "g": "G3",
      "ok": true,
      "problems": 0
    }
  ],
  "reqList": [
    {
      "id": "R01",
      "text": "«Язык не переключается. В настройках есть Русский / English, но тексты в Hub зашиты на русском — при смене языка почти ничего не меняется.» - исправь",
      "status": "in-ticket"
    },
    {
      "id": "R02",
      "text": "«Приложения нету в трее - исправь»",
      "status": "in-ticket"
    },
    {
      "id": "R03",
      "text": "«Анимация кругов работает в фоне. Даже когда окно свернуто в трей, фоновые пятна продолжают крутиться.» - исправь",
      "status": "in-ticket"
    },
    {
      "id": "R04",
      "text": "«Правило в FireWall нельзя просто выключить галочкой прямо в списке.» - надо доработать",
      "status": "in-ticket"
    },
    {
      "id": "R05",
      "text": "«Плавные переключатели. Главный тумблер питания и верхние вкладки сейчас просто «прыгают» вместо плавного скольжения.» - исправь",
      "status": "in-ticket"
    },
    {
      "id": "R06",
      "text": "«Единый вид списков и ползунков. В HubWindow и Настройках кое-где остались обычные системные ComboBox и Slider вместо «стеклянных».» - исправь",
      "status": "in-ticket"
    },
    {
      "id": "R07",
      "text": "«Выбор узлов с клавиатуры. В списке прокси нельзя ходить стрелками и нажимать Enter.» - исправь",
      "status": "in-ticket"
    },
    {
      "id": "R08",
      "text": "«Кнопка «Применить». Сейчас она пишет «Применяется...» ровно 0,6 сек по таймеру, а не пока реально работает.» - исправь",
      "status": "in-ticket"
    }
  ],
  "gates": {
    "G1": {
      "ok": true,
      "at": "2026-12-27T13:57:59+03:00",
      "open": 0,
      "total": 8
    },
    "G2": {
      "ok": true,
      "at": "2026-12-27T13:57:59+03:00",
      "found": 1,
      "fixed": 1,
      "deferred": 0
    },
    "G3": {
      "ok": true,
      "at": "2026-12-27T13:58:36+03:00",
      "problems": 0
    }
  },
  "result": null
}
