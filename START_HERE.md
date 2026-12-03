# ProxyControl NEXT — стартовый комплект

Эта папка содержит документы, необходимые для запуска работы AI-агента. Она не содержит исходный код трёх проектов и не требует передавать агенту всю историю переписки.

## Что уже согласовано

- продуктовый объём и out of scope;
- архитектура Network Service + Firewall Service;
- модель Direct/Proxy/Block и ProxyOnly/TunOnly/Mixed;
- приоритет глобального Block;
- иерархические группы и LAN-only;
- PendingRestart для Direct/Proxy и немедленный Block;
- portable ZIP, две службы и жизненный цикл защиты;
- миграция только профилей/правил/настроек ProxyControl;
- GPL-3.0 направление и provenance;
- ветка `ProxyControlNEXTDevelop` и feature-ветки;
- первый тикет `PCN-000` и критерии его приёмки.

Подробности: `AI_AGENT_GUIDE.md` и `docs/CONSISTENCY_AUDIT.md`.

## Рекомендуемое размещение

Используй ProxyControl как базовый репозиторий и сохрани его Git-историю.

Выполни в желаемой родительской папке:

```bash
git clone https://github.com/KoksMen/ProxyControl.git ProxyControl-NEXT
cd ProxyControl-NEXT
git checkout -b ProxyControlNEXTDevelop 347274650ace81e46be8bf6d069f1f8bb0b020b3
```

Затем скопируй **содержимое** `ProxyControl-NEXT-Starter` в корень `ProxyControl-NEXT`.

Не перезаписывай существующие `.sln`, `.csproj`, `.gitignore`, README или исходники. Файлы комплекта предназначены для добавления документации. Если какой-то файл уже существует, остановись и сравни его вручную.

После копирования, если владелец разрешил создание рабочей ветки:

```bash
git checkout -b ProxyControlNEXT/Baseline/PCN-000
```

Commit, push и merge не выполняются без явного указания владельца.

## Что дать агенту

Достаточно дать агенту корень репозитория с перенесённым содержимым комплекта и следующий запрос:

```text
Прочитай START_HERE.md, AGENTS.md и AI_AGENT_GUIDE.md.
Выполни только tickets/PCN-000.md и связанные ADR 0001–0003.
Зафиксированные исходники проверь по docs/UPSTREAM.md.
Не переходи к PCN-010 и не переноси production-код.
Не меняй WFP, hosts, службы, WinINet, DNS, TUN или системные маршруты.
Заполни матрицы, baseline report, provenance и handoff.
Если стандартная сборка заблокирована, найди причину и сообщи; не исправляй исходники без согласования.
Покажи фактические команды, результаты, непроверенное и риски.
```

## Необходимое окружение для PCN-000

Агент должен сначала проверить наличие, а не устанавливать автоматически:

- Windows 11 x64 для основной разработки;
- Git;
- SDK, требуемые зафиксированными `global.json`/проектами;
- `.NET 8` targeting support для исходного ProxyControl;
- `.NET 10` SDK для исследования актуального v2rayN;
- Visual Studio 2022/2026 с компонентами для `.NET Framework 4.8` и desktop build для TinyWall;
- другие инструменты только если официальные baseline-команды их требуют.

WiX, подписание и создание установщика TinyWall не нужны для переноса кода в PCN-000, если выбранная штатная baseline-сборка их не требует. Не запускай release installer flow без необходимости.

## Структура комплекта

```text
ProxyControl-NEXT-Starter/
├── START_HERE.md
├── AGENTS.md
├── AI_AGENT_GUIDE.md
├── .github/
│   └── PULL_REQUEST_TEMPLATE.md
├── docs/
│   ├── UPSTREAM.md
│   ├── CONSISTENCY_AUDIT.md
│   ├── GLOSSARY.md
│   ├── BASELINE_REPORT.md
│   ├── FEATURE_PARITY_MATRIX.md
│   ├── PROTOCOL_SUPPORT_MATRIX.md
│   ├── WFP_CAPABILITY_MATRIX.md
│   ├── PROVENANCE.md
│   ├── adr/
│   │   ├── 0001-process-architecture.md
│   │   ├── 0002-policy-semantics.md
│   │   ├── 0003-portability-and-lifecycle.md
│   │   └── TEMPLATE.md
│   └── templates/
│       ├── TICKET_TEMPLATE.md
│       ├── HANDOFF_TEMPLATE.md
│       └── REVIEW_TEMPLATE.md
└── tickets/
    ├── README.md
    └── PCN-000.md
```

## Граница первого этапа

`PCN-000` завершается доказательствами и документами, а не новой сетевой функциональностью.

После него владелец проверяет:

1. полноту feature parity matrix;
2. поддерживаемые варианты протоколов;
3. возможности WFP/TinyWall;
4. результаты baseline-сборок;
5. лицензии и provenance;
6. готовность к узким тикетам `PCN-010`.

Нельзя начинать skeleton, миграцию или firewall-реализацию, пока этот результат не принят.

## Дополнительные файлы вне комплекта

`ProxyControl-NEXT-AI_AGENT_GUIDE-REVIEW.md` с жёлтым выделением нужен только для человеческого ревью изменений. Агенту для реализации его передавать не требуется.
