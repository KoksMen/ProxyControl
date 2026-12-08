# План реализации ProxyControl NEXT v1

> Статус: Утверждён владельцем (`2026-12-03`).
> Источники: `docs/spec.md`, `docs/coding-standards.md`, `docs/GLOSSARY.md`, `ADR 0002`–`0007`.

---

## Цель

Привести текущую кодовую базу (`ProxyControl.sln` v3.5.0 + `ProxyControl.Next.sln`) в точное соответствие с `docs/spec.md` без лишней переработки: сохранить 100% рабочего дизайна и сетевого стека `ProxyControl` v3.5.0, переиспользовать готовые библиотеки из `src/`, убрать отвергнутый greenfield UI и упрощённый дублирующий сетевой стек, устранить критические баги `Firewall.Service` и достроить недостающие функции (2 процесса с швом `INetworkCoordinator` на 3 процесса, подписки по URL как в `3x-ui`, явное переключение ядер `sing-box` ↔ `Xray` как в Happ, `Default Deny` + `BlackList`/`WhiteList`, расширение UI v3.5.0 и живая приёмка в Windows 11 VM).

---

## Сравнение с `docs/spec.md`: что оставить, исправить, переработать и добавить

### 1. Оставить (без переписывания)
- Оригинальный `ProxyControl` v3.5.0: Fluent Dark UI (сайдбар, 4 базовые вкладки, трей, хоткеи) и весь рабочий сетевой стек (локальный HTTP/SOCKS5/UDP прокси `8000`, `DnsProxyService` `53`, `FastRuleIndex`, DoH, SOCKS5 UDP pool, AAAA/WebRTC drop, `SystemProxyHelper` WinINet в контексте пользователя, `TrafficMonitorService` SQLite, `SiteIconCacheService`, `SettingsService`, `AppLoggerService`, `ChangelogService`).
- Переиспользуемые библиотеки и служба из `src/`: `ProxyControl.Contracts`, `ProxyControl.Diagnostics`, `ProxyControl.Domain`, `ProxyControl.Migrations`, `ProxyControl.Updater`, `ProxyControl.Firewall.Wfp`, `ProxyControl.Firewall.Service`, а также `ShareLinkParser`, `SubscriptionFetcher`, `SubscriptionImporter`, `SingBoxConfigGenerator`, `ProfileCoreValidator`.
- Регрессионные автотесты в `tests/ProxyControl.Tests` (43 существующих теста) и ядро `sing-box.exe` v1.14.7.

### 2. Исправить (точечные правки)
- Перевести `ProxyControl` v3.5.0 с `net8.0-windows` на `net10.0-windows` и включить в `ProxyControl.Next.sln`.
- Устранить предупреждения безопасности `NU1903` (SQLite).
- Исправить критические баги `Firewall.Service`: утечку IPv6 в Интернет для `LAN-only`, тихое отбрасывание WFP-правил активного ядра (передавать полный путь EXE и IP/CIDR), убрать скрытый DHCP bootstrap в `Normal`-режиме в явные системные исключения, типизировать строковые режимы фаервола и `hosts`, доработать скрипты регистрации и `Cleanup` под 2 процесса и полный откат WFP/`hosts`/TUN/DNS.
- Добавить в `PolicyEvaluator` явную поддержку `BlackList` (Default deny → Proxy) и `WhiteList` (Default deny → Direct) поверх `Default Deny` и автовосстановление валидной политики при перезапуске.
- Доработать `XrayConfigGenerator` (включая `TUN`, `XHTTP`, `mKCP`) и `CoreProcessManager` (явное переключение `sing-box` ↔ `Xray` с остановкой неактивного ядра).
- Обновить `README.md` (`MIT` → `GPL-3.0`) и `THIRD_PARTY_NOTICES.md` (добавить `Xray-core`).

### 3. Переработать (устранение противоречий со спецификацией)
- Удалить отвергнутый greenfield UI (`src/ProxyControl.App`) и устаревшие сборочные архивы в `artifacts/`.
- Удалить упрощённый дублирующий сетевой стек (`LocalPolicyProxyServer:10808`, `LocalDnsProxyService:5353`); выделить координатор политики за контрактный интерфейс `INetworkCoordinator` (шов на 3-й процесс) и интегрировать его поверх рабочего стека v3.5.0 (`8000` с настройкой порта, DNS `53`).
- Заменить старый `TunService` (скачивавший `sing-box 1.11.4`) на единый менеджер активного ядра (`cores\sing-box.exe` / `cores\xray.exe`).
- Перевести применение правил в `TcpProxyService` на модель `ADR 0002` (`BlockOverlay` немедленно, `Direct`/`Proxy` как `PendingRestart`) + добавить в `SETTINGS` опцию возврата к немедленному переприменению v3.5.0.
- Исправить жизненный цикл UI: `X` прячет в трей без остановки защиты; `Exit` восстанавливает WinINet/DNS, останавливает ядро и даёт выбор сохранить/снять WFP; необработанные исключения UI очищаются через `SecretSanitizer`, логируются и показываются пользователю.

### 4. Добавить (недостающие части)
- Официальный бинарник `cores\xray.exe` с проверкой SHA-256 и CLI-тестом `xray.exe run -test -c`.
- Органичные расширения UI v3.5.0: подписки по URL (как `3x-ui`, включая зашифрованные ссылки `happ://crypt5/...` с локальной расшифровкой) в сайдбаре через единую кнопку `Add`, сворачиваемая карточка подписки с закреплением (`Pin`) нужных серверов для правил, группы/`LAN-only`/per-app транспорт/конфликты/симулятор во вкладке `RULES`, фильтр WFP-блокировок во вкладке `CONNECTION LOGS`, секция **Firewall & Hosts**, переключатель ядер (`sing-box` / `Xray`), настройка порта и режима применения, выбор WFP при `Exit` и `RU`/`EN` локализация.
- Differential-тесты (v3.5.0 vs NEXT), CLI-тесты обоих ядер, финальный portable ZIP и живая приёмка в изолированной Windows 11 VM.

---

## Вертикальные тикеты и порядок выполнения

Полные спецификации тикетов находятся в каталоге `tickets/`:

1. [T01 — База `.NET 10`, очистка решения и устранение `NU1903`](../tickets/01-net10-baseline-cleanup.md) *(старт сразу)*
2. [T02 — Исправление критических багов `Firewall.Service` и полный `Cleanup`](../tickets/02-firewall-service-fixes-cleanup.md) *(старт сразу, параллельно с T01)*
3. [T03 — Контракт `INetworkCoordinator`, `BlackList`/`WhiteList` поверх `Default Deny` и интеграция в стек v3.5.0](../tickets/03-coordinator-policy-v350-stack.md) *(после T01)*
4. [T04 — Подписки по URL (как `3x-ui`) и единые карточки серверов в сайдбаре v3.5.0](../tickets/04-subscriptions-url-sidebar.md) *(после T03)*
   - [T04a — Редизайн UI подписок (единая форма `Add`, сворачиваемая карточка без лишних кнопок, `Pin` серверов и фильтрация только закреплённых в правилах)](../tickets/04a-subscriptions-ui-redesign.md) *(после T04)*
5. [T05 — Два ядра (`sing-box` и `Xray`) с явным переключением как в Happ (Proxy + TUN)](../tickets/05-dual-cores-singbox-xray-switch.md) *(после T03, T04)*
6. [T06 — Группы приложений, `LAN-only`, конфликты и симулятор в вкладке `RULES` v3.5.0](../tickets/06-rules-groups-lanonly-simulator.md) *(после T03)*
7. [T07 — Интеграция с `Firewall.Service`, журнал WFP-блокировок, защита `hosts`, жизненный цикл и `RU`/`EN`](../tickets/07-firewall-ui-hosts-lifecycle-l10n.md) *(после T02, T03, T05)*
   - [T07a — Строгий `Default Deny` и защита локальных адресов для `Proxy`, `TUN` и `Mixed` (`sing-box` / `Xray` / WFP)](../tickets/07a-default-deny-proxy-tun-enforcement.md) *(после T07)*
8. [T08 — Сборка portable ZIP и живая приёмка в изолированной Windows 11 VM](../tickets/08-portable-zip-vm-acceptance.md) *(после T04, T05, T06, T07)*
9. [T07b — Единый монитор соединений и блокировок (Proxy / TUN / WFP) с управлением правилами в 1 клик](../tickets/07b-unified-firewall-connections-monitor.md) *(после T07, T07a)*
