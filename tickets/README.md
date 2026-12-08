# Тикеты ProxyControl NEXT (v1)

Актуальная очередь вертикальных тикетов по согласованной спецификации [docs/spec.md](../docs/spec.md) и плану [docs/plan.md](../docs/plan.md). Работа выполняется по одному тикету в свежей сессии в порядке зависимостей (frontier).

| Тикет | Название | Blocked by | Статус |
|---|---|---|---|
| [01](01-net10-baseline-cleanup.md) | База `.NET 10`, очистка решения и устранение `NU1903` | — | `done` |
| [02](02-firewall-service-fixes-cleanup.md) | Исправление критических багов `Firewall.Service` и полный `Cleanup` | — | `done` |
| [03](03-coordinator-policy-v350-stack.md) | Контракт `INetworkCoordinator`, `BlackList`/`WhiteList` поверх `Default Deny` и интеграция в стек v3.5.0 | `01` | `done` |
| [04](04-subscriptions-url-sidebar.md) | Подписки по URL (как `3x-ui`) и единые карточки серверов в сайдбаре v3.5.0 | `03` | `done` |
| [04a](04a-subscriptions-ui-redesign.md) | Редизайн UI подписок (единое добавление, сворачиваемые карточки, pin, конфликты правил) | `04` | `done` |
| [05](05-dual-cores-singbox-xray-switch.md) | Два ядра (`sing-box` и `Xray`) с явным переключением как в Happ (Proxy + TUN) | `03`, `04` | `done` |
| [05a](05a-unified-proxy-tun-mixed-and-apply.md) | Единая маршрутизация `ProxyOnly`/`TUN`/`Mixed`, `DefaultProxyProfileId`, импорт Xray JSON и Apply & Restart | `05` | `done` |
| [06](06-rules-groups-lanonly-simulator.md) | Группы приложений, `LAN-only`, конфликты и симулятор в вкладке `RULES` v3.5.0 | `03` | `done` |
| [07](07-firewall-ui-hosts-lifecycle-l10n.md) | Интеграция с `Firewall.Service`, журнал WFP-блокировок, защита `hosts`, жизненный цикл и `RU`/`EN` | `02`, `03`, `05` | `ready-for-agent` |
| [08](08-portable-zip-vm-acceptance.md) | Сборка portable ZIP и живая приёмка в изолированной Windows 11 VM | `04`, `05`, `06`, `07` | `ready-for-agent` |
| [09](09-code-audit-firewall-rules-proxy-subscriptions.md) | Аудит кода и тестов (`Firewall`, `Правила`, `Прокси`, `Подписки`) | — | `done` |
| [10a](10a-policy-evaluator-adr0002-and-schedules.md) | Исправления `PolicyEvaluator` (`ADR 0002`, `ActiveCore`, `Unpin`, расписания) | — | `ready-for-agent` |
| [10b](10b-wfp-service-name-and-core-configs.md) | Единое имя службы `ProxyControl.Firewall.Service`, WFP-правила ядра и конфиги `sing-box`/`Xray` | — | `ready-for-agent` |
| [10c](10c-proxy-dns-failclosed-and-leaks.md) | Строгий `fail-closed` в `TcpProxyService`/`DnsProxyService` и устранение утечек ресурсов | — | `ready-for-agent` |
| [10d](10d-coordinator-ui-sync-hosts-and-exit.md) | Координатор (`ApplyFirewallOnly`), синхронизация `RULES`/пресетов, `hosts` и безопасный `Exit` | `10a` | `ready-for-agent` |
| [10e](10e-subscriptions-pin-secrets-and-parser.md) | Безопасность секретов, `Unpin` подписок, `Profile-Title` и парсер Xray JSON/`http`/`socks` | `10a` | `ready-for-agent` |
| [10f](10f-fix-remaining-red-tests.md) | Исправление 2 оставшихся красных автотестов (`119/119` зелёных) | — | `ready-for-agent` |

*(Старые черновые тикеты `PCN-000.md`–`PCN-040.md` сохранены в этой папке для истории и заменены актуальной очередью `01`–`10f` по `ADR 0005`–`0007` и итогам аудита [docs/audit-report-09.md](../docs/audit-report-09.md).)*
