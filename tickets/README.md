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
| [07](07-firewall-ui-hosts-lifecycle-l10n.md) | Интеграция с `Firewall.Service`, журнал WFP-блокировок, защита `hosts`, жизненный цикл и `RU`/`EN` | `02`, `03`, `05` | `done` |
| [07a](07a-default-deny-proxy-tun-enforcement.md) | Строгий `Default Deny` и фильтрация процессов в Proxy, TUN и Mixed (`sing-box` / `Xray` / WFP) | `07` | `done` |
| [07b](07b-unified-firewall-connections-monitor.md) | Единый монитор соединений и блокировок (TinyWall-style UI для Proxy / TUN / WFP) | `07` | `done` |
| [08](08-portable-zip-vm-acceptance.md) | Сборка portable ZIP и живая приёмка в изолированной Windows 11 VM | `04`, `05`, `06`, `07` | `superseded` *(см. `13g`)* |
| [08a](08a-firewall-service-autoinstall.md) | Автоустановка и обновление `ProxyControl.Firewall.Service` без ошибки `1073` | — | `done` |
| [08b](08b-wfp-default-deny-tinywall.md) | Реальная блокировка трафика в Windows WFP (`Default Deny` как в TinyWall) | `08a` | `superseded` *(см. `12d`/`13a`/`13g`)* |
| [08c](08c-firewall-monitor-localization.md) | Полная `RU`/`EN`-локализация `FirewallMonitorView` и статусов | — | `done` *(закрыт в `13f`)* |
| [08d](08d-firewall-monitor-async-error-handling.md) | Надёжность асинхронных команд и обработки ошибок в мониторе | — | `done` *(закрыт в `13f`)* |
| [09](09-code-audit-firewall-rules-proxy-subscriptions.md) | Аудит кода и тестов (`Firewall`, `Правила`, `Прокси`, `Подписки`) | — | `done` |
| [09a](09a-instant-wfp-without-core-restart.md) | Мгновенное применение WFP-правил без перезапуска ядра | — | `done` |
| [09b](09b-default-deny-auto-essentials-tinywall.md) | Автоматические базовые исключения в `Default Deny` (как в TinyWall) | `09a` | `done` |
| [09c](09c-tcp-proxy-fail-closed-unknown-pid.md) | Строгий `fail-closed` в `TcpProxyService` при неопределённом PID | — | `done` |
| [09d](09d-background-firewall-history-collection.md) | Постоянный фоновый сбор истории подключений | — | `done` |
| [09e](09e-default-deny-process-path-mismatch.md) | Согласование путей `ProxyControl.exe` и ядер при `Default Deny` / `Allow Essentials` | `08b`, `09b` | `done` *(закрыт в `13a`)* |
| [10a](10a-policy-evaluator-adr0002-and-schedules.md) | Исправления `PolicyEvaluator` (`ADR 0002`, `ActiveCore`, `Unpin`, расписания) | — | `done` |
| [10b](10b-wfp-service-name-and-core-configs.md) | Единое имя службы `ProxyControl.Firewall.Service`, WFP-правила ядра и конфиги `sing-box`/`Xray` | — | `done` *(см. `11a`)* |
| [10c](10c-proxy-dns-failclosed-and-leaks.md) | Строгий `fail-closed` в `TcpProxyService`/`DnsProxyService` и устранение утечек ресурсов | — | `done` |
| [10d](10d-coordinator-ui-sync-hosts-and-exit.md) | Координатор (`ApplyFirewallOnly`), синхронизация `RULES`/пресетов, `hosts` и безопасный `Exit` | `10a` | `done` |
| [10e](10e-subscriptions-pin-secrets-and-parser.md) | Безопасность секретов, `Unpin` подписок, `Profile-Title` и парсер Xray JSON/`http`/`socks` | `10a` | `done` |
| [10f](10f-fix-remaining-red-tests.md) | Исправление 2 оставшихся красных автотестов (`119/119` зелёных) | — | `done` |
| [11a](11a-allow-essentials-active-core-only.md) | Закрытие обхода неактивного ядра в «Allow Essentials» | — | `done` |
| [11b](11b-firewall-modal-real-lanonly.md) | Реальный режим `LanOnly` в модальном окне правил Firewall | — | `done` |
| [11c](11c-sanitizer-json-arrays-and-error-urls.md) | Закрытие оставшихся утечек секретов (JSON-массивы и кастомные пути `3x-ui` в ошибках) | — | `done` |
| [11d](11d-dns-shutdown-race-and-malformed-failclosed.md) | Защита остановки DNS-прокси и `fail-closed` для битых DNS-пакетов | — | `done` |
| [11e](11e-rules-next-l10n-and-mainvm-error-handling.md) | `RU`/`EN`-локализация вкладки `RULES (NEXT)` и устранение `async void` / пустых `catch` в `MainViewModel` | — | `done` |
| [12a](12a-strict-full-path-matching.md) | Строгое сопоставление приложений по полному пути (Proxy + PolicyEvaluator) | — | `done` |
| [12b](12b-unified-traffic-direction-wfp.md) | Единые направления трафика (`Both` / `Outbound` / `Inbound`) в правилах и WFP | — | `done` |
| [12c](12c-lanonly-domains-multicast-direct.md) | Полноценный `LanOnly` (локальные домены, multicast/broadcast, направления и `Direct`) | `12a`, `12b` | `done` |
| [12d](12d-allow-essentials-both-cores-narrow-dns.md) | Кнопка «Allow Essentials» (оба ядра, точечный DNS `53`/`853`/`443`, DHCP v4/v6 и честный статус) | — | `done` |
| [12e](12e-hard-hosts-lock-tinywall-style.md) | Жёсткая защита системного файла `hosts` (модель TinyWall) | — | `done` |
| [12f](12f-ui-responsiveness-tab-cache-batching.md) | Отзывчивость UI (быстрый старт, кэш вкладок и батчинг постоянного обновления) | — | `done` |
| [12g](12g-antiflood-hide-duplicates-quota.md) | Антифлуд списков («Спрятать дубли» `×N`, per-app квота и скрытие процесса) | `12f` | `done` |
| [12h](12h-final-regression-migration-vm-acceptance.md) | Финальная регрессия, проверка миграции и живая приёмка в Windows 11 VM | `12c`, `12d`, `12e`, `12g` | `blocked-on-vm` |
| [13a](13a-x64-firewall-service-wfp-events-essentials.md) | Нативный x64 `Firewall.Service`, точные WFP-события и актуальные пути `Essentials` | — | `done` |
| [13b](13b-dual-core-routing-tun-app-lanonly.md) | Полноценная маршрутизация `sing-box` и `Xray` (`TUN`, `Mixed`, `App/Group`, `LanOnly`) | — | `done` |
| [13c](13c-coordinator-dns-socks5-udp-doh-parity.md) | Единый контур `DNS` и `SOCKS5 UDP` через координатор, `LanOnly`-прокси и паритет `DoH` | `13b` | `done` |
| [13d](13d-policy-evaluator-schedules-conflicts-wfp.md) | Семантика `PolicyEvaluator` и компиляция WFP-плана (`BlockOverlay`, конфликты, приоритеты, `ProxyOnly`) | — | `done` |
| [13e](13e-ui-subscriptions-tun-default-proxy-sync.md) | Единый источник истины UI, подписок, `TUN`, `DefaultProxyProfileId` и синхронизации правил | `13a`, `13d` | `done` |
| [13f](13f-l10n-async-hygiene-feed-perf-docs-sync.md) | Закрытие `08c`/`08d`/`11e`, чистота кода, плавность ленты и синхронизация документации | `13e` | `done` |
| [13g](13g-regression-tests-portable-zip-vm-acceptance.md) | Финальная регрессия, пересборка portable ZIP и живая приёмка в Windows 11 VM | `13a`, `13b`, `13c`, `13d`, `13e`, `13f` | `blocked-on-vm` |
| [14a](14a-traffic-direction-visibility-monitor-logs-simulator.md) | Видимость и проверка направления трафика (`Inbound` / `Outbound`) в событиях WFP, мониторе, логах и симуляторе | — | `done` |
| [14b](14b-essentials-connectivity-and-firewall-disable-recovery.md) | Рабочий интернет для `ProxyControl` / `Allow Essentials` и гарантированный возврат сети при выключении FireWall | — | `done` |
| [14c](14c-modal-zorder-errors-above-dialogs.md) | Исправление Z-порядка модальных окон в `MainWindow.xaml` (ошибки всегда поверх диалогов) | — | `done` |
| [14d](14d-firewall-history-file-logging.md) | Запись истории FireWall в файл логов | `14a` | `done` |
| [14e](14e-ui-routing-mode-card-layout-fix.md) | Исправление пустого пространства в карточке переключения режима (`Proxy` / `TUN` / `Mixed`) | — | `done` |
| [14f](14f-modern-dark-wfp-exit-dialog.md) | Современное тёмное модальное окно вместо `MessageBox` при отключении/сохранении правил FireWall на выходе | `14c` | `done` |
| [14g](14g-firewall-service-only-no-console.md) | Чисто службовый запуск `ProxyControl.Firewall.Service` без интерактивного консольного режима | — | `done` |
| [14h](14h-tinywall-wfp-hardening-and-leak-closure.md) | Усиление WFP-фильтрации до паритета с TinyWall (без регрессий других тикетов) | `14a`, `14b`, `14g` | `ready` |

*(Старые черновые тикеты `PCN-000.md`–`PCN-040.md` сохранены в этой папке для истории и заменены актуальной очередью `01`–`13g` по `ADR 0005`–`0008` и итогам аудитов.)*
