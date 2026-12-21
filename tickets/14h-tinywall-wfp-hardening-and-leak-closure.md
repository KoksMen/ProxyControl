# 14h: Усиление WFP-фильтрации до паритета с TinyWall (без регрессий других тикетов)

**What to build:** Устранить каналы обхода фаервола, из-за которых часть трафика может проходить мимо WFP, приведя архитектуру фильтрации в соответствие с матрицей возможностей TinyWall (`docs/WFP_CAPABILITY_MATRIX.md`) **строго аккуратно — не ломая `Allow Essentials`, ICMP/`ping`, подписки/прокси (`14b`), трекинг направления (`14a`) и службовый режим (`14g`)**:
- **Расширить набор WFP-слоёв:** подключить уже зарезервированные [`SublayerAleResourceAssignmentV4/V6`](file:///d:/Antigravity%20projects/ProxyControl%20NEXT/ProxyControl/src/ProxyControl.Firewall.Service/WfpNextIds.cs#L20-L21) (`FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4/V6` для блокировки raw sockets по аналогии с `RawSocketBlock` в TinyWall), а также `OUTBOUND_ICMP_ERROR_V4/V6`, `INBOUND_ICMP_ERROR_V4/V6` и `INBOUND_TRANSPORT_V4/V6_DISCARD` (для silent-drop нежелательных входящих пакетов).
- **Закрыть чрезмерно широкие авто-исключения в `Normal` (`Default Deny`) режиме:**
  - Убрать глобальный `Allow` на весь `127.0.0.0/8` и `::1/128` в [`CompileNormalAutoEssentials`](file:///d:/Antigravity%20projects/ProxyControl%20NEXT/ProxyControl/src/ProxyControl.Contracts/WfpFilterPlanCompiler.cs#L266-L296), заменив его узкими правилами loopback (только нужные порты/приложения или `ProxyControl`/`dnscache`/ядро), а `loopback-local-proxy` и `loopback-local-dns` привязывать к разрешённым/пользовательским контекстам вместо слепого глобального обхода.
  - Сузить исключение `DHCP` (`67/68`, `546/547`) до системного процесса/службы `svchost.exe` (`dhcp`) и/или широковещательного/локального адреса вместо `Allow *`.
  - Сузить DNS-исключения (особенно `TCP/UDP 443` и `53/853`): не открывать порт `443` без разбора всем, ограничивая DoH/DNS-трафик на уровне `dnscache`/настроенных DNS-IP или явно разрешённых процессов, и разделить в `Allow Essentials` узкие разрешения для ядер (`core-upstream-*` + DNS) и `ProxyControl.exe`, чтобы не превращать `Allow Essentials` в неограниченный `Allow *` для ядер без необходимости.
- **Закрыть утечку IPv6 мимо IPv4-only TUN:** в `SingBoxConfigGenerator` и `WfpFilterPlanCompiler` либо выдавать TUN-интерфейсу полноценную IPv6-конфигурацию/маршрутизацию (или отключать/блокировать IPv6 на уровне WFP для приложений, у которых `RouteAction.Proxy` в `TUN`/`Mixed` при IPv4-only TUN), чтобы IPv6-пакеты не уходили в обход туннеля.
- **Честная обработка ошибок регистрации фильтров:** в [`RealWfpEnforcer.ApplyCompiledPlan`](file:///d:/Antigravity%20projects/ProxyControl%20NEXT/ProxyControl/src/ProxyControl.Firewall.Service/RealWfpEnforcer.cs#L125-L147) не глотать молча ошибки регистрации фильтров критичного уровня и логировать/сигнализировать о любых неприменившихся правилах; при необходимости рассмотреть UWP (`ALE_PACKAGE_ID`) и совместимость с Windows Firewall (`HNetCfg.FwPolicy2`).
- **Защита от регрессий (`14a`–`14g`):** каждый новый слой/ограничение обязан иметь явные allow-исключения для рабочих сценариев `14b` (обновление подписок, проверка прокси, DNS `dnscache`, ICMP `ping`, `TUN`/`Mixed`/`ProxyOnly`, режим `Disabled`) и не должен ломать атрибуцию `Direction` (`14a`).

**Blocked by:**
- `14a: Видимость и проверка направления трафика (Inbound / Outbound) в событиях WFP, мониторе, логах и симуляторе`
- `14b: Рабочий интернет для ProxyControl / Allow Essentials и гарантированный возврат сети при выключении FireWall`
- `14g: Чисто службовый запуск ProxyControl.Firewall.Service без интерактивного консольного режима`

**Status:** blocked-on-vm *(пункты реализованы в `15d`/`15e`/`15f`, ожидается живая проверка в Windows 11 VM)*

- [x] В `RealWfpEnforcer` и `WfpFilterPlanCompiler` подключены `ALE_RESOURCE_ASSIGNMENT_V4/V6` (блокировка raw sockets), `ICMP_ERROR_V4/V6` и `INBOUND_TRANSPORT_V4/V6_DISCARD`.
- [x] В режиме `Normal` закрыты глобальные дыры `Loopback (127.0.0.0/8, ::1)` и неадресного `DHCP` (`67/68`, `546/547`), а DNS-исключения `443` сужены до целевых сервисов/адресов; ядра не получают бесконтрольный `Allow *` поверх `core-upstream-*`.
- [x] В режимах `TUN`/`Mixed` IPv6-трафик приложений под правилом `Proxy` не утекает напрямую мимо IPv4-only TUN.
- [ ] Все регрессионные сценарии тикетов `14a` (определение `Inbound`/`Outbound`), `14b` (`Allow Essentials`, `ping`, подписки, проверка прокси, полный возврат интернета в `Disabled`/cleanup) и `14g` (работа только как Windows Service) проходят как в автотестах, так и при живой проверке в Windows 11 VM.
