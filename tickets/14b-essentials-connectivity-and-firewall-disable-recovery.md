# 14b: Рабочий интернет для `ProxyControl` / `Allow Essentials` и гарантированный возврат сети при выключении FireWall

**What to build:** Объединить исправление критических проблем сетевой доступности при включённом (`Allow Essentials` + `Normal`) и выключенном (`Disabled` / остановка / удаление службы) фаерволе:

**Часть A — Рабочий интернет для `ProxyControl` и полноценный `Allow Essentials` (при сохранении `Default Deny`):**
- Добавить в `WfpFilterPlanCompiler` и `RealWfpEnforcer` поддержку протокола `ICMP` (включая ICMPv4/ICMPv6 Echo) и включить в `Allow Essentials` системный `ping.exe` (и базовые системные исключения, необходимые для работы сети самого `ProxyControl` и диагностики — `dnscache`, DHCP, NCSI/NlaSvc, текущие пути `ProxyControl.exe`, `sing-box.exe`, `xray.exe`), не открывая доступ посторонним приложениям.
- Обеспечить, чтобы после нажатия `Allow Essentials` (в режимах `Normal` и `AllowOutgoing`) у `ProxyControl.exe` стабильно работали обновление подписок (`SubscriptionFetcher`), проверка/пинг прокси (`CheckProxy` / `ProbeSubscriptionServerTcpAsync`) и GeoIP, в том числе при активном режиме `TUN`/`Mixed` (корректный `direct` bypass для `ProxyControl.exe` и `bootstrap-dns`).
- Инициализировать `AllowSystemDhcp` и `AllowSystemDns` в `MainViewModel` из `PolicyDocument`, чтобы `ApplyFirewallSettingsAsync` не затирал `EnabledSystemExceptions` пустым массивом, и согласовать вызов `ApplyAndRestartAsync` / `ApplyFirewallOnlyAsync` при изменении существенных исключений.
- Если `ProxyControl` настроен как `Proxy`/`TUN`, документировать в UI понятный статус после `Allow Essentials` (что разрешены системный стек + `ProxyControl`/ядра, а пользовательские браузеры/приложения требуют явного правила или режима `AllowOutgoing`).

**Часть B — Гарантированный возврат интернета при выключении FireWall (`Disabled` / остановка / удаление службы):**
- Исправить приоритет в `PolicyEvaluator.Evaluate`: при `ProtectionMode == FirewallProtectionMode.Disabled` политика больше не должна блокировать трафик через `GlobalDefaultRoute = Block` (в `BlackList` без дефолтного прокси); аналогично в `SingBoxConfigGenerator` при `ProtectionMode == Disabled` `final` должен вести в `direct` (или `core` не должен блокировать трафик).
- При переключении режима FireWall в `Disabled` из UI (`MainViewModel` / `FirewallMonitorViewModel`) устранить гонку между сеттером `SelectedFirewallMode` (`ApplyFirewallSettingsAsync`) и коллбэком `setProtectionModeCallback`, обеспечить честный откат UI-состояния при ошибке `Firewall.Service`, а также снимать все активные WFP-фильтры (включая `OverlayLayers`) и при необходимости переводить/отключать блокирующий локальный контур без потери сети.
- При остановке службы (`FirewallWindowsService.OnStop`) или удалении службы (`DefaultLifecycleSystemOperations.UnregisterFirewallServiceAsync`) гарантировать удаление `PERSISTENT`/`BOOTTIME` WFP-объектов провайдера `ProxyControl NEXT` (`CleanupAllNextObjects` / `--cleanup-wfp`), чтобы правила `Default Deny` не оставались навсегда застрявшими в Windows BFE после остановки/удаления службы или перезагрузки.
- Пересмотреть поведение `StopCoordinatorProtectionOnToggleOffAsync`: при полном выключении защиты/тумблера прокси без активного ядра не оставлять висящий `DefaultDeny` в WFP, если пользователь не выбрал явное сохранение WFP-блокировки.

**Blocked by:** None (can start immediately)

**Status:** ready

- [ ] После `Allow Essentials` в режиме `Normal` работают: `ping` (ICMP), обновление/загрузка подписок в `ProxyControl.exe`, проверка/пинг прокси и системный DNS (`dnscache`), при этом неразрешённые сторонние приложения по-прежнему блокируются `Default Deny`.
- [ ] `AllowSystemDhcp` и `AllowSystemDns` синхронизируются с `PolicyDocument` и не затираются при сохранении настроек фаервола.
- [ ] Переключение фаервола в `Disabled` (как в настройках, так и в мониторе) синхронно и атомарно снимает WFP-ограничения и не блокирует трафик через `GlobalDefaultRoute = Block` в `PolicyEvaluator`/`sing-box`; при ошибке службы UI откатывает выбранный режим обратно.
- [ ] Остановка и удаление службы `ProxyControl.Firewall.Service` (включая кнопку удаления службы в настройках) очищают `PERSISTENT` и `BOOTTIME` WFP-фильтры `WfpNextIds.ProviderKey`, возвращая доступ к интернету даже после перезагрузки.
- [ ] Регрессионные unit/integration-тесты покрывают ICMP в `WfpFilterPlanCompiler`, `PolicyEvaluator` в режиме `Disabled`, синхронизацию `EnabledSystemExceptions` и очистку при остановке/удалении службы.
