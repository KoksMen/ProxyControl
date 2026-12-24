# Интерфейсы и границы (раунд 2)

## Контракты
1. **Трей (`MainWindow.xaml`):**
   - Подменю `Tray_FirewallMenu` должно иметь собственный `MenuItem.Template` с `<Popup>` и `IsItemsHost="True"` (аналогично `Tray_RoutingMode` и `Tray_SelectMainProxy`), чтобы реально раскрываться при наведении.
   - Внутри `Tray_FirewallMenu`: «Показать соединения» (`TrayOpenConnectionsCommand`), подменю/кнопки выбора режима FireWall (`Normal`, `Minimal`, `AllowOutgoing`, `BlockAll`, `Disabled`), переключатель «Разрешить локальный трафик» (`TrayToggleLocalTrafficCommand`).
   - В `Tray_RoutingMode`: оставить `BlackList`/`WhiteList` и добавить блок/подменю выбора режима прокси (`SystemProxy`, `Tun`, `Mixed`) с командами `TraySetSystemProxyModeCommand`, `TraySetTunModeCommand`, `TraySetMixedModeCommand`.

2. **Время действия правил (`R03`):**
   - `RuleExpirationMode`: `Permanent = 0`, `UntilAppRestart = 1`, `UntilSystemReboot = 2`, `For5Minutes = 5`, `For30Minutes = 30`, `For1Hour = 60`, `For4Hours = 240`, `For9Hours = 540`, `For24Hours = 1440`.
   - Поля `ExpirationMode` и `ExpiresAtUtc` (`DateTimeOffset?`) на `PolicyRule`, `SavedFirewallRule`, `TrafficRule`, `FirewallRuleEntryDto`.
   - UI: `ComboBox` выбора времени действия в `RuleModal` и `MonitorPresetModalOverlay`.
   - Очистка истёкших правил при старте ПО (`UntilAppRestart` и `ExpiresAtUtc <= UtcNow`).

3. **LAN и дочерние процессы в правилах FireWall (`R04`, `R05`):**
   - В `RuleModal` и `MonitorPresetModalOverlay` рядом с кнопкой `*` добавить кнопку `LAN` (быстрый выбор `LanOnly` / локальных адресов, не обходя других правил).
   - В `ActiveRuleItem` и `MonitorPresetRuleRequest` добавить `InheritToChildren`; в `MonitorPresetModalOverlay` добавить чекбокс `InheritToChildren`; в `OpenFirewallRuleModal` загружать `InheritToChildren`.

4. **Раздел «Фаервол и Hosts» (`R06`):**
   - В `MainWindow.xaml:4680-4922` разделить одну перегруженную карточку на две чистые карточки (`FireWall (WFP)` и `Hosts`) с понятной иерархией кнопок и выровненными отступами.
