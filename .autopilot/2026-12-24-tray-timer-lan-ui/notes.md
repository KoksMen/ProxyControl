# Заметки по кодовой базе (раунд 2: трей, таймер правил, LAN/дочерние, Фаервол и Hosts)

## R01 / R02 — Контекстное меню в трее
- `ProxyControl/MainWindow.xaml:1350-1709`: `<tb:TaskbarIcon x:Name="TrayIcon">`.
  - Причина «просто надпись FireWall»: общий `Style TargetType="MenuItem"` в `<ContextMenu.Resources>` (1359-1412) задаёт `ControlTemplate` без `<Popup>` и `IsItemsHost="True"`. `Tray_RoutingMode` и `Tray_SelectMainProxy` явно переопределяют `MenuItem.Template` с `<Popup>`, а `Tray_FirewallMenu` (1618-1703) — нет.
  - В `Tray_RoutingMode` (1450-1506) есть только `IsBlackListMode` (`TraySetBlackListModeCommand`/`TraySetWhiteListModeCommand`), нет переключения `ProxyRoutingMode` (`SystemProxy`, `Tun`, `Mixed`).
- `ProxyControl/ViewModels/MainViewModel.cs`:
  - `IsBlackListMode` (2642-2656), `RoutingMode` (207-246), `IsSystemProxyMode`/`IsTunOnlyMode`/`IsMixedMode` (249-265).
  - `AllowLocalTraffic` — при `true` добавляет глобальное правило Allow на `LanV4Subnets`/`LanV6Subnets` в WFP ниже явных `Block`-правил и **не** направляет трафик через Sing-Box/Xray.

## R03 — Время действия правил (как в TinyWall)
- Референс `TinyWall`: `AppExceptionTimer` (`Permanent=0`, `Until_Reboot=-1`, `For_5_Minutes=5`, `For_30_Minutes=30`, `For_1_Hour=60`, `For_4_Hours=240`, `For_9_Hours=540`, `For_24_Hours=1140`).
- В `ProxyControl`:
  - `src/ProxyControl.Domain/Enums.cs` и `src/ProxyControl.Contracts/FirewallEnums.cs`: добавить `RuleExpirationMode` (`Permanent=0`, `UntilAppRestart=1`, `UntilSystemReboot=2`, `For5Minutes=5`, `For30Minutes=30`, `For1Hour=60`, `For4Hours=240`, `For9Hours=540`, `For24Hours=1440`).
  - `PolicyRule` (`src/ProxyControl.Domain/PolicyModels.cs`), `SavedFirewallRule` (`ProxyControl/Models/SaveData.cs`), `TrafficRule` (`ProxyControl/Models/RuleModels.cs`), `FirewallRuleEntryDto` (`src/ProxyControl.Contracts/RealOperationsDtos.cs`): добавить `ExpirationMode` (`RuleExpirationMode`) и `ExpiresAtUtc` (`DateTimeOffset?`, уже есть в `PolicyRule`!).
  - В `MainViewModel`: при старте ПО очищать правила с `UntilAppRestart` и истёкшим `ExpiresAtUtc`; при обнаружении перезагрузки ПК (сравнивая `Environment.TickCount64` / время загрузки ОС с временем создания правила) очищать `UntilSystemReboot`.

## R04 — Кнопка «Разрешить локальные адреса (LAN)» в правилах FireWall
- В `MainWindow.xaml` в `RuleModal` (6832-6849) и `MonitorPresetModalOverlay` (7185-7201) есть только кнопка `*` (`SetModalAllHostsCommand` / `SetPresetAllDestinationsCommand`).
- Добавить кнопку `LAN` (использующую локальные подсети / `LanOnly` без обхода остальных правил через прокси/sing-box).

## R05 — Чекбокс `InheritToChildren` в правилах FireWall
- В `MainWindow.xaml:7007-7012` чекбокс `ModalInheritToChildren` есть только в `RuleModal`.
- Добавить `InheritToChildren` в:
  - `ActiveRuleItem` (чтобы загружалось при редактировании правила из `FirewallMonitorView`),
  - `MonitorPresetRuleRequest` и `MonitorPresetModalOverlay` (`MainWindow.xaml:7094-7380`),
  - отображение бейджа/иконки или столбца в `FirewallMonitorView.xaml` (если уместно).

## R06 — Раздел настроек «Фаервол и Hosts»
- `ProxyControl/MainWindow.xaml:4680-4922` (`<!-- Firewall & Hosts Section -->`).
- Разделить на 2 аккуратные, визуально чистые карточки (`CornerRadius="8"`, единые отступы `Margin="0,0,0,12"`):
  1. **FireWall (WFP):** режим защиты, регистрация `Firewall.Service`, системные исключения DHCP/DNS, поведение WFP при выходе и кнопка полной очистки.
  2. **Hosts:** статус файла, выбор политики, иерархия кнопок (главные действия отдельно от вторичных), алерт конфликта и аккуратная история изменений.
