# Границы и правила проекта

## Проектные правила (из `carried.md` и `AGENTS.md`)
- Для правил Firewall без хэша при первом запуске автоматически запоминать текущий SHA-256.
- Рядом с невалидным правилом Firewall должна быть кнопка «Принять новый хэш».
- В `WhiteList` разблокированное в Firewall приложение ходит напрямую (`Direct`); в `BlackList` — через выбранный прокси; если в `BlackList` прокси не выбран — блокируется и правило помечается как проблемное.
- `ExternalIpv6Block`, `PCN Raw Socket Block`, `PCN loopback-core-block` не трогать.
- В режиме `Normal` + `ProxyOnly` показывать бейдж `Только через локальный прокси` без изменения WFP.
- Версия задаётся только в `Directory.Build.props` (`BuildNumber +1` после каждого тикета/правки).
- Сохранять воздушный полупрозрачный Smooth Glass стиль (не делать Light Glass непрозрачным).
- Не использовать `CornerRadius="999"` в WPF (всегда `Height / 2`).
- Не ломать `MainWindow.xaml` и `MainWindow.AllowClose`.
- Сборка Release с `--no-incremental` после XAML-правок.

## Границы, решённые в спецификации
1. **`HubWindow` tray & lifecycle (`T01` — `R02`, `R03`, `R05`, `R08`):**
   - Владеет: `ProxyControl/Views/Hub/HubWindow.xaml`, `ProxyControl/Views/Hub/HubWindow.xaml.cs`, `ProxyControl/App.xaml.cs`.
   - Экспонирует: `InitializeTrayIcon()` (вызывается так, чтобы `_trayIcon` создавался и в режиме `--autostart`), `UpdateAmbientOrbsAnimation()` (учитывает `IsVisible && WindowState != WindowState.Minimized`), `HubPowerSwitchBtn` с `TranslateTransform` анимацией, скользящую pill-подложку в сегменте режимов, `ApplyPendingRestartButton` привязанный к `MainViewModel.IsApplyingRestart`.
   - Скрывает: детали `ForceCreate()` / загрузки `proxy.ico`.
2. **`FirewallMonitor` rule toggle (`T02` — `R04`):**
   - Владеет: `ProxyControl/ViewModels/FirewallMonitorViewModel.cs`, `ProxyControl/Views/Hub/HubFirewallPanel.xaml`, `ProxyControl/Views/Hub/HubFirewallPanel.xaml.cs`, тест в `tests/ProxyControl.Tests/`.
   - Экспонирует: `Task UpdateRuleEnabledAsync(string ruleId, bool isEnabled, CancellationToken cancellationToken = default)` в `IFirewallMonitorRuleApplier`, `CoordinatorFirewallMonitorRuleApplier` и `FirewallMonitorViewModel`.
   - Шов для тестов: `IFirewallMonitorRuleApplier` (существующий тестовый шов).
3. **`HubProxiesPanel` keyboard navigation (`T03` — `R07`):**
   - Владеет: `ProxyControl/Views/Hub/HubProxiesPanel.xaml`, `ProxyControl/Views/Hub/HubProxiesPanel.xaml.cs`.
   - Экспонирует: клавиатурная навигация (`Up`/`Down`/`Home`/`End`/`Enter`) по видимым прокси-узлам.
4. **Unified Glass Theme Styles (`T04` — `R06`):**
   - Владеет: `ProxyControl/Themes/DarkTheme.xaml`, `ProxyControl/Themes/LightTheme.xaml`, при необходимости точечное обновление `ComboBox`/`Slider` в `HubWindow.xaml`, `HubSettingsPanel.xaml`, `HubFirewallPanel.xaml`, `HubRulesPanel.xaml`.
   - Экспонирует: глобальные неявные стили `ComboBox`, `ComboBoxItem`, `Slider` + компактный вариант `SmoothCompactComboBox` (если нужен для 26–28px строк).
5. **Hub RU/EN Localization (`T05` — `R01`):**
   - Владеет: `ProxyControl/Resources/Strings.resx`, `ProxyControl/Resources/Strings.ru.resx`, все `ProxyControl/Views/Hub/*.xaml` и `*.xaml.cs`.
   - Экспонирует: ключи `Hub_*` в обоих `.resx` и подписка на `App.LocalizationReloaded` для динамических строк из code-behind.
   - Шов для тестов: `LocalizationParityTests`.

## Реализованные интерфейсы (по таскам)
- **T03 (`R07`):** `HubProxiesPanel` экспонирует `DependencyProperty FocusedProxyProperty` / `ProxyItem? FocusedProxy`.
- **T02 (`R04`):** `IFirewallMonitorRuleApplier.UpdateRuleEnabledAsync(string ruleId, bool isEnabled, CancellationToken cancellationToken = default)`, `CoordinatorFirewallMonitorRuleApplier.UpdateRuleEnabledAsync(...)`, `FirewallMonitorViewModel.UpdateRuleEnabledAsync(...)`.
- **T01 (`R02`, `R03`, `R05`, `R08`):** `public void HubWindow.InitializeTrayIcon()`, `internal void HubWindow.DisposeTrayIcon()`.
- **T04 (`R06`):** `Style x:Key="SmoothCompactComboBox" TargetType="{x:Type ComboBox}"` (`Height=28`, `CornerRadius=14`) в `DarkTheme.xaml` и `LightTheme.xaml`.
- **T05 (`R01`):** 273 ключа `Hub_*` в `Strings.resx` и `Strings.ru.resx`; `HubWindow.OnLocalizationReloaded()`, `HubFirewallPanel.OnLocalizationReloaded()`.

## Стек и команды проверки (из корня `ProxyControl`)
- **Стек:** .NET 10 Windows (`net10.0-windows`), WPF, `Hardcodet.NotifyIcon.Wpf` 2.0.1.
- **Сборка Release (после XAML-правок):**
  `dotnet build ProxyControl/ProxyControl.csproj -c Release --no-restore --no-incremental -m:1 --disable-build-servers`
- **Быстрая сборка Debug:**
  `dotnet build ProxyControl/ProxyControl.csproj -c Debug --no-restore -m:1 --disable-build-servers`
- **Таргетные UI/регрессионные тесты:**
  `dotnet test tests/ProxyControl.Tests/ProxyControl.Tests.csproj --no-restore -c Debug -m:1 --disable-build-servers --filter "FullyQualifiedName~SmoothUiThemeTests|FullyQualifiedName~LocalizationParityTests|FullyQualifiedName~Ticket16eFirewallUiAndSchemaTests|FullyQualifiedName~Ticket14cModalZOrderTests|FullyQualifiedName~Ticket14fWfpExitDialogTests|FullyQualifiedName~Ticket14eRoutingModeCardLayoutTests|FullyQualifiedName~UiResponsiveness12fTests|FullyQualifiedName~Ticket17aVersioningTests"`
- **Точечный запуск одного теста:**
  `dotnet test tests/ProxyControl.Tests/ProxyControl.Tests.csproj --no-restore -c Debug -m:1 --disable-build-servers --filter "FullyQualifiedName~<TestClassName>"`

