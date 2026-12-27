# Исследование кода для R01–R08

## R01 — Локализация RU/EN для `Views/Hub/*`
- Ресурсы: `ProxyControl/Resources/Strings.resx` (EN/default) и `ProxyControl/Resources/Strings.ru.resx` (RU). Файла `Strings.en.resx` нет.
- Загрузка: `ProxyControl/App.xaml.cs:140-163` (`App.LoadLocalizationResources()`) читает `ResourceManager("ProxyControl.Resources.Strings", ...)`, кладёт строки в `Application.Current.Resources[key]` и вызывает `App.LocalizationReloaded`.
- Переключение: `ProxyControl/Services/ThemeService.cs:100-106` (`SetLanguage`) вызывает `ApplyCulture`, `App.LoadLocalizationResources()`, сохраняет `ui-theme.json`, вызывает `ThemeChanged`.
- В `Views/Hub/*` сейчас нет ни одного `{DynamicResource}` для текста и подписки на `LocalizationReloaded`.

## R02 — Иконка в трее отсутствует
- `ProxyControl/Views/Hub/HubWindow.xaml.cs:25, 69-131`: `_trayIcon` создаётся в `OnHubLoaded` без `ForceCreate()` и вне визуального дерева.
- `ProxyControl/App.xaml.cs:119-123`: при `--autostart` окно `Show()` не вызывается → `OnHubLoaded` не срабатывает → `_trayIcon` не создаётся вообще.
- `proxy.ico` в `ProxyControl.csproj` имеет `<ApplicationIcon>proxy.ico</ApplicationIcon>` и `<Resource Include="proxy.ico"><CopyToOutputDirectory>Always</CopyToOutputDirectory></Resource>`.
- `AppLoggerService.Instance.Warning($"...", "Hub")` в `HubWindow.xaml.cs:129` — перепутаны местами message/category (обычный порядок: `Warning(category, message)` — проверить сигнатуру при правке).

## R03 — `AmbientOrbsLayer` крутится в фоне
- `HubWindow.xaml.cs:681-687` (`UpdateUiPauseState`) не вызывает `UpdateAmbientOrbsAnimation()`.
- `HubWindow.xaml.cs:204-224` (`UpdateAmbientOrbsAnimation`) не проверяет `IsVisible` и `WindowState != WindowState.Minimized`.

## R04 — Inline-переключатель `IsEnabled` в `HubFirewallPanel`
- `ActiveRuleItem.IsEnabled` (`FirewallMonitorViewModel.cs:150`) уже есть.
- `IFirewallMonitorRuleApplier` (`FirewallMonitorViewModel.cs:275-300`) имеет `UpdateRuleDirectionAsync` и `UpdateRuleActionAsync`, но нет `UpdateRuleEnabledAsync`.
- `CoordinatorFirewallMonitorRuleApplier` (`FirewallMonitorViewModel.cs:938, 989`).
- `HubFirewallPanel.xaml:1526-1760` — `ActiveRules` `ListBox`, 5 колонок.

## R05 — Плавные переключатели
- `SmoothToggleSwitch` в `Themes/DarkTheme.xaml:969-1059` и `LightTheme.xaml:969-1059` уже анимирован через `KnobTransform`.
- `HubPowerSwitchBtn` (`HubWindow.xaml:160-200`) переключает `HorizontalAlignment` без анимации.
- `HubSegRadio` (`HubWindow.xaml:93-126`, используется на 836/842/848) переключает фон/рамку мгновенно без скользящей индикаторной пилюли.

## R06 — Единый вид `ComboBox` и `Slider`
- В `Themes/DarkTheme.xaml` и `LightTheme.xaml` (строки 626–896) уже есть глобальные неявные стили `ComboBoxItem`, `ComboBox`, `SmoothSliderThumbStyle`, `Slider`.
- `HubWindow.xaml` (строка FireWall 1184–1192 и модалки) и `HubSettingsPanel.xaml` (`GlassOpacitySlider` 384–392, `SelectedDnsProvider` 630–638 и т. д.) используют глобальные стили.
- `HubFirewallPanel.xaml` (`HubPillCombo`, `HubCompactRuleCombo`) и `HubRulesPanel.xaml` (`HubInlineActionCombo`, `HubInlineProxyCombo`) дублируют локальные стили, из-за чего визуально отличаются.

## R07 — Клавиатурная навигация в списке прокси
- `HubProxiesPanel.xaml:495-580` использует `ScrollViewer` + `ItemsControl` (+ вложенный `ItemsControl` для подписок), а не `ListBox`.
- `HubProxiesPanel.xaml.cs:25-48`: выбор только по `MouseLeftButtonUp`, в `OnPreviewKeyDown` только `Escape`.

## R08 — Кнопка «Применить» и фейковый таймер 600мс
- `HubWindow.xaml.cs:339-364`: `_applyResetTimer` на 600мс вместо реального состояния.
- `MainViewModel.cs:794, 809, 824, 3115, 10318-10374`: есть `HasPendingRestart` и `IsApplyingRestart` (`true` во время `ApplyPendingRestartAsync`, `false` в `finally`).
