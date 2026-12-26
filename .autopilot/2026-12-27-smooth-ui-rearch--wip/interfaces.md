# Границы и контракты (`smooth-ui-rearch`)

## Общие правила
- Сохранить все существующие ViewModels, команды, `x:Name`, модальные `Panel.ZIndex` (999..3000), `TabContentCache.IsCached="True"`, 5 карточек `Rules` (`Height="68"`), паритет `ProxyControl/Resources/Strings*.resx`.
- Не менять `Views/FirewallMonitorView.xaml` и `Views/RulesNextView.xaml` (они уже в Smooth-стиле и проходят все тесты).
- Увеличивать `BuildNumber` в `Directory.Build.props` на `+1` после каждого тикета (сейчас `55`).

## Границы новых модулей
1. **Локализация (`ProxyControl/Resources/Strings.resx` и `Strings.ru.resx`):**
   - Добавить ключи для нового док-рейла, `Overview` (Smooth Control Center), Quick Proxy Flyout и категорий `Settings` (полный паритет EN/RU).
   - Ключи: `Nav_Overview`, `Overview_Title`, `Overview_Subtitle`, `Overview_HeroStatus`, `Overview_ActiveNode`, `Overview_QuickActions`, `Overview_CheckpointsTitle`, `Overview_Kpp1Title`, `Overview_Kpp2Title`, `Overview_TopProcesses`, `Overview_OpenMonitor`, `Overview_OpenRules`, `Overview_OpenFirewall`, `Overview_OpenSimulator`, `Overview_OpenProxyDeck`, `Overview_NoActiveProcesses`, `ProxyPill_SwitchHint`, `ProxyPill_NoNode`, `ProxyPill_OpenDeck`, `Settings_Cat_All`, `Settings_Cat_Core`, `Settings_Cat_Dns`, `Settings_Cat_Security`, `Settings_Cat_Appearance`, `Settings_Cat_System`.
2. **`MainWindow.xaml` + `MainWindow.xaml.cs`:**
   - **Floating 3-Island Top Bar (Row 0):** Brand/Status island (`40px`) · **Living Central Proxy/Traffic Pill (`46px`)** · Utility/Window island (`40px`).
   - **Floating Left Glass Nav Rail (Row 1, Col 0):** `Overview`, `Rules`, `Monitor`, `Logs`, `Firewall`, `Settings` + вертикальный скользящий индикатор (`NavRailActiveIndicator`, `TranslateTransform.Y`) + быстрые переключатели `Glass/Solid` и `Dark/Light`.
   - **Quick Proxy Flyout (`ProxyFlyoutOverlay`, `Panel.ZIndex="800"`):** весь прежний Proxy Header (подписки, карточки узлов, спиннер, тест, пин, добавить/править прокси) переносится сюда — закрывается кликом по backdrop, `×`, повторным кликом по центральной пилюле или `Esc`.
   - **Overview Panel (`OverviewOverlay` / client-side panel при активном `Overview`):** Bento Smooth Control Center с живыми биндингами к `MainViewModel` (трафик, статус службы, активный узел, КПП 1/КПП 2, топ процессов, `4×2` плитки быстрых действий).
   - **Settings Bento Categories:** пилюли-фильтры категорий (`All`, `Core`, `Dns`, `Security`, `Appearance`, `System`) поверх существующих карточек настроек, переключающие видимость групп карточек с плавным fade+slide.

## Швы тестирования
- `dotnet build ProxyControl/ProxyControl.csproj -c Release --no-restore -m:1 --disable-build-servers`
- `dotnet test tests/ProxyControl.Tests/ProxyControl.Tests.csproj --no-restore -c Debug -m:1 --disable-build-servers --filter "FullyQualifiedName~SmoothUiThemeTests|FullyQualifiedName~LocalizationParityTests|FullyQualifiedName~Ticket16eFirewallUiAndSchemaTests|FullyQualifiedName~Ticket14cModalZOrderTests|FullyQualifiedName~Ticket14fWfpExitDialogTests|FullyQualifiedName~Ticket14eRoutingModeCardLayoutTests|FullyQualifiedName~UiResponsiveness12fTests|FullyQualifiedName~Ticket17aVersioningTests"`
