# 01 — Локализация и стили для новой архитектуры (док-рейл, Overview, Flyout, Settings Bento)

**Требования:** R01, R02, R04, R05i, R06i
**Зависит от:** —
**Зона:** `ProxyControl/Resources/Strings.resx` · `ProxyControl/Resources/Strings.ru.resx` · `ProxyControl/Themes/DarkTheme.xaml` · `ProxyControl/Themes/LightTheme.xaml` · `Directory.Build.props`
**Волна:** 1
**Ревью:** да — фундамент
**Модель:** сильная

## Что должно заработать

- Все новые ключи локализации для новой архитектуры (`Nav_Overview`, `Overview_Title`, `Overview_Subtitle`, `Overview_HeroStatus`, `Overview_ActiveNode`, `Overview_QuickActions`, `Overview_CheckpointsTitle`, `Overview_Kpp1Title`, `Overview_Kpp2Title`, `Overview_TopProcesses`, `Overview_OpenMonitor`, `Overview_OpenRules`, `Overview_OpenFirewall`, `Overview_OpenSimulator`, `Overview_OpenProxyDeck`, `Overview_NoActiveProcesses`, `ProxyPill_SwitchHint`, `ProxyPill_NoNode`, `ProxyPill_OpenDeck`, `Settings_Cat_All`, `Settings_Cat_Core`, `Settings_Cat_Dns`, `Settings_Cat_Security`, `Settings_Cat_Appearance`, `Settings_Cat_System`) добавлены синхронно в `Strings.resx` и `Strings.ru.resx` с полным паритетом.
- В `DarkTheme.xaml` и `LightTheme.xaml` добавлены переиспользуемые стили с полным паритетом ключей:
  - `SmoothRailRadio` (вертикальные иконочные+текстовые кнопки плавающего левого док-рейла, `FocusVisualStyle="{x:Null}"`, плавный hover)
  - `SmoothBentoTileBtn` (компактные квадратные/прямоугольные плитки быстрых действий `4×2` в стиле Quick Settings из `smooth-ui-style`)
  - `SmoothCentralPillBtn` (живая `46px` центральная пилюля с `CornerRadius="23"`, мягким 1px rim и hover glow)
  - `SmoothCategoryPillRadio` (пилюли категорий в Bento `Settings`)
- `Directory.Build.props`: `BuildNumber` увеличен с `55` на `56`.

## Критерии приёмки

- [ ] Все 25 новых ключей присутствуют и в `Strings.resx`, и в `Strings.ru.resx`
- [ ] `SmoothRailRadio`, `SmoothBentoTileBtn`, `SmoothCentralPillBtn`, `SmoothCategoryPillRadio` присутствуют в обеих темах с паритетом ключей
- [ ] `LocalizationParityTests`, `SmoothUiThemeTests`, `Ticket17aVersioningTests` зелёные; Release-сборка 0 ошибок
