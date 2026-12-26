# 01 — Фундамент Smooth UI: темы Dark/Light, ThemeService, SmoothMotionHelper, локализация и тесты

**Требования:** R01, R02, R03, R03.1, R04, R04.1, R06i, R08i, R08i.1, R09i, R10i, R11i, R13i
**Зависит от:** —
**Зона:** `ProxyControl/Services/ThemeService.cs` · `ProxyControl/Helpers/SmoothMotionHelper.cs` · `ProxyControl/Themes/` · `ProxyControl/App.xaml.cs` · `ProxyControl/Localization/` · `tests/ProxyControl.Tests/SmoothUiThemeTests.cs` · `Directory.Build.props`
**Волна:** 1
**Ревью:** да — фундамент
**Модель:** сильная

## Что должно заработать

Единый визуальный и анимационный фундамент Smooth UI:
- Обновлённый `Themes/DarkTheme.xaml` (стеклянные поверхности, 1px specular rim, лавандовый акцент `#8B7CFF`, `Segoe UI Variable Text`, `SmoothTabularText`, тонкий pill-скроллбар `7px` без OS-стрелок и с лавандовым hover/drag, подавление `FocusVisualStyle`, скруглённые шаблоны кнопок/переключателей/полей, сохранение **всех** существующих ключей совместимости и `CachedTabControlTemplate` с `PART_ItemsHolder`).
- Новый `Themes/LightTheme.xaml` с полным паритетом всех ресурсных ключей `DarkTheme.xaml` (airy milky-white frosted glass + `#7C6CF6` акцент + тёмный текст `#18162A`).
- `Services/ThemeService.cs`: загрузка/сохранение `%AppData%/ProxyControl/ui-theme.json` с `try/catch` fallback, переключение Dark/Light и Glass/Solid fallback, ReducedMotion (ручной флаг + системный `SystemParameters.ClientAreaAnimation`), Win32 `DwmSetWindowAttribute` (`20`, `33`, `38`).
- `Helpers/SmoothMotionHelper.cs`: кривые `CubicEase(EaseOut)`, длительности (`140/260/320/280ms`), fade/slide/translateX/scale/width, press-feedback кнопок и idle-stopping `SmoothValueAnimator` на `CompositionTarget.Rendering`.
- Инициализация `ThemeService.Initialize(this)` в `App.xaml.cs` (с сохранением загрузки локализации).
- Новые ключи локализации для блока «Внешний вид» (Dark/Light, Glass/Solid, Calm Mode) в **обоих** `Strings.resx` и `Strings.ru.resx`.
- Тесты `SmoothUiThemeTests.cs` (паритет ключей Dark/Light, `SmoothUiPreferences`, проверка DWM-контракта и наличия новых ресурсов).
- Увеличение `BuildNumber` в `Directory.Build.props` на `+1`.

## Из брифа, дословно

> «полностью переделай интерфейс приложения в сосответсвии с этим скиллом /smooth-ui-style»
> «что бы было красиво, прозрачно (типо стекло)»
> «при этом были плавные анимации плавыне»

## Разделы спецификации

Истории 1–6, 8, 10–14, 16, 17; Решения по реализации; Токены Smooth UI; `interfaces.md` §1–§3.

## Критерии приёмки

- [ ] `Themes/DarkTheme.xaml` и `Themes/LightTheme.xaml` содержат все обязательные ключи совместимости (`PrimaryAccentBrush`, `SurfaceMediumBrush`, `AccentBtn`, `DangerBtn`, `CachedTabControlTemplate` с `PART_ItemsHolder`) и все Smooth-токены
- [ ] `ThemeService` переключает темы, Glass/Solid и ReducedMotion, безопасно сохраняет/загружает `ui-theme.json` с fallback на Dark+Glass и вызывает `DwmSetWindowAttribute` (20, 33, 38) без исключений
- [ ] `SmoothMotionHelper` предоставляет fade/slide/translate/scale/width/press-feedback и idle-stopping `SmoothValueAnimator`, уважая `ThemeService.IsReducedMotionEffective`
- [ ] `ScrollBar` использует тонкий `7px` pill-шаблон без стрелок, с прозрачным треком и адаптивной к теме кистью `SmoothScrollThumbBrush`
- [ ] Все новые ключи локализации присутствуют и в `Strings.resx`, и в `Strings.ru.resx`
- [ ] `SmoothUiThemeTests`, `LocalizationParityTests`, `Ticket16eFirewallUiAndSchemaTests`, `Ticket17aVersioningTests` зелёные; `BuildNumber` увеличен на `+1`
