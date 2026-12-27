# Границы и контракты проекта (`smooth-ui-redesign`)

## Правила проекта (из `carried.md` и `AGENTS.md`)
- Для правил Firewall без хэша при первом запуске автоматически запоминать текущий SHA-256.
- Рядом с невалидным правилом Firewall должна быть кнопка «Принять новый хэш».
- В `WhiteList` разблокированное в Firewall приложение ходит напрямую (`Direct`); в `BlackList` — через выбранный прокси; если в `BlackList` прокси не выбран — блокируется и правило помечается как проблемное.
- `ExternalIpv6Block`, `PCN Raw Socket Block`, `PCN loopback-core-block` не трогать.
- В режиме `Normal` + `ProxyOnly` показывать бейдж `Только через локальный прокси` без изменения WFP.
- **Версионирование:** единый источник версии — `ProxyControl/Directory.Build.props` (`VersionPrefix=4.0.0`, `BuildNumber` увеличивается на `+1` после каждого тикета).
- **Локализация:** ноль захардкоженных пользовательских строк; 100% паритет `Strings.resx` и `Strings.ru.resx`.
- **XAML-тесты:** не ломать `Ticket14cModalZOrderTests`, `Ticket14fWfpExitDialogTests`, `Ticket14eRoutingModeCardLayoutTests`, `UiResponsiveness12fTests`, `LocalizationParityTests`, `Ticket16eFirewallUiAndSchemaTests`.

## Границы, решённые в спецификации

### 1. `Services/ThemeService.cs`
- **Владеет:** текущими параметрами внешнего вида (`IsDark`, `IsGlassEnabled`, `IsReducedMotion`), переключением словарей `Themes/DarkTheme.xaml` и `Themes/LightTheme.xaml`, переключением Glass vs Solid кистей, сохранением в `ui-theme.json`, применением DWM-атрибутов на WPF `Window`.
- **Экспонирует:**
  - `public sealed class SmoothUiPreferences { public bool IsDark { get; set; } = true; public bool IsGlassEnabled { get; set; } = true; public bool IsReducedMotion { get; set; } = false; }`
  - `public static class ThemeService`
    - `public static bool IsDark { get; }`
    - `public static bool IsGlassEnabled { get; }`
    - `public static bool IsReducedMotion { get; }`
    - `public static bool IsReducedMotionEffective { get; }` (`IsReducedMotion || !SystemParameters.ClientAreaAnimation`)
    - `public static event EventHandler? ThemeChanged;`
    - `public static void Initialize(Application app)` — загружает `ui-theme.json` (с safe fallback), применяет ресурсы.
    - `public static void ApplyTheme(bool isDark, bool isGlassEnabled, bool isReducedMotion)` — обновляет словари, Solid/Glass прозрачности, кисти скроллбаров, сохраняет `ui-theme.json` и шлёт `ThemeChanged`.
    - `public static void ToggleDarkLight()`
    - `public static void ToggleGlass()`
    - `public static void ToggleReducedMotion()`
    - `public static void ApplyDwmAttributes(Window window)` — ставит `DWMWA_USE_IMMERSIVE_DARK_MODE=20`, `DWMWA_WINDOW_CORNER_PREFERENCE=33` (`DWMWCP_ROUND=2`), `DWMWA_SYSTEMBACKDROP_TYPE=38` (`DWMSBT_TRANSIENTWINDOW=3` / `DWMSBT_MAINWINDOW=2` при Glass, `DWMSBT_NONE=1` при Solid). Без исключений на неподдерживаемых версиях ОС.
- **Скрывает:** путь хранения `ui-theme.json`, Win32 P/Invoke `dwmapi.dll`, обновление ресурсов словарей.

### 2. `Helpers/SmoothMotionHelper.cs`
- **Владеет:** едиными кривыми и длительностями Smooth-анимаций, проверкой `ThemeService.IsReducedMotionEffective`, idle-stopping `CompositionTarget.Rendering` интерполятором.
- **Экспонирует:**
  - `public static readonly TimeSpan FastDuration` (`140ms`), `TabDuration` (`260ms`), `MediumDuration` (`320ms`), `ToastDuration` (`280ms`)
  - `public static void AnimateFadeIn(UIElement element, TimeSpan? duration = null)`
  - `public static void AnimateFadeSlideIn(UIElement element, double fromOffsetY = 10, TimeSpan? duration = null)`
  - `public static void AnimateTranslateX(UIElement element, double toX, TimeSpan? duration = null)`
  - `public static void AnimateScale(UIElement element, double toScale, TimeSpan? duration = null)`
  - `public static void AnimateWidth(FrameworkElement element, double toWidth, TimeSpan? duration = null)`
  - `public static void AttachButtonPressFeedback(ButtonBase button)`
  - `public sealed class SmoothValueAnimator` — `SetTarget(double value)`, авто-отписка от `CompositionTarget.Rendering` при `|current - target| < 0.05`.
- **Скрывает:** работу с `Storyboard`, `CubicEase`, `TranslateTransform`, `ScaleTransform`, `CompositionTarget.Rendering`.

### 3. `Themes/DarkTheme.xaml` и `Themes/LightTheme.xaml`
- **Владеет:** всеми цветовыми токенами, кистями стекла/solid fallback, specular rim, акцентом `#8B7CFF`, шрифтами `Segoe UI Variable Text`, `SmoothTabularStyle`, кастомным тонким pill-скроллбаром, стилями кнопок/пилюль/карточек/табов (`CachedTabControlTemplate` с `PART_ItemsHolder`).
- **Обязательные ключи совместимости:** все существующие ключи из исходного `DarkTheme.xaml` (`PrimaryAccentBrush`, `SecondaryAccentBrush`, `SuccessColorBrush`, `WarningColorBrush`, `ErrorColorBrush`, `SurfaceDarkBrush`, `SurfaceMediumBrush`, `SurfaceLightBrush`, `BorderColorBrush`, `ForegroundBrush`, `ForegroundMutedBrush`, `ForegroundSubtleBrush`, `ForegroundDisabledBrush`, `IconColorBrush`, `AccentBtn`, `DangerBtn`, `CachedTabControlTemplate`, и т.д.).
- **Новые Smooth-ключи:** `SmoothGlassBgBrush`, `SmoothGlassIslandBrush`, `SmoothGlassOverBrush`, `SmoothGlassRimBrush`, `SmoothGlassRimActiveBrush`, `SmoothAccentBrush`, `SmoothAccentSoftBrush`, `SmoothAccentOutlineBrush`, `SmoothRecessedBgBrush`, `SmoothScrollThumbBrush`, `SmoothHoverOverlayBrush`, `SmoothCardShadowEffect`, `SmoothPillShadowEffect`, `SmoothTabularText`, `SmoothPillBtn`, `SmoothIslandBorder`, `SmoothGlassOverBorder`, `SmoothCardBorder`, `SmoothTabPillRadio`.

## Швы тестирования
- Существующий проект `ProxyControl/tests/ProxyControl.Tests/ProxyControl.Tests.csproj` (`LocalizationParityTests`, `Ticket14cModalZOrderTests`, `Ticket14fWfpExitDialogTests`, `Ticket14eRoutingModeCardLayoutTests`, `UiResponsiveness12fTests`, `Ticket16eFirewallUiAndSchemaTests`, `Ticket17aVersioningTests`).
- Новый лёгкий тест-файл `tests/ProxyControl.Tests/SmoothUiThemeTests.cs`: проверяет наличие и паритет ключей `DarkTheme.xaml`/`LightTheme.xaml`, `SmoothUiPreferences` дефолты, наличие `ThemeService` и `SmoothMotionHelper`, корректность `DwmSetWindowAttribute` и сохранения `ui-theme.json`, отсутствие сломанных `DynamicResource` ключей.

## Выставленные интерфейсы (из завершённых тасков)
- **T01:** `SmoothUiPreferences { IsDark, IsGlassEnabled, IsReducedMotion }`; `ThemeService { IsDark, IsGlassEnabled, IsReducedMotion, IsReducedMotionEffective, ThemeChanged, Initialize(Application), ApplyTheme(bool,bool,bool), ToggleDarkLight(), ToggleGlass(), ToggleReducedMotion(), ApplyDwmAttributes(Window) }`; `SmoothMotionHelper { FastDuration(140ms), TabDuration(260ms), MediumDuration(320ms), ToastDuration(280ms), AnimateFadeIn, AnimateFadeSlideIn, AnimateTranslateX, AnimateScale, AnimateWidth, AttachButtonPressFeedback }`; `SmoothValueAnimator { Current, Target, IsRunning, SetTarget(double), Stop() }`. Локализация лежит в `ProxyControl/Resources/Strings*.resx`.
- **T02:** `MainWindow { ThemeToggleButton_Click, AppearanceDarkBtn_Click, AppearanceLightBtn_Click, AppearanceGlassBtn_Click, AppearanceSolidBtn_Click, AppearanceMotionSmoothBtn_Click, AppearanceMotionReducedBtn_Click, NavPillGrid_SizeChanged, MainTabControl_SelectionChanged }`. `SavePresetCommand` обёрнут в `WrapPanel` (`Ticket16eFirewallUiAndSchemaTests`).
- **T03:** `ProcessPickerWindow` подписывается на `ThemeService.ThemeChanged` и вызывает `ApplyDwmAttributes` (отписка в `Closed`); `StatusToast`/`UpdateToast` анимируют `ToastRoot` через `SmoothMotionHelper.AnimateFadeSlideIn(12, ToastDuration)` на `Loaded`; `FirewallMonitorView` тулбар вмещается в 1200px/720px.
