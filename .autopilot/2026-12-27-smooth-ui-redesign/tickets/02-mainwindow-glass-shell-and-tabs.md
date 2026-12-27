# 02 — Редизайн MainWindow: DWM стекло, орбы фона, островки шапки, пилюля навигации, вкладки и 9 модалок

**Требования:** R02, R03, R03.1, R04, R04.1, R05, R06i, R07i, R08i, R09i, R10i, R11i, R12i, R13i, A01
**Зависит от:** 01
**Зона:** `ProxyControl/MainWindow.xaml` · `ProxyControl/MainWindow.xaml.cs` · `Directory.Build.props`
**Волна:** 2
**Ревью:** нет
**Модель:** сильная

## Что должно заработать

Главное окно полностью переведено на Smooth UI:
- DWM скругления и Acrylic/Mica backdrop (`ThemeService.ApplyDwmAttributes(this)` при `Loaded` и при `ThemeChanged`).
- Ненавязчивые фоновые градиентные орбы (`RadialGradientBrush`) с медленным плавным дрейфом (останавливается при Solid / Reduced Motion).
- **Плавающие стеклянные островки шапки (`40px`):** левый островок (логотип, заголовок, версия с `tabular-nums`, статус службы, бейдж режима) и правый островок (Pin, Restart/Apply, Test, быстрый переключатель темы **Dark/Light**, Tray/Min/Max/Close).
- **Центральная выделенная пилюля навигации (`46px`):** 5 вкладок (`Rules`, `Monitor`, `Logs`, `FirewallMonitor`, `Settings`) с плавно **скользящей лавандовой капсулой** (`TranslateTransform.X`, `260ms CubicEase`) и fade+slide переходом контента при смене `CurrentView`.
- **Startup entrance:** мягкий fade + scale (`0.975 → 1.0`, `280ms`).
- Стеклянные карточки и `tabular-nums` в `Proxy Header`, `PendingRestart` баннере (тёплый янтарный акцент), `Rules` (5 карточек заголовка строго `Height="68"` и точными margin `(0,0,8,6)` / `(0,0,0,6)`!), `Settings` (плюс новая карточка **Внешний вид** с переключателями Dark/Light, Glass/Solid, Calm Mode), `Monitor` и `Logs`.
- Все **9 модальных оверлеев** переведены на вложенное стекло (`SmoothGlassOverBrush`, `CornerRadius="20"`, 1px rim, мягкая тень) при **строгом** сохранении `x:Name`, `Grid.RowSpan="2"`, `WindowChrome.IsHitTestVisibleInChrome="True"` и `Panel.ZIndex` (999..3000, `ConfirmModalOverlay` максимальный).
- Сохранены `WindowRootBorder` с единственным 2-строчным `Grid` без колонок, все `TabContentCache.IsCached="True"`, все `ScrollChanged` и горячие клавиши.
- Увеличение `BuildNumber` в `Directory.Build.props` на `+1`.

## Из брифа, дословно

> «полностью переделай интерфейс приложения в сосответсвии с этим скиллом /smooth-ui-style»
> «что бы было красиво, прозрачно (типо стекло)»
> «при этом были плавные анимации плавыне»
> «и всё выглядело красиво и правильно»

## Разделы спецификации

Истории 2–17; `interfaces.md` §1–§3.

## Критерии приёмки

- [ ] `MainWindow` применяет `ThemeService.ApplyDwmAttributes` и обновляет визуальный вид при переключении Dark/Light, Glass/Solid и ReducedMotion
- [ ] Навигация выполнена как выделенная `46px` пилюля со скользящим лавандовым индикатором (`TranslateTransform.X`), контент вкладок плавно появляется (fade+slide)
- [ ] В шапке есть быстрый переключатель Dark/Light, в `Settings` — карточка «Внешний вид» (тема, стекло/плотный фон, спокойный режим)
- [ ] Все 9 модальных оверлеев используют `SmoothGlassOverBrush` с сохранением `Panel.ZIndex`, `x:Name` и `ExitPromptModalOverlay` контракта
- [ ] Числовые показатели (скорости, счётчики, порты, версия) используют `Typography.NumeralAlignment="Tabular"`
- [ ] `Ticket14cModalZOrderTests`, `Ticket14fWfpExitDialogTests`, `Ticket14eRoutingModeCardLayoutTests`, `UiResponsiveness12fTests`, `LocalizationParityTests` зелёные; `BuildNumber` увеличен на `+1`
