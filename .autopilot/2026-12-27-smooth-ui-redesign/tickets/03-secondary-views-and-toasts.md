# 03 — Вторичные представления и тосты: FirewallMonitorView, RulesNextView, ProcessPickerWindow, StatusToast, UpdateToast

**Требования:** R02, R03, R03.1, R04, R05, R06i, R08i, R09i, R10i, R11i, R12i, R13i
**Зависит от:** 02
**Зона:** `ProxyControl/Views/` · `Directory.Build.props`
**Волна:** 3
**Ревью:** нет
**Модель:** сильная

## Что должно заработать

Все вторичные экраны и всплывающие окна переведены на единый стиль Smooth UI:
- `Views/FirewallMonitorView.xaml` (+ `.cs`): стеклянный баннер WFP, плавные pill подтабы (с сохранением `TabContentCache.IsCached="True"`), ровно **2** `DataGrid` (`EventsGrid` + правила) со стеклянными поверхностями, 1px rim, `tabular-nums`, адаптивными pill-скроллбарами и аккуратными статус-чипами.
- `Views/RulesNextView.xaml` (+ `.cs`): стеклянные карточки симулятора и конфликтов, скруглённые лавандовые CTA, `tabular-nums`, нулевой OS focus chrome.
- `Views/ProcessPickerWindow.xaml` (+ `.cs`): frameless скруглённое DWM окно (`ThemeService.ApplyDwmAttributes`), стеклянная подложка, поиск-пилюля, кастомный скроллбар, отсутствие захардкоженных dark-only hex-цветов.
- `Views/StatusToast.xaml` (+ `.cs`) и `Views/UpdateToast.xaml` (+ `.cs`): плавающие стеклянные карточки-тосты (`CornerRadius="18"`, `1px` specular rim, ambient shadow, `tabular-nums`, отсутствие захардкоженных hex-цветов) с плавной анимацией появления `fade + slide (Y 12→0)` через `SmoothMotionHelper`.
- Финальное увеличение `BuildNumber` в `Directory.Build.props` на `+1` и проверка Release-сборки.

## Из брифа, дословно

> «полностью переделай интерфейс приложения в сосответсвии с этим скиллом /smooth-ui-style»
> «что бы было красиво, прозрачно (типо стекло)»
> «при этом были плавные анимации плавыне»
> «и всё выглядело красиво и правильно»

## Разделы спецификации

Истории 2–6, 8, 10–16; `interfaces.md` §1–§3.

## Критерии приёмки

- [ ] `FirewallMonitorView.xaml` сохраняет `TabContentCache.IsCached="True"`, `EventsGrid`, `FwSearchBox`, `FwHiddenProcessesToggle` и ровно **2** `DataGrid`
- [ ] `RulesNextView.xaml`, `ProcessPickerWindow.xaml`, `StatusToast.xaml`, `UpdateToast.xaml` используют `{DynamicResource}` Smooth-кисти (без жёстких dark-only hex для фонов/текста) и корректно выглядят в Dark и Light темах
- [ ] `ProcessPickerWindow` применяет `ThemeService.ApplyDwmAttributes`, `StatusToast`/`UpdateToast` плавно появляются с `SmoothMotionHelper.AnimateFadeSlideIn`
- [ ] Release-сборка `ProxyControl.csproj` проходит без ошибок, `LocalizationParityTests`, `UiResponsiveness12fTests`, `SmoothUiThemeTests`, `Ticket17aVersioningTests` зелёные; `BuildNumber` увеличен на `+1`
