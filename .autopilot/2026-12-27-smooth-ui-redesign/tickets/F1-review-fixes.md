# F1 — Закрытие замечаний код-ревью ветки

**Требования:** R04, R05, R06i, R10i, R11i, R12i, R13i
**Зависит от:** —
**Зона:** `ProxyControl/Helpers/SmoothMotionHelper.cs` · `ProxyControl/Themes/DarkTheme.xaml` · `ProxyControl/Themes/LightTheme.xaml` · `ProxyControl/MainWindow.xaml` · `Directory.Build.props`
**Волна:** 4
**Ревью:** да — ремонт ветки
**Модель:** сильная

## Что должно заработать

Закрыты все 3 замечания `FIX NOW` из финального код-ревью ветки:
1. `SmoothMotionHelper.cs`: `EnsureTranslateTransform` и `EnsureScaleTransform` оборачивают существующий `RenderTransform` в `TransformGroup`, если он другого типа, вместо перезаписи.
2. `DarkTheme.xaml`, `LightTheme.xaml`, `MainWindow.xaml`: убран `Focusable="False"` из `SmoothPillBtn`, `SmoothTabPillRadio` и стиля `RadioButton` внутри `NavPillGrid` (остаётся `FocusVisualStyle="{x:Null}"`), чтобы клавиатурная навигация (Tab) работала.
3. `DarkTheme.xaml`, `LightTheme.xaml`: в `MinimalScrollRepeatButtonStyle` убран `IsHitTestVisible="False"`, а кнопки трека скроллбара переключены с `Line*Command` на `PageUp/Down/Left/RightCommand`.
4. `Directory.Build.props`: `BuildNumber` увеличен с `53` на `54`.

## Критерии приёмки

- [ ] `EnsureTranslateTransform` и `EnsureScaleTransform` сохраняют существующий `RenderTransform` через `TransformGroup`
- [ ] В `SmoothPillBtn`, `SmoothTabPillRadio` и `NavPillGrid` `RadioButton` нет `Focusable="False"`, но остаётся `FocusVisualStyle="{x:Null}"`
- [ ] Клик по треку скроллбара в Dark и Light темах использует `PageUp/Down/Left/RightCommand` и не заблокирован `IsHitTestVisible="False"`
- [ ] Release-сборка зелёная, таргетные тесты зелёные, `BuildNumber` увеличен на `+1`
