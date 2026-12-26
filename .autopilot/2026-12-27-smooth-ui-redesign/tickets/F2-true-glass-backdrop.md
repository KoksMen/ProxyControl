# F2 — Настоящая прозрачность DWM стекла, BlurEffect на орбах и ContextMenu в стиле Glass::over

**Требования:** R02, R03, R05, R12i, R13i
**Зависит от:** —
**Зона:** `ProxyControl/MainWindow.xaml` · `ProxyControl/MainWindow.xaml.cs` · `Directory.Build.props`
**Волна:** 5
**Ревью:** да — ремонт G4
**Модель:** сильная

## Что должно заработать

Закрыты реальные расхождения слепой приёмки G4 по прозрачности и `Glass::over`:
1. **`MainWindow.xaml`:** прозрачный фон окна (`Background="Transparent"` при Glass / `SmoothGlassBgBrush` при Solid) и `WindowChrome.GlassFrameThickness="-1"` (при Glass; для WM_GETMINMAXINFO/рамок проверить совместимость с `ResizeBorderThickness="6"`), чтобы нативный DWM Acrylic/Mica backdrop реально просвечивал сквозь окно и `SmoothGlassBgBrush` в Dark и Light темах.
2. **`AmbientOrbsLayer`:** мягкий `BlurEffect` (`Radius="64"`) на слое фоновых градиентных орбов для настоящего frosted-эффекта.
3. **`ContextMenu` и `MenuItem` (трей и меню в `MainWindow.xaml`):** перевести на `SmoothGlassOverBrush`, `SmoothGlassRimBrush`, `CornerRadius="12"` вместо старых `SurfaceMediumBrush` / `CornerRadius="6"`.
4. **`Directory.Build.props`:** увеличить `BuildNumber` с `54` на `55`.

## Критерии приёмки

- [ ] `MainWindow.xaml` не перекрывает DWM backdrop непрозрачным `SurfaceDarkBrush` в режиме Glass
- [ ] `AmbientOrbsLayer` имеет мягкий `BlurEffect`
- [ ] `ContextMenu`/`MenuItem` используют Smooth `Glass::over` токены и скругление `12px`
- [ ] Release-сборка зелёная, все 52+ UI/регрессионных тестов зелёные, `BuildNumber` увеличен на `+1`
