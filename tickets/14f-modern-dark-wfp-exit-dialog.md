# 14f: Современное тёмное модальное окно вместо `MessageBox` при отключении/сохранении правил FireWall на выходе

**What to build:** Заменить устаревший системный `MessageBox.Show(..., MessageBoxButton.YesNoCancel, MessageBoxImage.Question)` в [`DefaultLifecycleSystemOperations.ShowExitPrompt`](file:///d:/Antigravity%20projects/ProxyControl%20NEXT/ProxyControl/ProxyControl/Services/LifecycleSystemOperations.cs#L128-L129) (используемый при выходе в [`ExitApplicationAsync`](file:///d:/Antigravity%20projects/ProxyControl%20NEXT/ProxyControl/ProxyControl/ViewModels/MainViewModel.cs#L5617-L5621) и [`ShouldAbortExitOnWfpCleanupFailure`](file:///d:/Antigravity%20projects/ProxyControl%20NEXT/ProxyControl/ProxyControl/ViewModels/MainViewModel.cs#L5699-L5704)) на современное кастомное модальное окно в тёмном дизайне `ProxyControl`:
- Заменить светлый Win32 `MessageBox` на стилизованный тёмный WPF-диалог / модальный оверлей (поверх всех окон с высоким `Panel.ZIndex`, в единой палитре `SurfaceMediumBrush` / `BorderBrush` / `AccentBtn` / `DangerBtn`).
- Сделать явные, понятные кнопки действий вместо абстрактных `Да / Нет / Отмена` с многострочной расшифровкой в тексте: например, «Оставить защиту WFP активной», «Отключить правила FireWall и выйти», «Отмена» (с опциональным чекбоксом «Больше не спрашивать», синхронизированным с `AskWfpOnExit`), а также аккуратно оформить предупреждение при ошибке очистки WFP на выходе.
- Если приложение закрывается из трея при скрытом `MainWindow`, корректно показывать окно / диалог пользователю на переднем плане.
- Обеспечить полную `RU`/`EN` локализацию и сохранить тестируемость через `ILifecycleSystemOperations`.

**Blocked by:** `14c: Исправление Z-порядка модальных окон в MainWindow.xaml (ошибки всегда поверх диалогов)`

**Status:** ready

- [ ] При выходе из приложения с включённой опцией `AskWfpOnExit` больше не появляется стандартный белый системный `MessageBox`; вместо него открывается тёмный диалог в стиле `ProxyControl` с понятными кнопками выбора.
- [ ] Работают все три сценария: оставить правила WFP и выйти, снять правила WFP и выйти, отменить выход (включая вызов выхода из контекстного меню трея при свёрнутом главном окне).
- [ ] Все строки локализованы на `RU` и `EN` (`LocalizationParityTests` проходят), а существующие unit-тесты жизненного цикла выхода адаптированы и зелёные.
