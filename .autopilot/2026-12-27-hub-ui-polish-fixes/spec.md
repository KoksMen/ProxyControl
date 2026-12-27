# Спецификация: Исправление 8 проблем и доработок в Hub UI

## Задача
В новом плавающем хабе `Views/Hub/*` остались 8 конкретных проблем: не работает смена языка RU/EN, нет иконки в трее, фоновая анимация кругов работает в скрытом окне, правило FireWall нельзя быстро включить/выключить галочкой в списке, главный тумблер и верхние вкладки переключаются рывком, стили `ComboBox`/`Slider` разношёрстные, список прокси не управляется с клавиатуры, а кнопка «Применить» показывает статус по фейковому таймеру 600 мс.

## Решение
1. **R01 — Локализация RU/EN для `Views/Hub/*`:** все пользовательские подписи, заголовки, подсказки, пункты меню, конвертеры режимов/статусов и динамические тексты в `HubWindow`, `HubProxiesPanel`, `HubRulesPanel`, `HubActivityPanel`, `HubLogsPanel`, `HubFirewallPanel`, `HubSettingsPanel` вынесены в `Resources/Strings.resx` (EN) и `Resources/Strings.ru.resx` (RU) с полным паритетом ключей и подключены через `{DynamicResource}` (в code-behind — через `App.LocalizationReloaded` / `TryFindResource`). При переключении `Русский | English` интерфейс мгновенно переводится без перезапуска.
2. **R02 — Надёжная иконка в трее (`TaskbarIcon`):** `_trayIcon` создаётся гарантированно при инициализации `HubWindow` (и при `--autostart`, когда `Loaded` не срабатывает), получает явную инициализацию `ForceCreate()`, валидную иконку `proxy.ico` с сохранением ссылки на жизненный цикл окна, корректный `ContextMenu` с рабочим `DataContext`, `ToolTipText` и левым/двойным кликом для показа окна. При закрытии/выходе `_trayIcon` корректно освобождается.
3. **R03 — Остановка анимации `AmbientOrbsLayer` в фоне:** `UpdateAmbientOrbsAnimation()` проверяет `IsVisible && WindowState != WindowState.Minimized` и вызывается из `UpdateUiPauseState()`. Когда окно скрыто в трей или свёрнуто, анимации `Orb1Transform` и `Orb2Transform` полностью останавливаются; при возврате окна — возобновляются (если включено стекло и не включён reduced motion).
4. **R04 — Inline-переключатель `IsEnabled` в `HubFirewallPanel`:** в интерфейсе `IFirewallMonitorRuleApplier`, реализации `CoordinatorFirewallMonitorRuleApplier` и `FirewallMonitorViewModel` добавлен метод `UpdateRuleEnabledAsync(string ruleId, bool isEnabled, CancellationToken)`. В строке `ActiveRules` в `HubFirewallPanel` добавлен компактный `SmoothToggleSwitch` (CheckBox), который сразу включает/выключает правило; при ошибке состояние откатывается и выводится сообщение об ошибке.
5. **R05 — Плавные переключатели в `HubWindow`:** `HubPowerSwitchBtn` анимирует сдвиг кружка (`KnobTransform`) и смену состояния плавно через `DoubleAnimation` / `TranslateTransform` (с учётом `IsReducedMotionEffective`). У верхних вкладок в `HubWindow` (сегментированный переключатель режимов `Прокси | TUN | Смешанный`) добавлена скользящая pill-подложка (`TranslateTransform`), плавно переезжающая между выбранными сегментами (с учётом `IsReducedMotionEffective`).
6. **R06 — Единый стеклянный вид `ComboBox` и `Slider`:** глобальные неявные стили `ComboBox`, `ComboBoxItem` и `Slider` в `Themes/DarkTheme.xaml` и `Themes/LightTheme.xaml` доведены до единого воздушного Smooth-pill стиля (скруглённая полупрозрачная капсула, rim, hover/active подсветка, кастомный popup с `SmoothGlassOverBrush`). Локальные расходящиеся стили в `HubFirewallPanel` и `HubRulesPanel` приведены к единому стандарту (без потери компактных высот `26/28/34`).
7. **R07 — Клавиатурная навигация в списке прокси (`HubProxiesPanel`):** добавлена поддержка клавиш `Up`, `Down`, `Home`, `End` и `Enter` по всем видимым узлам (включая закреплённые, обычные и раскрытые узлы подписок) с подсветкой фокуса/выбора, автопрокруткой в видимую область и выбором узла по `Enter`. При пустом списке нажатия клавиш безопасно игнорируются.
8. **R08 — Кнопка «Применить» на реальном состоянии `IsApplyingRestart`:** фейковый `DispatcherTimer` на 600 мс удалён. `ApplyPendingRestartButton` привязан к `MainViewModel.IsApplyingRestart`: пока идёт применение, кнопка отключена (`IsEnabled=False`) и показывает `Применяется...` / `Applying...` (через локализацию); когда `IsApplyingRestart` возвращается в `false`, возвращается исходный текст `Применить` / `Apply`.

## Решения по реализации
- **Единый источник версии:** `Directory.Build.props`, увеличение `BuildNumber` на `+1` после каждого таска.
- **Паритет локализации:** все новые ключи добавляются синхронно в `Strings.resx` и `Strings.ru.resx`, чтобы `LocalizationParityTests` оставался зелёным.
- **Обработка ошибок R02/R04:** если загрузка `proxy.ico` с диска не удалась — fallback на `GetResourceStream` и `ExtractAssociatedIcon`; если `UpdateRuleEnabledAsync` падает — откат UI-состояния и вывод ошибки в статус-бар панели FireWall.
- **Без лишних изменений:** `MainWindow.xaml`, `MainWindow.AllowClose`, логика `WhiteList`/`BlackList` и backend-правила WFP (`ExternalIpv6Block`, `PCN Raw Socket Block`, `PCN loopback-core-block`) не затрагиваются.

## Границы и швы
См. `interfaces.md`.

## Вне рамок
| Требование | Почему не сейчас |
|---|---|
| `R07`, `R12`, `R14`, `R16`, `R17` (из `2026-12-25-audit-remediation`) | Не входят в текущий запрос пользователя |
| Удаление legacy `MainWindow.xaml` или `Views/Smooth/*` | Не запрашивалось; legacy защищён регрессионными тестами |

## Открытые места
Нет (`placeholder` не требуются).
