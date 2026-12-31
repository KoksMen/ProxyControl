<!-- autopilot:progress -->
# ProxyControl NEXT — что осталось

Последняя сборка: `.autopilot/2026-12-27-hub-ui-polish-fixes/` — исправлены 8 проблем и доработок в `Views/Hub/*` (ветка `feat/smooth-ui-redesign`, версия **`4.0.0.82`**):
- Полная RU/EN локализация `Views/Hub/*` (`273` ключа `Hub_*`, `1079/1079` паритет, живое обновление по `App.LocalizationReloaded`).
- Надёжное создание `_trayIcon` в конструкторе `HubWindow` (работает и при `--autostart`) + `Visibility` пересчёт для `Hardcodet.NotifyIcon.Wpf 2.0.1`.
- Остановка анимации `AmbientOrbsLayer` при скрытии в трей / сворачивании окна.
- Галочка включения/выключения правил прямо в списке `HubFirewallPanel` (`UpdateRuleEnabledAsync`, откат при ошибке, 3 новых теста).
- Плавные переключатели: `HubPowerSwitchBtn` и скользящая pill-подложка верхних вкладок режимов (`TranslateTransform`, учёт `IsReducedMotionEffective`).
- Единые стеклянные стили `ComboBox`, `ComboBoxItem`, `SmoothCompactComboBox` и `Slider` в `DarkTheme.xaml`/`LightTheme.xaml` и `Views/Hub/*`.
- Клавиатурная навигация в `HubProxiesPanel` (`Up`/`Down`/`Home`/`End`/`Enter`, включая раскрытые подписки, `BringIntoView`).
- Кнопка «Применить» привязана к реальному `MainViewModel.IsApplyingRestart` (удалён фейковый таймер 600 мс).
- Release-сборка (`--no-incremental`): `0 errors`, тесты: `69/69` зелёные, слепая приёмка G4: `8/8`.

## Договорились — не пересматривать

- Для правил Firewall без хэша при первом запуске автоматически запоминать текущий SHA-256.
- Рядом с невалидным правилом Firewall должна быть кнопка «Принять новый хэш».
- В `WhiteList` разблокированное в Firewall приложение ходит напрямую (`Direct`); в `BlackList` — через выбранный прокси; если в `BlackList` прокси не выбран — блокируется и правило помечается как проблемное.
- `ExternalIpv6Block`, `PCN Raw Socket Block`, `PCN loopback-core-block` не трогать.
- В режиме `Normal` + `ProxyOnly` показывать бейдж `Только через локальный прокси` без изменения WFP.
- Версия задаётся только в `Directory.Build.props` (`BuildNumber +1` после каждого тикета/правки).
- Сохранять воздушный полупрозрачный Smooth Glass стиль (не делать Light Glass непрозрачным).

## Не доделано

- Из прошлой сборки (`2026-12-25-audit-remediation`, не бралось): `R07`, `R12`, `R14`, `R16`, `R17`.

## Известные баги

- Из ревью ветки (не блокирующие):
  - `HubFirewallPanel.xaml.cs:127-135` — в `RefreshRuleExpirationBindings` у `TextBlock` обновляется `Text`, но не `ToolTip` MultiBinding (если он задан).
  - `HubWindow.xaml.cs:159-168` — `DisposeTrayIcon()` вызывает `_trayIcon.Dispose()`, но отдельно созданный `System.Drawing.Icon` не освобождается явно.
  - `FirewallMonitorViewModel.cs:3038` — в `UpdateRuleEnabledAsync` используется `LoadActiveRulesAsync(...).ConfigureAwait(false)` перед `ExitBusy()`/`LastActionStatus`.
- Из прошлых сборок: `SmoothUiThemeTests.cs` (проверка схождения `SmoothValueAnimator`), `ProcessPickerWindow.OnThemeChanged` (`Dispatcher.CheckAccess()`), `FirewallRuleEngine.cs:429`, `TrafficMonitorService.cs:157`, `DnsProxyService.cs:1708`.

## Правки без автопилота

<!-- дата — что — почему; пишет обычная сессия, следующая сборка разбирает -->

## Бэклог пользователя (2026-12-31, версия 4.2.0.42)

### Надо сделать (выполнено в 4.2.0.43)
- [x] Быстрые пресеты режимов в трее (например: «Обычная работа», «Игры (всё напрямую)», «Строгий прокси»).
- [x] Самоблокировка `ProxyControl.exe` после пересборки (`essential-proxycontrol` `ExecutableHashMismatch`) — автообновление ожидаемого хэша или понятная кнопка «Обновить хэш приложения».
- [x] IPv6-серверы из подписок (`Endpoint.Split(':')`) и «залипание» `IsPinned` (`existing.IsPinned || p.IsPinned`).
- [x] Неполная проверка хэша файлов (SHA-256) — fail-closed `Block` при пропавшем `.exe` и автоматическая перекомпиляция отложенных `Block`-правил при появлении файла.
- [x] Оставшаяся часть `InheritToChildren` (для `msedgewebview2.exe`) — поддержка наследования в симуляторе (`FirewallEvaluator` / `ConnectionQuery.ParentAppId`).
- [x] `LanOnly` в `Xray` с `*` (`domainStrategy = "IPOnDemand"` вместо `"AsIs"`).
- [x] Правый клик «Создать правило...» в «Логах» и «Активности» — автоподстановка программы и адреса из выбранной строки.
- [x] Связь «Правила прокси ↔ FireWall» — галочка «Также разрешить этой программе в FireWall» при создании правила прокси.
- [x] Незакреплённый сервер подписки — предлагать «Закрепить как основной» или не показывать на главном экране как активный.
- [x] Предупреждения прямо в строке правила FireWall (жёлтый/красный значок с причиной: нет файла / нет прокси / конфликт).
- [x] Доработка «Симулятора и конфликтов»: понятные названия вместо кодов `ui-BlackList-...`, цветные бейджи и более наглядное отображение результата; понятные тексты про хэш («Программа обновилась — подтвердите разрешение»).

### Корректная работа (не трогать)
- Общий запрет (`App Block *` / `Global Block *`) перебивает более точные `Allow` — пользователь подтвердил, что это корректная работа.
