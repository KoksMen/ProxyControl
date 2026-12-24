# Интерфейсы и границы (Границы, решённые в спецификации)

## Правила проекта (из AGENTS.md)
- Единый источник версии: `Directory.Build.props` (`VersionPrefix = 4.0.0`, `BuildNumber`). После каждого тикета увеличивать `BuildNumber` на `+1`.
- Локализация: любые новые ключи добавляются синхронно в `ProxyControl/Resources/Strings.resx` и `ProxyControl/Resources/Strings.ru.resx`.
- Сборка Release: `dotnet build ProxyControl/ProxyControl.csproj -c Release --no-restore -m:1 --disable-build-servers`.
- Тесты: `dotnet test tests/ProxyControl.Tests/ProxyControl.Tests.csproj --no-restore -c Debug -m:1 --disable-build-servers`.

## Контракты и границы

### 1. Нормализация регистра путей и процессов (R01)
- `WfpPathAndEndpointHelper.NormalizeBlockedAppId` / `SplitProcessDisplayAndPath`: возвращают путь с консистентным регистром (дисковый регистр через `AppPathMatcher.NormalizeFullPathWithDiskCase` при наличии файла, либо нормализованный путь).
- `NativeProcessIdentityResolver.NormalizeResolvedPath`: использует `AppPathMatcher.NormalizeFullPathWithDiskCase`.
- `TrafficMonitorService`: все словари статистики и соединений по процессу (`_liveProcessStats`, `_pendingTraffic`, `_pausedConnectionsByProcess`, `_pausedTrafficByProcess`, `resultDict`, локальные `HashSet`/`Dictionary` в `SyncDisplayedProcessListIfLive` и `FlushUiBatch`) используют `StringComparer.OrdinalIgnoreCase`.
- `AppIdFilterCondition` / `RealWfpEnforcer`: при любом пути используют lowercase kernel path для WFP, исключая расхождения регистра.

### 2. Режим `Minimal` и глобальный флаг `AllowLocalTraffic` (R06, R08)
- `ProxyControl.Contracts.FirewallMode`: добавить `Minimal = 4`.
- `ProxyControl.Domain.FirewallProtectionMode`: добавить `Minimal = 4`.
- `PolicyDocument` / `AppConfig` / `FirewallPlanBuilder`: добавить `bool AllowLocalTraffic { get; set; } = false;` (при `true` добавляется правило разрешения для `LanV4Subnets`/`LanV6Subnets` в обе стороны, приоритет выше `DefaultDeny`, но ниже явных `Block`-правил).
- `FirewallEvaluator.Evaluate` и `WfpFilterPlanCompiler.Compile`: в режиме `Minimal` базовый исход для трафика без явного совпадения — `Allow` (вместо `DefaultDeny`), при этом явные `Block`-правила и `BlockOverlayRules` продолжают действовать.

### 3. Наследование правил на дочерние процессы (R02)
- `PolicyRule.InheritToChildren` (`bool`, default `false`).
- `FirewallRuleEntryDto.InheritToChildren` (`bool`, default `false`).
- `SavedFirewallRule.InheritToChildren` и `TrafficRule.InheritToChildren` (`bool`, default `false`).
- `FirewallRuleEngine` / `ChildProcessInheritanceTracker`:
  - `ResolveInheritedRules(IEnumerable<FirewallRuleEntryDto> explicitRules)`: находит запущенные дочерние процессы для правил с `InheritToChildren == true` (через `CreateToolhelp32Snapshot`, проверка `CreationTime` для защиты от PID reuse, пропуск процессов с явным правилом и защита от циклов).
  - При `InheritToChildren == true` в рантайме отслеживает запуск новых процессов (`Win32_ProcessStartTrace` с безопасным fallback если WMI недоступен) и применяет унаследованные WFP-фильтры.

### 4. Окно выбора процесса (R03)
- `ActiveProcessInfo`: добавить `ImageSource? Icon { get; set; }`.
- `ProcessPickerWindow` (`ProxyControl/Views/ProcessPickerWindow.xaml` + `.cs`): модальное окно выбора процесса с поиском, списком `ListView`/`DataGrid` с иконкой (`Icon`), именем (`ProcessName`), полным путём (`FilePath`), кнопками OK/Отмена и двойным кликом. Возвращает `ActiveProcessInfo? SelectedProcess`.

### 5. Контекстное меню трея (R04, R05, R06, R08)
- В `MainWindow.xaml` (`TrayIcon.ContextMenu`) подменю `FireWall`:
  - Переключение режимов: `Normal`, `Minimal`, `AllowOutgoing`, `BlockAll`, `Disabled` (с галочкой `IsChecked` для текущего режима).
  - Пункт «Открыть соединения» (`TrayOpenConnectionsCommand` → показ окна + `NavigateToViewAsync("FirewallMonitor")`).
  - Пункт «Разрешить локальный трафик» (`TrayToggleLocalTrafficCommand`, `IsCheckable="True"`, `IsChecked` привязан к `AllowLocalTraffic`).

### 6. Список заблокированных приложений (R07)
- В `FirewallMonitorViewModel`: свойство `BlockedApps` (`ObservableCollection<FirewallRuleRow>` / фильтрация правил `Block`), команды добавления в блок-лист и удаления из него.
- В `FirewallMonitorView.xaml`: отдельный блок/вкладка «Заблокированные приложения» для удобного управления явно заблокированным ПО (используется в т.ч. в режиме `Minimal`).

### 7. Окно «Что нового» / обновление (R09)
- В `WhatsNewModalOverlay`, `UpdateFoundModalOverlay`, `UpdateToast.xaml`:
  - Явно задать шрифт для эмодзи (`FontFamily="Segoe UI Emoji"`) или заменить проблемные составные эмодзи на надёжные векторные иконки/`Path`/простые символы.
  - Заменить `<StackPanel Orientation="Horizontal">` в заголовке элемента (`Title` + `Tag`) на `<Grid>` с колонками `*` и `Auto`, добавить `TextWrapping="Wrap"` для `Title` и `Description`.
  - В `ChangelogService.ParseMarkdownChangelog`: поддержать `##`/`###`, нумерованные списки и очистку `**bold**`/`` `code` ``.
