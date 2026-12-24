# Заметки по кодовой базе (ProxyControl & TinyWall)

Собрано на основе анализа `d:\Antigravity projects\ProxyControl NEXT\ProxyControl` и справочно `d:\Antigravity projects\ProxyControl NEXT\TinyWall`.

## Базовые параметры
- `Directory.Build.props`: `VersionPrefix=4.0.0`, `BuildNumber=19` (текущая версия `4.0.0.19`). После каждого тикета увеличивать `BuildNumber` на `+1`.
- Локализация: `ProxyControl/Resources/Strings.resx` и `Strings.ru.resx` (проверяются тестом `tests/ProxyControl.Tests/LocalizationParityTests.cs` — обязателен точный паритет ключей и непустые значения).

---

## 1. R01: Разный регистр путей/имён в логах и риск блокировки разблокированных приложений
- `src/ProxyControl.Contracts/WindowsKernelPathResolver.cs:102-172, 329-352` (`ResolveKernelDevicePathToDosPath`, `TryMatchFromCache`): заменяет префикс `\Device\HarddiskVolumeX` на `DosPrefix` (`C:`), хвост пути оставляет в исходном регистре из ядра/WFP.
- `src/ProxyControl.Contracts/WfpPathAndEndpointHelper.cs:34-105` (`NormalizeBlockedAppId`, `SplitProcessDisplayAndPath`): не приводит путь к единому/дисковому регистру.
- `src/ProxyControl.Domain/NativeProcessIdentityResolver.cs:173-209` (`BuildResultFromPath`, `NormalizeResolvedPath`): вызывает `AppPathMatcher.NormalizeFullPath(candidate)` без нормализации регистра.
- `src/ProxyControl.Domain/AppPathMatcher.cs:78-98` (`NormalizeFullPathWithDiskCase`): уже умеет восстанавливать дисковый регистр через `FindFirstFileW`, но вызывается только в `SingBoxConfigGenerator.cs` и `XrayConfigGenerator.cs`.
- `src/ProxyControl.Firewall.Service/RealWfpEnforcer.cs:383-398, 567-665` и `src/ProxyControl.Firewall.Wfp/FilterCondition.cs:369-412`: при fallback вызывается `FwpmGetAppIdFromFileName0` вместо kernel format + `.ToLowerInvariant()`.
- `src/ProxyControl.Cores/SingBoxConfigGenerator.cs:210, 468`: для `process_name` не нормализуется регистр.
- `ProxyControl/Services/TrafficMonitorService.cs:30-31, 47-49, 238, 276, 548`: словари `_liveProcessStats`, `_pendingTraffic`, `_pausedConnectionsByProcess`, `_pausedTrafficByProcess`, `resultDict`, `SyncDisplayedProcessListIfLive`, `FlushUiBatch` регистрозависимы (`Ordinal`/default).

---

## 2. R02: Распространение правил на дочерние процессы + настройка (как в TinyWall)
- Референс `TinyWall`: `FirewallExceptionV3.ChildProcessesInherit`, `chkInheritToChildren` в `ApplicationExceptionForm`, `ProcessManager.GetParentProcess` (с проверкой `CreationTime`), `CreateToolhelp32SnapshotExtended`, `TinyWallService.CreateInheritedRulesForRunningProcesses`, `Win32_ProcessStartTrace` (`ProcessStartWatcher_EventArrived`).
- `ProxyControl`:
  - `src/ProxyControl.Domain/PolicyModels.cs`: `PolicyRule` — добавить `InheritToChildren`.
  - `src/ProxyControl.Contracts/RealOperationsDtos.cs`: `FirewallRuleEntryDto` — добавить `InheritToChildren`.
  - `ProxyControl/Models/SaveData.cs` (`SavedFirewallRule`) и `ProxyControl/Models/RuleModels.cs` (`TrafficRule`): добавить `InheritToChildren`.
  - `src/ProxyControl.Network.Service/FirewallPlanBuilder.cs`: пробросить `InheritToChildren`.
  - `src/ProxyControl.Firewall.Service/FirewallRuleEngine.cs` / `RealWfpEnforcer.cs`: наследование правил для уже запущенных и новых дочерних процессов (с защитой от PID reuse и циклов, пропуск процессов с явным правилом).
  - `ProxyControl/Services/UiPolicySynchronizer.cs`, `MainViewModel.cs`, `FirewallMonitorViewModel.cs`, `MainWindow.xaml` / `FirewallMonitorView.xaml`: чекбокс «Распространять на дочерние процессы».

---

## 3. R03: Окно выбора процесса со списком всех процессов и иконками
- `ProxyControl/MainWindow.xaml:6688-6728`: в модале правила сейчас `<ComboBox ItemsSource="{Binding ActiveProcessesView}">` без иконок.
- `ProxyControl/MainWindow.xaml:7055-7079`: в модале пресета монитора только `TextBox` + `Browse`.
- `ProxyControl/Models/RuleModels.cs:292-299`: `ActiveProcessInfo` — добавить `ImageSource? Icon`.
- `ProxyControl/Services/ProcessCatalogService.cs:21-74` и `ProxyControl/Helpers/IconHelper.cs:68-107`: сбор процессов и кэш иконок (с `Freeze()`).
- Создать отдельное модальное окно/диалог `ProcessPickerWindow` (поиск, список всех процессов с иконками, именем, PID/путём, выбор двойным кликом или кнопкой OK).

---

## 4. R04 / R05 / R06: Контекстное меню в трее
- `ProxyControl/MainWindow.xaml:1350-1622`: `<tb:TaskbarIcon x:Name="TrayIcon">` — добавить подменю `FireWall`:
  - R04: смена режима FireWall (`Normal`, `Minimal`, `AllowOutgoing`, `BlockAll`, `Disabled`) с отметкой текущего режима.
  - R05: пункт перехода в раздел просмотра соединений (`NavigateToViewAsync("FirewallMonitor")` + показ окна).
  - R06: переключатель «Разрешить локальный трафик» (`AllowLocalTraffic` / `AllowLocalSubnet` в `PolicyDocument` / `AppConfig` / `FirewallPlanBuilder` / `WfpFilterPlanCompiler` / `FirewallEvaluator`).

---

## 5. R07 / R08: Отдельный список блокируемых приложений, режим «Минимальный» и трей
- `src/ProxyControl.Contracts/FirewallEnums.cs`: `FirewallMode` — добавить `Minimal = 4`.
- `src/ProxyControl.Domain/Enums.cs`: `FirewallProtectionMode` — добавить `Minimal = 4`.
- `src/ProxyControl.Network.Service/FirewallPlanBuilder.cs`, `src/ProxyControl.Contracts/WfpFilterPlanCompiler.cs`, `src/ProxyControl.Policy/FirewallEvaluator.cs`: в режиме `Minimal` базовый трафик разрешён, а явные `Block`-правила и `BlockOverlayRules` продолжают блокировать.
- `ProxyControl/Views/FirewallMonitorView.xaml` и `FirewallMonitorViewModel.cs`: отдельный блок/список «Заблокированные приложения» (с добавлением и удалением приложений в блок-лист) + режим `Minimal` в выпадающих списках (и в `MainWindow.xaml` Settings ComboBox).

---

## 6. R09: Окно «Что нового» / описание обновления
- `ProxyControl/MainWindow.xaml:7871-8073` (`WhatsNewModalOverlay`), `7658-7869` (`UpdateFoundModalOverlay`), `ProxyControl/Views/UpdateToast.xaml:83-112`, `ProxyControl/Services/ChangelogService.cs`.
- Причины багов:
  1. Сырые emoji без `Segoe UI Emoji` / векторных иконок рисуются как квадраты `□` или обрезанные символы.
  2. `<StackPanel Orientation="Horizontal">` для `Title` + `Tag` без `TextWrapping="Wrap"` и `Grid`-колонки `*` приводит к обрезанию текста и бейджа.
  3. `ChangelogService.ParseMarkdownChangelog` не очищает `**bold**` / `` `code` `` и не распознаёт `##`/`###` и нумерованные списки.
