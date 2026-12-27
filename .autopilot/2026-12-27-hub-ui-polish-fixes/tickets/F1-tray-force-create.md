# F1 — Проверка и вызов ForceCreate() для TaskbarIcon в HubWindow

**Требования:** R02
**Зависит от:** —
**Зона:** `ProxyControl/Views/Hub/HubWindow.xaml.cs`
**Волна:** 4
**Ревью:** да — ремонт ветки
**Модель:** сильная

## Что должно заработать

При инициализации `_trayIcon` в `HubWindow.InitializeTrayIcon()` (особенно в режиме `--autostart`, когда `Loaded` не срабатывает) иконка гарантированно создаётся в трее: если `!_trayIcon.IsTaskbarIconCreated` и метод `ForceCreate()` доступен в `Hardcodet.NotifyIcon.Wpf 2.0.1` — вызвать его в безопасном `try/catch`, а также проверить `IsTaskbarIconCreated` и при неудаче залогировать warning. Если же в установленной версии пакета вообще нет публичного `ForceCreate()`, перепроверить как именно `TaskbarIcon` создаёт HWND/NotifyIcon в `2.0.1` (через `il`/метаданные/свойства `Visibility` / `MenuActivation` / `Dispatcher.BeginInvoke`) и гарантировать создание.

## Из брифа, дословно

> «2) Приложения нету в трее - исправь»

## Критерии приёмки

- [ ] В `HubWindow.InitializeTrayIcon()` проверена реальная сигнатура `Hardcodet.Wpf.TaskbarNotification.TaskbarIcon` в пакете 2.0.1; если `ForceCreate()` существует — он вызывается при `!_trayIcon.IsTaskbarIconCreated`
- [ ] `dotnet build ProxyControl/ProxyControl.csproj -c Debug --no-restore -m:1 --disable-build-servers` → 0 errors
- [ ] В `Directory.Build.props` увеличен `BuildNumber` на `+1` (сделает оркестратор)
