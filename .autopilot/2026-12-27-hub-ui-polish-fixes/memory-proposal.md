# Предложение по обновлению `AGENTS.md`

`AGENTS.md` принадлежит пользователю, поэтому автоматически не менялся. При желании можно дописать:

- В `Hardcodet.NotifyIcon.Wpf 2.0.1` нет публичного метода `ForceCreate()`; `TaskbarIcon` создаёт иконку в конструкторе и в `OnVisibilityPropertyChanged`, поэтому для гарантированной инициализации вне визуального дерева (и при `--autostart`) в `HubWindow.InitializeTrayIcon()` используется переключение `Visibility` (`Hidden → Visible`).
- После XAML-правок в `Views/Hub/*` делать Release-сборку с `--no-incremental`.
- Для новых UI-строк в `Views/Hub/*` добавлять ключи `Hub_*` синхронно в `ProxyControl/Resources/Strings.resx` (EN) и `Strings.ru.resx` (RU) и подключать через `{DynamicResource}`.
