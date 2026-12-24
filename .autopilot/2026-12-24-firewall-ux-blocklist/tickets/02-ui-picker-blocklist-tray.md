# 02 — UI: окно выбора процесса с иконками, список блок-листа, Minimal и меню в трее

**Требования:** R02, R03, R04, R05, R06, R07, R08
**Зависит от:** 01
**Зона:** `ProxyControl/Views/ProcessPickerWindow.xaml` · `ProxyControl/Views/ProcessPickerWindow.xaml.cs` · `ProxyControl/Views/FirewallMonitorView.xaml` · `ProxyControl/Views/FirewallMonitorView.xaml.cs` · `ProxyControl/ViewModels/FirewallMonitorViewModel.cs` · `ProxyControl/ViewModels/MainViewModel.cs` · `ProxyControl/Services/UiPolicySynchronizer.cs` · `ProxyControl/Services/ProcessCatalogService.cs` · `ProxyControl/MainWindow.xaml` · `ProxyControl/Resources/Strings.resx` · `ProxyControl/Resources/Strings.ru.resx`
**Волна:** 2
**Ревью:** нет
**Модель:** обычная

## Что должно заработать

1. Отдельное модальное окно `ProcessPickerWindow` со списком всех запущенных процессов, их иконками (`IconHelper`), именем, полным путём и поиском. Выбор по двойному клику или кнопке OK.
2. Чекбокс «Распространять на дочерние процессы» (`InheritToChildren`) в модале добавления/редактирования правила FireWall (`MainWindow.xaml` и `FirewallMonitorView`).
3. Отдельный блок «Заблокированные приложения» в `FirewallMonitorView` (показывает `Block`-правила, добавление через `ProcessPickerWindow`, удаление снимает правило).
4. Режим `Minimal` добавлен в `MainViewModel.FirewallModes`, `FirewallMonitorViewModel.AvailableProtectionModes`, Settings ComboBox и трей.
5. В контекстном меню трея (`TrayIcon.ContextMenu` в `MainWindow.xaml`) добавлено подменю `FireWall`:
   - Переключение режимов (`Normal`, `Minimal`, `AllowOutgoing`, `BlockAll`, `Disabled`) с отметкой текущего;
   - Переход в раздел просмотра соединений (`FirewallMonitor`);
   - Переключатель «Разрешить локальный трафик» (`AllowLocalTraffic`).

## Из брифа, дословно

> «Выбор процесса сейчас в выпадающем списке не удобный, нужно что было сразу в нормальном окне видно все процессы, а также их иконки»
> «в контекстном меню в трее, были дополнительно удобные пункты меню по FireWall - где будет смена режима FireWall, возможность сразу перейти в раздел просмотра соединений, и функция разблокировать локальный трафик»
> «Нужно также добавить отдельный список блокирующихся приложений, и режим минимальный, что бы когда я его включал, весь трафик работал, кроме того ПО что я явно отметил под блокировку - и это тоже в трей добавить»

## Разделы спецификации

Истории 3, 5–10; `interfaces.md` §3–6.

## Критерии приёмки

- [ ] `ProcessPickerWindow` открывается из модала правила/пресета, показывает иконки и пути процессов, поддерживает поиск и выбор
- [ ] Чекбокс `InheritToChildren` виден, привязан к модели правила и синхронизируется через `UiPolicySynchronizer`
- [ ] В `FirewallMonitorView` есть отдельный блок «Заблокированные приложения» с добавлением и удалением
- [ ] В трее есть подменю FireWall: режимы (включая `Minimal`), переход к соединениям, переключатель локального трафика
- [ ] Все новые ключи локализации добавлены синхронно в `Strings.resx` и `Strings.ru.resx`
- [ ] `BuildNumber` в `Directory.Build.props` увеличен на `+1`
- [ ] `dotnet build ProxyControl/ProxyControl.csproj -c Release --no-restore -m:1 --disable-build-servers` успешен
