# 01 — Доработка UI/UX: placeholder'ы, ToolTip, выравнивание и читаемость

**Требования:** R01
**Зависит от:** —
**Зона:** `ProxyControl/Views/FirewallMonitorView.xaml` · `ProxyControl/MainWindow.xaml` · `ProxyControl/Resources/Strings.resx` · `ProxyControl/Resources/Strings.ru.resx` · `Directory.Build.props`
**Волна:** 1
**Ревью:** нет
**Модель:** сильная

## Критерии приёмки
- [ ] В `FirewallMonitorView.xaml` у поля поиска добавлен понятный placeholder (`Поиск по процессу, адресу или IP...`) и ToolTip на ключевые кнопки верхней панели (`Allow Essentials`, `Спрятать дубли`, `Скрыть процесс`, `Скрытые (...)`)
- [ ] В `MainWindow.xaml` на панели пресетов (скрин 4) аккуратно выровнены поиск, `ComboBox` пресетов, кнопки «Загрузить», «Удалить» (корзина), поле «Название пресета» и «Сохранить», добавлены ToolTip
- [ ] В `MainWindow.xaml` на вкладке «Логи» / «Монитор» (скрин 2) у поля поиска есть понятный placeholder
- [ ] Все новые ключи локализации добавлены синхронно в `Strings.resx` и `Strings.ru.resx`
- [ ] `BuildNumber` увеличен на `+1` (`4.0.0.31`)
- [ ] `dotnet build ProxyControl/ProxyControl.csproj -c Release --no-restore -m:1 --disable-build-servers` успешен
