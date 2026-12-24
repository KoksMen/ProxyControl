# 02 — Починка трея (FireWall + режимы прокси) и редизайн «Фаервол и Hosts»

**Требования:** R01, R02, R06
**Зависит от:** 01
**Зона:** `ProxyControl/MainWindow.xaml` · `ProxyControl/ViewModels/MainViewModel.cs` · `ProxyControl/Resources/` · `Directory.Build.props`
**Волна:** 2
**Ревью:** нет
**Модель:** сильная

## Критерии приёмки
- [ ] У `Tray_FirewallMenu` в `MainWindow.xaml` добавлен собственный `MenuItem.Template` с `<Popup>` и `IsItemsHost="True"` — подменю реально раскрывается и показывает: «Показать соединения», режимы FireWall (`Normal`, `Minimal`, `AllowOutgoing`, `BlockAll`, `Disabled`), «Разрешить локальный трафик»
- [ ] В `Tray_RoutingMode` добавлен выбор режима прокси (`SystemProxy`, `Tun`, `Mixed`) с командами `TraySetSystemProxyModeCommand`, `TraySetTunModeCommand`, `TraySetMixedModeCommand` и отметкой активного режима
- [ ] Раздел настроек «Фаервол и Hosts» (`MainWindow.xaml:4680-4922`) разделён на 2 чистые карточки (`FireWall (WFP)` и `Hosts`) с выровненными отступами и иерархией кнопок (статус не сжимается)
- [ ] `BuildNumber` увеличен на `+1`
- [ ] `dotnet build ProxyControl/ProxyControl.csproj -c Release --no-restore -m:1 --disable-build-servers` успешен
