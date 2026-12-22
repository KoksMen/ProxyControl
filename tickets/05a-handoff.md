# Handoff: Старт чистой сессии для тикета `05a`

## 1. Что уже сделано (тикет `05` — `done`)
- Официальный `xray.exe` (`v26.11.9`) добавлен в `ProxyControl/artifacts/cores/xray.exe` и `ProxyControl/ProxyControl/bin/Debug/net10.0-windows/cores/xray.exe`, обновлён `ProxyControl/THIRD_PARTY_NOTICES.md`.
- `XrayConfigGenerator.cs` поддерживает `ProxyOnly`, `TunOnly`, `Mixed`, `XHTTP`/`SplitHTTP`, `mKCP`.
- `PolicyModels.cs` содержит `ActiveCore` (`CoreEngineKind.SingBox` / `CoreEngineKind.Xray`).
- `PolicyCoordinator.cs` переключает активное ядро (`sing-box` / `Xray`), останавливает предыдущее перед запуском нового и сохраняет `fail-closed`.
- В `SETTINGS` (`MainWindow.xaml` / `MainViewModel.cs`) добавлен переключатель активного ядра, отключены вызовы legacy `_tunService.StartAsync(...)`, исправлен бейдж `ProtocolBadge` в `DEFAULT PROXY`, а `TcpProxyService.cs` маршрутизирует отсутствующие в `_localProxies` профили через `GetActiveCoreSocksPort()`.

## 2. Что осталось решить в тикете `05a`
1. **Режим `Mixed`:** при выборе `Mixed` трафик/порты (`LocalProxyPort` `8000` vs `CoreInternalMixedPort` `10809` + `TUN`) работают некорректно — нужно протрассировать сквозной запуск и маршрутизацию в `Mixed` для `sing-box` и `Xray`.
2. **Единый контур `ProxyOnly` / `TUN` / `Mixed` (модель Happ):**
   - В `ProxyOnly` сейчас работают только обычные `HTTP`/`SOCKS5`-прокси, а подписки работают нестабильно; в `TUN` работают только подписки и выбирается случайный профиль.
   - Нужно сделать единый путь исполнения через активное ядро (`sing-box` / `Xray`) для всех трёх режимов без нарушения логики правил **BlackList / WhiteList** и `fail-closed`.
3. **Единый выбор сервера (`DefaultProxyProfileId`):**
   - Синхронизировать выбор в `DEFAULT PROXY` (`MainViewModel.cs`) и в карточках подписок (`SubscriptionsViewModel.cs`), чтобы выбранный сервер гарантированно становился `"proxy"` (`default` outbound) в конфиге ядра.
4. **Кнопка «Применить и перезапустить» (`Apply & Restart`):**
   - При нажатии принудительно синхронизировать черновик UI (`SyncUiPolicyToCoordinatorAsync`) перед `ApplyAndRestartAsync()`, обновлять UI-индикаторы (активное ядро, режим, выбранный сервер, `HasPendingRestart`) и явно показывать ошибку, если ядро/TUN не запустились.

## 3. Ключевые файлы
- `ProxyControl/tickets/05a-unified-proxy-tun-mixed-and-apply.md`
- `ProxyControl/src/ProxyControl.Network.Service/PolicyCoordinator.cs`
- `ProxyControl/src/ProxyControl.Cores/SingBoxConfigGenerator.cs`
- `ProxyControl/src/ProxyControl.Cores/XrayConfigGenerator.cs`
- `ProxyControl/ProxyControl/ViewModels/MainViewModel.cs`
- `ProxyControl/ProxyControl/ViewModels/SubscriptionsViewModel.cs`
- `ProxyControl/ProxyControl/Services/TcpProxyService.cs`

---

## 4. Промпт для запуска новой чистой сессии
Скопируйте и отправьте в новом чате:

```text
/implement @[ProxyControl/tickets/05a-unified-proxy-tun-mixed-and-apply.md]
Контекст и список проблем для исправления описаны в @[ProxyControl/tickets/05a-handoff.md].
Проведи диагностику сквозного маршрута для ProxyOnly, TUN и Mixed (как для обычных прокси, так и для подписок) с сохранением правил BlackList/WhiteList и fail-closed, почини единый выбор DefaultProxyProfileId и кнопку «Применить и перезапустить». В конце собери решение (dotnet build ProxyControl/ProxyControl.Next.sln).
```
