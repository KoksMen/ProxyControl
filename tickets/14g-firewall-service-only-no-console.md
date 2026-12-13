# 14g: Чисто службовый запуск `ProxyControl.Firewall.Service` без интерактивного консольного режима

**What to build:** Обеспечить работу `ProxyControl.Firewall.Service` исключительно на уровне Windows-службы (как в TinyWall), чтобы пользователь при случайном или прямом запуске `ProxyControl.Firewall.Service.exe` не получал консольное окно и не запускал фейковый `dryRunWfp`-сервер на рабочем Named Pipe:
- Изменить `<OutputType>Exe</OutputType>` в [`ProxyControl.Firewall.Service.csproj`](file:///d:/Antigravity%20projects/ProxyControl%20NEXT/ProxyControl/src/ProxyControl.Firewall.Service/ProxyControl.Firewall.Service.csproj#L4) на `<OutputType>WinExe</OutputType>` (подсистема Windows без создания консольного окна).
- Убрать из [`Program.cs`](file:///d:/Antigravity%20projects/ProxyControl%20NEXT/ProxyControl/src/ProxyControl.Firewall.Service/Program.cs#L54-L76) автоматический переход в консольный pipe-сервер по `Environment.UserInteractive` (при запуске пользователем без SCM бинарник не должен поднимать `FirewallServiceHost` и занимать `IpcConstants.FirewallServicePipeName` в `dryRunWfp=true` режиме).
- Разрешить только штатный запуск через SCM (`ServiceBase.Run(new FirewallWindowsService(...))`) и явно заданные служебные CLI-команды обслуживания/диагностики (например, `--cleanup-wfp` при явной передаче флага под правами администратора, а при желании отладки в dev-среде — только под `#if DEBUG` или явным debug-флагом, не доступным как обычный интерактивный запуск).
- Проверить `FirewallServiceInstaller` и `Cleanup-All.ps1`, чтобы регистрация службы, старт/стоп через `sc.exe`, `--enable-wfp` и `--cleanup-wfp` продолжали работать без регрессий, а `ProxyControl.Network.Service` также проверить на предмет корректного службового запуска.

**Blocked by:** None (can start immediately)

**Status:** ready

- [ ] `ProxyControl.Firewall.Service.exe` собран с `OutputType=WinExe`; прямой запуск `.exe` пользователем не открывает консоль и не захватывает рабочий Named Pipe `ProxyControl.Firewall.Service`.
- [ ] При запуске через Windows SCM (`sc start ProxyControl.Firewall.Service` с `--enable-wfp`) служба стабильно стартует под `LocalSystem`, поднимает защищённый IPC pipe и применяет WFP-фильтры.
- [ ] Команда `--cleanup-wfp` продолжает корректно очищать WFP-объекты провайдера `ProxyControl NEXT` при вызове от администратора (например, из `Cleanup-All.ps1` / `LifecycleSystemOperations`).
- [ ] Интеграционные и unit-тесты `FirewallServiceInstallerTests` и `FirewallServiceRegressionTests` проходят без ошибок.
