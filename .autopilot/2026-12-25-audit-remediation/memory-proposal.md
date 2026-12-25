# Предложение по обновлению `AGENTS.md`

> `AGENTS.md` принадлежит пользователю (`memoryOwner: user`) — файл не изменялся.

## Что можно добавить

1. Подсекция **«Правка без автопилота»** и **«История git»** (см. `.autopilot/PROGRESS.md`): чтобы обычные сессии без `/autopilot` сразу читали `.autopilot/PROGRESS.md` и делали коммиты с трейлером `Requirements: R##`.
2. **Подводный камень (`net48` vs `net10.0-windows`):** `ProxyControl.Tests` (`net10.0-windows`) не ссылается напрямую на `ProxyControl.Firewall.Service` (`net48`); проверки изменений в `Firewall.Service` нужно собирать отдельной командой:
   `dotnet build src/ProxyControl.Firewall.Service/ProxyControl.Firewall.Service.csproj -c Release --no-restore -m:1 --disable-build-servers`
3. **Подводный камень (сборка Release):** `ProxyControl.csproj` теперь ссылается на `src/ProxyControl.Updater/ProxyControl.Updater.csproj`.
4. **Подводный камень (песочница):** в sandbox `dotnet test` блокируется на loopback / NamedPipe ACL; для полного прогона IPC/WFP/HostsHardLock-тестов запускать вне песочницы с правами администратора.
