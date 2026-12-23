# Предложение по дополнению `AGENTS.md`

1. Указать, что `dotnet test` может таймаутиться/падать с `SocketException (10013)` на `testhost.exe → 127.0.0.1`, если на машине активен жёсткий WFP/firewall, и в этом случае сборку нужно проверять отдельно от прогона тестов.
2. Зафиксировать единый хелпер хэширования `ExecutableHashHelper` (`src/ProxyControl.Contracts/ExecutableHashHelper.cs`, совместимый с `net48` и `net8.0`) для проверки SHA-256 исполняемых файлов.
