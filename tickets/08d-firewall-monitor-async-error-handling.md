# Тикет 08d: Надёжность асинхронных команд и обработки ошибок в мониторе

- **Спецификация:** [spec-firewall-v1.md](../docs/spec-firewall-v1.md)
- **Зависимости:** нет.

## Наблюдаемый результат
Удаление всех правил выполняется безопасно без `async void`, а ошибки поллинга соединений фиксируются в логах вместо тихого проглатывания.

## Критерии приёмки
- `ExecuteDeleteAllFirewallRules` переведён с `async void` на `async Task` с `CancellationToken`.
- Пустые `catch { }` в `MainViewModel.PollLiveOsConnectionsAsync` и `LiveOsConnectionScanner.GetActiveTcpConnections` заменены на логирование через диагностический логгер.
- Сборка `dotnet build ProxyControl/ProxyControl/ProxyControl.csproj -c Release` проходит успешно.
