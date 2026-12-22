# Тикет 08d: Надёжность асинхронных команд и обработки ошибок в мониторе

- **Статус:** `done` *(закрыт в рамках тикета [13f](13f-l10n-async-hygiene-feed-perf-docs-sync.md))*
- **Спецификация:** [spec-firewall-v1.md](../docs/spec-firewall-v1.md)
- **Зависимости:** нет.

## Наблюдаемый результат
Удаление всех правил выполняется безопасно без `async void`, а ошибки поллинга соединений фиксируются в логах вместо тихого проглатывания.

## Критерии приёмки
- [x] `ExecuteDeleteAllFirewallRules` переведён с `async void` на `async Task` с `CancellationToken`.
- [x] Пустые `catch { }` в `MainViewModel.PollLiveOsConnectionsAsync` и `LiveOsConnectionScanner.GetActiveTcpConnections` заменены на логирование через диагностический логгер.
- [x] Сборка `dotnet build ProxyControl/ProxyControl/ProxyControl.csproj -c Release` проходит успешно.
