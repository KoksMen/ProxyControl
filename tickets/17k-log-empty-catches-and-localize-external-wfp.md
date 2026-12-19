# 17k: Логирование тихих catch и локализация "External WFP"

**Что сделать:**
- Заменить пустые/нелогируемые `catch` на явное логирование (и не глотать `OperationCanceledException`) в:
  - `TcpProxyService.ResolveViaDirectUdpDnsAsync`,
  - `UiPolicySynchronizer.ResolveActiveSystemDnsOrDefault`,
  - `DnsDomainCorrelationService`,
  - `IconHelper.GetIconByPath`,
  - `Ticket17DiagnosticReproTests.TryDeleteDir`.
- Вынести строку `"External WFP"` из `FirewallMonitorViewModel` в `Strings.resx` и `Strings.ru.resx`.
- Увеличить дополнительную цифру версии (`4.0.0.x`).

**Блокируется:** `17a`, `17d`, `17i`.

**Статус:** ready-for-agent

## Критерии приёмки и проверка
- [ ] В перечисленных методах нет пустых `catch { }` и `OperationCanceledException` не проглатывается.
- [ ] Строка `"External WFP"` отсутствует как литерал во ViewModel и берётся из ресурсов.
- [ ] `ProxyControl.Tests` (не-IPC) проходит.
