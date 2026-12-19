# 17h: Блокировки от двойных кликов на кнопках действий

**Что сделать:**
- Добавить защиту от повторного входа (`IsBusy` / saving-флаг с гарантированным сбросом в `finally`):
  - `FirewallMonitorViewModel`: `ApplyOneClickActionAsync`, `UpdateRuleDirectionAsync`, `ExecuteImportProxyToFirewallAsync`, `ExecuteDeleteAllFirewallRulesAsync`, `ExecuteDeleteRuleAsync`.
  - `RulesNextViewModel`: `LoadAsync`, `ApplyPendingChangesAsync`, `ResolveConflictAsync`.
  - `MainViewModel`: `SaveProxyFromModalAsync`.
- Увеличить дополнительную цифру версии (`4.0.0.x`).

**Блокируется:** `17a`, `17e`, `17g`.

**Статус:** ready-for-agent

## Критерии приёмки и проверка
- [ ] Тесты или проверка состояния команд: повторный вызов во время активной операции игнорируется и не создаёт дубль/параллельный IPC-запрос.
- [ ] При исключении флаг занятости всегда сбрасывается.
- [ ] `ProxyControl.Tests` (не-IPC) проходит.
