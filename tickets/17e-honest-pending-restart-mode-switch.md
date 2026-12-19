# 17e: Честный PendingRestart при переключении режима маршрутизации

**Что сделать:**
- В `MainViewModel.RoutingMode` (и связанных вызовах `ToggleTunModeAsync` / `ApplyConfig`):
  - Если настройка «Применять как в 3.5.0» (`UseImmediateRuleReapplyV350`) **выключена** — при смене `SystemProxy ↔ Mixed ↔ TUN` ставить только `HasPendingRestart = true` и **не трогать** системный прокси Windows, TUN и WFP до нажатия «Применить и перезапустить».
  - Если `UseImmediateRuleReapplyV350` **включена** — сохранить текущее немедленное применение.
- Увеличить дополнительную цифру версии (`4.0.0.x`).

**Блокируется:** `17a`, `17c`.

**Статус:** ready-for-agent

## Критерии приёмки и проверка
- [ ] Тест: при `UseImmediateRuleReapplyV350 = false` смена `SystemProxy → Tun` и `Tun → SystemProxy` выставляет `HasPendingRestart = true` и не вызывает `RestoreSystemProxy` / `EnforceSystemProxy` / перезапуск TUN.
- [ ] Тест: при `UseImmediateRuleReapplyV350 = true` переключение работает немедленно, как раньше.
- [ ] `ProxyControl.Tests` (не-IPC) проходит.
