# 17i: Ограничение кэшей в DnsDomainCorrelationService

**Что сделать:**
- Добавить ограничение размера (по аналогии с `IpToDomain` / `MaxEntries`) и очистку старых записей для `WarmedHostnames` и `PendingOrNegativePtr` в `DnsDomainCorrelationService`.
- Увеличить дополнительную цифру версии (`4.0.0.x`).

**Блокируется:** `17a`.

**Статус:** ready-for-agent

## Критерии приёмки и проверка
- [ ] Unit-тест: при добавлении более `MaxEntries` уникальных доменов/PTR-запросов размер `WarmedHostnames` и `PendingOrNegativePtr` остаётся ограниченным.
- [ ] `ProxyControl.Tests` (не-IPC) проходит.
