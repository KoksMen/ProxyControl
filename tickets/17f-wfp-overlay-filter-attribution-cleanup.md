# 17f: Чистка удалённых overlay-фильтров в трекере WFP

**Что сделать:**
- В `RealWfpEnforcer.ApplyCompiledOverlaysOnly` при удалении старых overlay-фильтров (`DeleteOverlayFiltersOnlyLocked`) переносить их `filterId` из активного пула в архивный внутри `WfpFilterAttributionTracker` (а не оставлять в `_activeFilters` до следующего полного `CommitPlan`).
- Увеличить дополнительную цифру версии (`4.0.0.x`) и у `ProxyControl.Firewall.Service`.

**Блокируется:** `17a`.

**Статус:** ready-for-agent

## Критерии приёмки и проверка
- [ ] Unit-тест на `WfpFilterAttributionTracker` + логику обновления оверлеев: после замены оверлеев старые `filterId` переходят в архив, а новые — в активный пул.
- [ ] Сборка `Release` (включая `ProxyControl.Firewall.Service`) и `ProxyControl.Tests` (не-IPC) проходят.
