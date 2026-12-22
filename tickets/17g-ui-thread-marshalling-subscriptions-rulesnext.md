# 17g: Обновление UI из главного потока в подписках и новых правилах

**Что сделать:**
- В `SubscriptionsViewModel` (`RefreshSubscriptionAsync`, `RefreshAllAsync`) убрать опасный `.ConfigureAwait(false)` перед мутацией `Subscriptions` (`ApplyState`), `StatusMessage` и `IsBusy` (или явно маршалировать в UI-поток).
- В `RulesNextViewModel.RunSafeAsync` маршалировать `SetStatus(...)` в UI-поток после `.ConfigureAwait(false)`.
- Увеличить дополнительную цифру версии (`4.0.0.x`).

**Блокируется:** `17a`.

**Статус:** ready-for-agent

## Критерии приёмки и проверка
- [ ] При обновлении подписки/всех подписок и при ошибке в `RulesNextViewModel.RunSafeAsync` все изменения `ObservableCollection` и свойств UI выполняются на UI-потоке.
- [ ] `ProxyControl.Tests` (не-IPC) проходит.
