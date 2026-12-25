# F2 — Закрытие исправимых расхождений Gate G4 (`R05`, `R08`, `R20`, `R22`, `R26`)

**Требования:** R05, R08, R20, R22, R26, R25
**Зависит от:** —
**Зона:** `ProxyControl/Services/GithubUpdateService.cs` · `src/ProxyControl.Firewall.Service/WindowsFirewallRuleSync.cs` · `ProxyControl/Services/TcpProxyService.cs` · `ProxyControl/ViewModels/MainViewModel.cs` · `tests/ProxyControl.Tests/AuditRemediationTests.cs` · `Directory.Build.props`
**Волна:** 4
**Ревью:** да — ремонт G4
**Модель:** сильная

## Что должно заработать

Закрыты исправимые без смены продуктовых/тестовых контрактов замечания слепой приёмки Gate G4:
1. **R05 (`GithubUpdateService.cs`):** `AllowAutoRedirect = false` с ручной проверкой редиректов (макс. 5, каждый hop проверяется через `IsAllowedUpdateUrl`), и вызов `SafeUpdateManager.HasValidAuthenticodeSignature` перед заменой бинарника.
2. **R08 (`WindowsFirewallRuleSync.cs`):** если у входящего `Allow`-правила задан `ExpectedFileHashSha256`, перед добавлением/удержанием правила выполняется `ExecutableHashHelper.VerifyFileHash(...)`; при несовпадении/отсутствии файла правило пропускается (fail-closed) с диагностическим логом.
3. **R20 (`TcpProxyService.cs`):** добавлен idle timeout (`DefaultBridgeIdleTimeout = TimeSpan.FromMinutes(5)`) в `BridgeStreams` для закрытия зависших полуоткрытых туннелей.
4. **R22 (`MainViewModel.cs`):** `_siteIconConcurrency` корректно диспозится в `Cleanup()`.
5. **R26 (`AuditRemediationTests.cs`):** добавлены целевые unit-тесты на `R05` (запрет редиректа и `HasValidAuthenticodeSignature`), `R08` (проверка хэша), `R20` (`BridgeStreams` idle timeout), `R22` (`_siteIconConcurrency.Dispose()`), а также `Socks5Client` UTF-8/`>255` байт и `SiteIconCacheService.Dispose()`.

## Из брифа, дословно

> «безопасный GithubUpdateService через SafeUpdateManager без .bat-инъекций»
> «WindowsFirewallRuleSync»
> «таймауты и лимиты в TcpProxyService/DnsProxyService»
> «IDisposable/CTS в TrafficMonitorService, MainViewModel, SiteIconCacheService»
> «для каждого изменения добавляй/обновляй точечные тесты, прогоняй сборку Release и полный набор тестов»

## Разделы спецификации

Истории 5, 8, 20, 22, 25, 26.

## Критерии приёмки

- [ ] В `GithubUpdateService.cs` `AllowAutoRedirect = false` + ручной цикл редиректов (макс. 5) через `IsAllowedUpdateUrl` + вызов `SafeUpdateManager.HasValidAuthenticodeSignature`.
- [ ] В `WindowsFirewallRuleSync.cs` при непустом `ExpectedFileHashSha256` выполняется `ExecutableHashHelper.VerifyFileHash(...)` (fail-closed skip при `Mismatch`/`MissingFile`).
- [ ] В `TcpProxyService.cs` в `BridgeStreams` добавлен idle timeout (сбрасывается при каждом успешном `ReadAsync`/`WriteAsync`).
- [ ] В `MainViewModel.Cleanup()` вызывается `_siteIconConcurrency.Dispose()`.
- [ ] В `AuditRemediationTests.cs` добавлены зелёные unit-тесты на `F2` (доказаны красными до правок).
- [ ] `BuildNumber` в `Directory.Build.props` увеличен на `+1` (`46 → 47`).
- [ ] Сборки `ProxyControl` (Release), `ProxyControl.Firewall.Service` (net48 Release) и `ProxyControl.Network.Service` (Release) — 0 ошибок; `AuditRemediationTests` — зелёные.
