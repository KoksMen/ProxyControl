# 16c: Исправление ProxyOnly и TunOnly при Normal FireWall (Direct/WhiteList и узкий loopback)

**What to build:** Устранить сбои `Direct` и `WhiteList` трафика (`ERR_TUNNEL_CONNECTION_FAILED`) в режимах `ProxyOnly` и `TunOnly` при включённом FireWall (`Normal`), переведя компиляцию WFP-плана, конфигов ядер (`sing-box` / `Xray`) и локального прокси-сервера на строгую модель КПП 1 → КПП 2 с безопасным узким loopback для точечных доменных правил КПП 1.

**Blocked by:** 16b: Раздельные оценщики КПП 1 (FirewallEvaluator) → КПП 2 (ProxyEvaluator) и Симулятор

**Status:** ready-for-agent

- [ ] Компиляция WFP-плана (КПП 1) использует только `FirewallRules`, `ProtectionMode`, essential-правила и системные исключения, не читая `ListMode`, `ProxyRules` и `Apps`.
- [ ] В `ProxyOnly` + `Normal` при наличии у приложения хотя бы одного активного `Allow`-правила **в самом FireWall (КПП 1)** WFP открывает только узкий loopback к локальному прокси и локальному DNS (без прямого `Allow *` в интернет); точечные доменные правила КПП 1 проверяются локальным прокси-сервером, а прямой обход остаётся закрыт WFP.
- [ ] В `TunOnly`, `Mixed` и `ProxyOnly` при `Normal` приложения с FireWall `Allow *` корректно пропускают и `Proxy`, и `Direct`/`WhiteList` трафик (без `ERR_TUNNEL_CONNECTION_FAILED`), а приложения без допуска КПП 1 блокируются (`final = block`).
- [ ] При `ProtectionMode = Disabled` все WFP-фильтры сняты, а КПП 2 (`Proxy`/`Direct`/`Block`) продолжает работать при включённом прокси.
- [ ] Покрыто тестами WFP-плана, `sing-box`/`Xray`, локального прокси и проверено вручную на Windows во всех трёх транспортах (`ProxyOnly`, `TunOnly`, `Mixed`).
