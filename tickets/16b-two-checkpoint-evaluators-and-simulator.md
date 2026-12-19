# 16b: Раздельные оценщики КПП 1 (FirewallEvaluator) → КПП 2 (ProxyEvaluator) и Симулятор

**What to build:** Разделить оценку соединений на два последовательных независимых этапа (**КПП 1: FireWall → КПП 2: Proxy**) и обновить Симулятор («Почему такое решение?»), чтобы правила FireWall отвечали только за допуск/блокировку, а правила Proxy и режимы `BlackList`/`WhiteList` работали только после допуска КПП 1.

**Blocked by:** 16a: Разделение схемы PolicyDocument (FirewallRules и ProxyRules) и совместимая миграция

**Status:** ready-for-agent

- [ ] КПП 1 (`FirewallEvaluator`) оценивает только `ProtectionMode`, `FirewallRules`, FireWall `Block` overlays, essential-правила и системные исключения, возвращая `Allow` (`LanOnly` если задано) или `Block`, и полностью игнорирует `ProxyRules`, профили прокси, `ListMode` (`BlackList`/`WhiteList`) и список `Apps`.
- [ ] Приложение без разрешения в `FirewallRules` в режиме `Normal` немедленно блокируется на КПП 1, даже если для него или его доменов есть правила в `ProxyRules`.
- [ ] КПП 2 (`ProxyEvaluator`) запускается только после `Allow` от КПП 1 (или при `ProtectionMode = Disabled`) и решает `Direct` / `Proxy` / `Block` по `ProxyRules`, `Proxy` `Block` overlays, `Apps` и `ListMode` (`BlackList → Proxy`, `WhiteList → Direct`).
- [ ] Сценарий `chrome.exe` (`Firewall Allow *`) + `google.com → Proxy` + `WhiteList` маршрутизирует `google.com` в `Proxy`, `youtube.com` в `Direct`, а `edge.exe` (без правила FireWall) блокирует на КПП 1.
- [ ] Симулятор чётко отображает решение каждого из двух КПП и сработавшее правило.
- [ ] Сборка `Release` и тесты политики/симулятора зелёные.
