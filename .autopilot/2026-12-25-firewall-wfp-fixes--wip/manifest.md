# Манифест требований

Источник: `2026-12-25-brief.md`. Строку из этого списка может снять **только пользователь**.

| ID | Из брифа (дословно) | Статус | Основание | Где |
|----|---------------------|--------|-----------|-----|
| R01 | «Update `PolicyRuleSchedule.IsActiveAt` and `RulesOverlap` so when `rule.ExpirationMode == RuleExpirationMode.UntilSystemReboot`, expiration is checked against the current OS boot time... with a 30-second tolerance» | in-ticket | — | spec §Истории #1-3 → T01 |
| R02 | «Add `FirewallProtectionMode.Minimal => FirewallMode.Minimal,` to `MapProtectionMode`, and add a regression test going through `FirewallPlanBuilder.Build`» | in-ticket | — | spec §Истории #4 → T01 |
| R03 | «Apply the same `isSelfOrEssential` exemption in `FirewallPlanBuilder`» | in-ticket | — | spec §Истории #5 → T01 |
| R04 | «Implement a real lightweight background tracker attached to `FirewallRuleEngine` (active only when the active plan has at least one rule with `InheritToChildren == true`). Use WMI `Win32_ProcessStartTrace` with automatic fallback to lightweight polling (every ~2–3s) when WMI is unavailable» | in-ticket | — | spec §Истории #6-7 → T01 |
| R05 | «When a new child process matches an inheritable ancestor (and has no explicit rule of its own), automatically add its inherited WFP filter(s)» | in-ticket | — | spec §Истории #8 → T01 |
| R06 | «Add a compact UI badge (e.g. `↳ Дочерние`) on parent rules with `InheritToChildren = true`» | in-ticket | — | spec §Истории #9 → T02 |
| R07 | «Always show a clear status badge in `SHA-256 / Статус`: green `SHA-256 OK` (full hash in tooltip), red `Хэш изменён` + button `Принять новый хэш`, amber `Файл не найден`, and warning badge `Не применено в WFP` (diagnostic reason in tooltip)» | in-ticket | — | spec §Истории #10 → T02 |
| R08 | «Add a "Проверить хэши" button on the Firewall rules toolbar that clears/refreshes the hash cache for all App rules, updates row badges, and shows a summary notification» | in-ticket | — | spec §Истории #11 → T02 |
| R09 | «Emit a toast/notification automatically when a plan apply skips any user rule (`ExecutableHashMismatch` / `UserAppRuleSkippedInvalidPath`)» | in-ticket | — | spec §Истории #12 → T02 |
| R10 | «show an explicit badge `Только через локальный прокси` in the UI table» (Bug 6 — safe UI disclosure without changing WFP behavior) | in-ticket | ASSUMPTION — принято за пользователя в `full`: безопасный UI-бейдж без изменения WFP | spec §Истории #13 → T02 |
| R11 | «`ExternalIpv6Block`... IPv6 игнорируй. Do not modify. `PCN Raw Socket Block` & `PCN loopback-core-block`: Keep intact» | deferred | ограничение (Out of Scope) | spec §Вне рамок |
| R12 | «bump `BuildNumber` by `+1` after every ticket/fix; rebuild `ProxyControl.csproj` (Release) and `ProxyControl.Firewall.Service.csproj` (net48)» | in-ticket | правило проекта | spec §Истории #15 → T01, T02 |
