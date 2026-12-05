# 07a: Строгий Default Deny и защита локальных адресов для Proxy, TUN и Mixed (sing-box / Xray / WFP)

**What to build:** Доработка компилятора правил и генераторов конфигов ядер (`SingBoxConfigGenerator`, `XrayConfigGenerator`, `WfpFilterPlanCompiler`, `PolicyCoordinator`), чтобы в режиме фаервола `Normal (Default Deny)` соблюдался строгий запрет по умолчанию во всех режимах работы: **System Proxy**, **TUN** и **Mixed (Proxy + TUN)** для обоих ядер (**sing-box** и **Xray**).

**Blocked by:** 03: Контракт INetworkCoordinator, BlackList/WhiteList поверх Default Deny и интеграция в стек v3.5.0; 05a: Unified Proxy/TUN/Mixed and Apply; 06: Правила, группы, LanOnly и симулятор; 07: Интеграция с Firewall.Service, журнал WFP-блокировок, защита hosts, жизненный цикл и RU/EN

**Status:** ready-for-agent

- [ ] В режиме `Normal (Default Deny)` `SingBoxConfigGenerator` и `XrayConfigGenerator` устанавливают `route.final` в `block` (а не в `proxy` подписки), чтобы любой трафик, не попавший в явные правила (включая неразрешённые домены у браузера), гарантированно блокировался.
- [ ] В режиме `Mixed` (одновременный System Proxy + TUN) и в режимах `Proxy` / `TUN` для обоих ядер (`sing-box` и `Xray`) политика `LanOnly` (только локальные адреса) и правила по приложениям/доменам применяются согласованно и на уровне системного прокси, и на уровне TUN, и на уровне WFP.
- [ ] Приложения без явного разрешения не могут обойти `Default Deny` через локальный прокси (`127.0.0.1`) или TUN: в `WfpFilterPlanCompiler` и локальном прокси/ядре доступ к выходу в сеть разрешается только при наличии явного правила для процесса/группы.
- [ ] Автотесты проверяют генерацию конфигов `sing-box` и `Xray` (Proxy, TUN, Mixed) и компиляцию `WfpFilterPlan` для сценариев: приложение без правил (блок), браузер с 3 разрешёнными доменами (остальные блок), `LanOnly` в `Mixed` режиме (локальные адреса разрешены, интернет блок).
