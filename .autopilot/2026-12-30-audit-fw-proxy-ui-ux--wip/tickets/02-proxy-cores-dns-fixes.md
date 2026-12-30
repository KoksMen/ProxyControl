# 02 — Исправления Прокси, ядер sing-box/Xray и DNS

**Требования:** R06, R07, R09, R10, R11, R12
**Зависит от:** 01
**Зона:** `src/ProxyControl.Cores/SingBoxConfigGenerator.cs` · `src/ProxyControl.Cores/XrayConfigGenerator.cs` · `src/ProxyControl.Cores/CorePolicyCompilationHelper.cs` · `src/ProxyControl.Network.Service/PolicyCoordinator.cs` · `ProxyControl/Services/TcpProxyService.cs` · `ProxyControl/ViewModels/MainViewModel.cs` · `Directory.Build.props` · `tests/ProxyControl.Tests/`
**Волна:** 2
**Ревью:** нет
**Модель:** сильная

## Что должно заработать

1. **R06 (DNS-петля):** В `SingBoxConfigGenerator` правило `hijack-dns` ограничивается `"inbound": ["tun-in"]`, чтобы DNS-запросы от `DnsProxyService` на `mixed-in` не зацикливались обратно в `local-dns-proxy`.
2. **R07 (Утечка DNS и Xray DoH):** В `SingBoxConfigGenerator` основной/проксируемый DNS идёт через `detour: "proxy"` (`direct` остаётся только для `bootstrap-dns` при резолве самого адреса прокси и явных `Direct`-правил). В `XrayConfigGenerator` для TUN-режима добавляется outbound `"protocol": "dns"` и правило маршрутизации порта 53/853 с `tun-in` в этот outbound.
3. **R09 (Смена режима FireWall в TUN/Mixed):** В `PolicyCoordinator.HasCoreOrTunnelDiff` перестаёт затираться `ProtectionMode` (как минимум при активном `TunOnly` или `Mixed`), чтобы смена режима FireWall корректно выставляла `_coreNeedsRestart = true` и `HasPendingRestart = true`.
4. **R10 (AllowLocalTraffic):** Сеттер `AllowLocalTraffic` в `MainViewModel` синхронизирует значение в документ политики (`syncUiConfigBeforeApply: true` или явный перенос в `ApplyFirewallSettingsCoreAsync`). В `SingBoxConfigGenerator`/`XrayConfigGenerator` и `HasCoreOrTunnelDiff` учитывается `AllowLocalTraffic` (`ip_is_private`/LAN CIDR → `direct` при `AllowLocalTraffic = true` и режиме не `BlockAll`).
5. **R11 (Частичный Block в TcpProxyService):** В `TcpProxyService` запрещается открытие прямого TCP-соединения (`CreateAndConnectTcpAsync`) при `decision.Action == RuleAction.Block` (даже для `BlockDirection.Outbound` или `Inbound`).
6. **R12 (ImmediateV350 и LastError):** В `SyncUiPolicyToCoordinatorAsync` проверяется `nextState.LastError` (обновляются ошибка/статус туннеля и уведомление пользователю). При смене `RoutingMode` в `ImmediateV350` статус `Active` не выставляется до реального подтверждения от координатора.

## Из брифа, дословно

> «Proxy #1: Зависание интернета (петля DNS)»
> «Proxy #2: Утечка DNS мимо прокси (sing-box) и неработающий DoH (Xray)»
> «Proxy #4: Сменил режим FireWall — а в TUN ничего не поменялось ... но так что бы тоде писало что нужно применить»
> «Proxy #5: Тумблер «Разрешить локальный трафик» срабатывает не сразу»
> «Proxy #6: Частичная блокировка («только исходящие» или «только входящие») пускает напрямую»
> «Proxy #7: Кнопка «Мгновенное применение» врёт о запуске»

## Разделы спецификации

Истории 5–10.

## Критерии приёмки

- [ ] `hijack-dns` в `SingBoxConfigGenerator` содержит ограничение по `tun-in`
- [ ] `sing-box` использует `detour: "proxy"` для проксируемого/основного DNS; `Xray` TUN содержит `dns` outbound и routing rule на 53/853
- [ ] `HasCoreOrTunnelDiff` возвращает `true` при смене `ProtectionMode` в `TunOnly`/`Mixed`
- [ ] `AllowLocalTraffic` обновляется в политике из UI и генерирует `direct`-правило для LAN в обоих ядрах
- [ ] `TcpProxyService` не открывает прямое соединение при `RuleAction.Block`
- [ ] `SyncUiPolicyToCoordinatorAsync` обрабатывает `LastError` и не пишет ложный `Active`
- [ ] `BuildNumber` в `Directory.Build.props` увеличен на `+1`
- [ ] Новые и затронутые тесты проходят (0 failed)
