# 02 — Полнота логов: sing-box/Xray, UDP, буфер WFP и фоновый сбор

**Требования:** R06
**Зависит от:** 01
**Зона:** `src/ProxyControl.Contracts/RealOperationsDtos.cs` · `src/ProxyControl.Cores/` · `src/ProxyControl.Network.Service/` · `src/ProxyControl.Firewall.Wfp/` · `src/ProxyControl.Firewall.Service/` · `ProxyControl/Services/TcpProxyService.cs` · `ProxyControl/ViewModels/MainViewModel.cs` · `tests/ProxyControl.Tests/`
**Волна:** 2
**Ревью:** нет
**Модель:** обычная

## Что должно заработать

1. События соединений `sing-box` и `Xray` (уровень `info` в генераторах конфигов) разбираются в `CoreProcessManager`, хранятся в кольцевом буфере на 2000 записей (`CoreConnectionLogDto`), отдаются через новую IPC-команду `NetworkGetCoreConnectionLogs` и опрашиваются раз в 3с в `MainViewModel`, попадая в `ConnectionLogs` (чтобы трафик `TunOnly` и `Mixed` был виден в логах).
2. `TcpProxyService.HandleSocks5UdpAssociate` логирует UDP-сессии в `OnConnectionLog` и `TrafficMonitorService` с дедупликацией/троттлингом по ключу `(pid, destHost, destPort)` с окном 5 секунд.
3. Буфер `_blockedEvents` в `FirewallRuleEngine` увеличен с `500` до `2000`.
4. `NetEventSubscription` логирует исключения в native callback через `Trace.TraceError` (и необязательный error callback) вместо молчаливого `Debug.Assert(false)`.
5. `MainViewModel` продолжает фоновый сбор событий (`ConnectionLogs`, WFP drop, core logs) при неактивной вкладке; откладывается только перерисовка UI-списков.

## Из брифа, дословно

> «исправить что кучи запросов и обращений к интернету просто нету в логах»

## Разделы спецификации

История 9, Решение §4, `interfaces.md` §5.

## Критерии приёмки

- [ ] `SingBoxConfigGenerator` и `XrayConfigGenerator` используют уровень логирования `info`, а парсер в `CoreProcessManager` извлекает записи соединений в кольцевой буфер (максимум 2000)
- [ ] IPC-команда `NetworkGetCoreConnectionLogs` возвращает новые записи `CoreConnectionLogDto` с учётом курсора/времени, и `MainViewModel` добавляет их в `ConnectionLogs` без дубликатов
- [ ] `TcpProxyService.HandleSocks5UdpAssociate` пишет UDP-событие в лог и дедуплицирует повторные пакеты одного `(pid, destHost, destPort)` в пределах 5 секунд
- [ ] В `FirewallRuleEngine` буфер `_blockedEvents` рассчитан на 2000 записей; `NetEventSubscription` не глотает ошибки без записи в `Trace`
- [ ] При неактивной вкладке `FirewallMonitor` фоновый сбор событий не останавливается
- [ ] Увеличен `BuildNumber` в `Directory.Build.props` на `+1`, тесты проходят
