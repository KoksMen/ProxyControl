# 08: Сборка portable ZIP и живая приёмка в изолированной Windows 11 VM

**What to build:** Собирается финальный self-contained portable ZIP (`ProxyControl.exe` на `.NET 10`, `Firewall.Service` на `net48`, `cores\sing-box.exe`, `cores\xray.exe`, скрипты регистрации и `Cleanup`, `LICENSE` GPL-3.0, `THIRD_PARTY_NOTICES.md`) с контрольной суммой SHA-256 и выполняется живая приёмка всех 6 критериев `docs/spec.md` в изолированной Windows 11 VM без изменения состояния основной машины разработчика.

**Blocked by:** 04: Подписки по URL (как 3x-ui) и единые карточки серверов в сайдбаре v3.5.0; 04a: Редизайн UI подписок (единая кнопка Add, сворачиваемая карточка, Pin и фильтрация в правилах); 05: Два ядра (sing-box и Xray) с явным переключением как в Happ (Proxy + TUN); 06: Группы приложений, LAN-only, конфликты и симулятор в вкладке RULES v3.5.0; 07: Интеграция с Firewall.Service, журнал WFP-блокировок, защита hosts, жизненный цикл и RU/EN

**Status:** ready-for-agent

- [ ] `dotnet build ProxyControl.Next.sln -c Release` завершается с `0` ошибок и `0` предупреждений `NU1903`; все автотесты (включая differential и CLI-тесты `sing-box` и `Xray`) зелёные.
- [ ] Собран self-contained portable ZIP с SHA-256, включающий оба ядра (`sing-box.exe` и `xray.exe`), `Firewall.Service` и скрипты.
- [ ] В изолированной Windows 11 VM подтверждены: 100% паритет функций v3.5.0, новый UI подписок (`Add`, сворачиваемая карточка, `Pin`), живой трафик из подписки через `sing-box` и `Xray` (включая `TUN` и `XHTTP`), `Default Deny` + `BlackList`/`WhiteList` + `LAN-only` (IPv4/IPv6) + `BlockOverlay` + журнал блокировок + защита `hosts`, `fail-closed` при отказе прокси и полный `Cleanup` без остатков.
- [ ] Подготовлен итоговый отчёт приёмки с фактическими результатами проверок и списком ограничений (включая статус Windows 10 best-effort).
