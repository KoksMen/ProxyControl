# 15e: Новые слои фаервола (паритет с TinyWall: raw sockets, ICMP, silent-drop)

**What to build:** Закрыть каналы обхода фаервола на дополнительных слоях Windows WFP до паритета с TinyWall, строго сохранив работоспособность всех базовых сценариев:
- Подключить слои `ALE_RESOURCE_ASSIGNMENT` (блокировка raw sockets), `OUTBOUND/INBOUND_ICMP_ERROR` и `INBOUND_TRANSPORT_DISCARD` (тихий сброс нежелательных входящих пакетов).
- Гарантировать, что добавление новых слоёв не ломает `Allow Essentials`, `ping` (ICMP Echo), обновление подписок, проверку прокси, атрибуцию направлений (`Inbound`/`Outbound`) и полный возврат интернета при переключении в `Disabled` или очистке.

**Blocked by:**
- `15a: Фундамент WFP, честные ошибки BFE и безопасная очистка`
- `15c: Разделение FireWall Block vs Прокси Block и упрощение правил`

**Status:** ready-for-agent

- [ ] В службе фаервола и компиляторе плана подключены слои `ALE_RESOURCE_ASSIGNMENT`, `ICMP_ERROR` и `INBOUND_TRANSPORT_DISCARD` с чистым удалением при `Disabled` и `Cleanup`.
- [ ] В режиме `Normal` с `Allow Essentials` стабильно работают `ping`, обновление подписок, проверка прокси и определение `Inbound`/`Outbound` в Мониторе.
- [ ] Неразрешённые сторонние приложения блокируются включая raw sockets, а при переключении в `Disabled` доступ в интернет возвращается полностью.
- [ ] Сборка `Release` и полный набор автотестов (включая новые регрессионные тесты `15e`) зелёные; выполнена короткая живая проверка на Windows.
