# ADR 0002 — Семантика политики и применения правил

- Статус: Accepted
- Решение согласовано владельцем в глобальном плане.

## Контекст

Необходимо объединить существующие правила ProxyControl, default deny TinyWall и маршрутизацию v2rayN без неоднозначности и скрытого Direct.

## Решение

### Маршрут и транспорт разделены

- Маршрут: `Direct`, `Proxy(profileId)`, `Block`.
- Транспорт: `ProxyOnly`, `TunOnly`, `Mixed`.
- Per-app transport наследует глобальный, если не задан.

### Иерархия

Глобальная политика → группа → подгруппа → приложение → приложение+назначение.

У приложения один активный политический родитель. Несколько родителей — конфликт.

### Приоритет

1. Conflict Block.
2. App + exact destination.
3. App + wildcard/CIDR.
4. Global Block destination.
5. App default route.
6. Group destination rules.
7. Group defaults от ближайшего уровня.
8. Global Direct/Proxy destination.
9. Global default route.
10. Default deny.

Глобальный Block намеренно сильнее app default. Глобальные Direct/Proxy слабее app default. Исключение из global Block создаётся явным app+destination правилом.

### Применение

- Direct/Proxy остаются `PendingRestart` до перезапуска туннеля.
- Block применяется немедленно через persistent Block overlay.
- При ошибке routing apply/restart Block overlay сохраняется.
- Скрытый Direct fallback запрещён.

### Конфликты

Блокируется только затронутая область, отображается уведомление. Пользователь выбирает победителя вручную; недетерминированный `Order` fallback не применяется.

### LAN-only

Local proxy endpoint обязан повторно проверить исходное приложение и конечное назначение. Loopback не даёт права на Internet.

## Последствия

- Нужны отдельные active routing generation и Block overlay в модели данных/UI.
- Требуются table-driven unit tests и differential tests текущего ProxyControl.
- Миграция старых Order-конфликтов показывает прежнее поведение и требует подтверждения.
- Нельзя упростить модель до одного линейного приоритета без изменения утверждённой спецификации.
