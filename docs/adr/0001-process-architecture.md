# ADR 0001 — Архитектура процессов и владельцы состояния

- Статус: Accepted
- Решение согласовано владельцем в глобальном плане.

## Контекст

ProxyControl использует `.NET 8` WPF, актуальный v2rayN ServiceLib — `.NET 10`, TinyWall — `.NET Framework 4.8` с Windows Service и WFP. Требуется единый продукт без гонок за системные настройки и без потери существующих функций ProxyControl.

## Решение

Используются три основных процесса:

1. `ProxyControl.App` — WPF `.NET 10`, UI без прямого владения WFP/TUN/ядрами.
2. `ProxyControl.Network.Service` — `.NET 10` Windows Service, единственный координатор policy, effective snapshot/recovery journal, legacy ProxyControl network functions, адаптированные функции v2rayN, Xray/sing-box и local proxy endpoints.
3. `ProxyControl.Firewall.Service` — TinyWall-derived `.NET Framework 4.8` Windows Service, подчинённый владелец WFP и hosts.

Только sing-box владеет TUN. Дополнительные worker-процессы допускаются, но не становятся вторым координатором.

IPC должен быть локальным, версионированным, с тайм-аутами, correlation ID, ограничением размера сообщений и базовыми Windows ACL. Конкретный транспорт IPC и схема сообщений требуют отдельного ADR до PCN-010.

## Причины

- Избежать рискованного одновременного портирования TinyWall runtime.
- Вынести сетевые функции из UI и сохранить фоновую работу.
- Исключить независимое изменение WFP/TUN/WinINet разными компонентами.
- Сохранить согласованное восстановление после ошибок.

## Последствия

- Требуются две службы и явный cleanup обеих.
- Portable ZIP содержит machine state после регистрации служб.
- Нужны IPC contract tests и version mismatch handling.
- Перенос функций ProxyControl выполняется небольшими parity-тикетами.
- UI закрывается независимо от остановки защиты.

## Запрещённые альтернативы

- Один монолитный elevated UI, владеющий всеми подсистемами.
- Независимые v2rayN/TinyWall controllers, параллельно меняющие системные настройки.
- Скрытый fallback между подсистемами.
