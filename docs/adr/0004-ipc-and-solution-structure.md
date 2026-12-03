# ADR 0004 — Схема IPC и структура решения ProxyControl NEXT

- Статус: Accepted
- Тикет: `PCN-010`
- Владелец решения: Владелец проекта (архитектурные требования утверждены в `AI_AGENT_GUIDE.md`, раздел 12 и ADR 0001)
- Дата: `2026-12-02`

## Контекст

По ADR 0001 система состоит из трёх процессов:
1. `ProxyControl.App` (`.NET 10`, WPF)
2. `ProxyControl.Network.Service` (`.NET 10`, Windows Service — единственный координатор политики)
3. `ProxyControl.Firewall.Service` (`.NET Framework 4.8`, Windows Service — подчинённый владелец WFP/hosts)

Нужен единый локальный IPC между `UI ↔ Network.Service` и `Network.Service ↔ Firewall.Service`, совместимый одновременно с `.NET 10` и `.NET Framework 4.8`, без `BinaryFormatter` и без `<COMReference>`.

## Решение

### 1. Транспорт и фрейминг IPC
- **Транспорт:** Windows Named Pipes (`NamedPipeServerStream` / `NamedPipeClientStream`), локально (`"."`), без удалённого доступа.
- **Имена каналов (изолированы от TinyWall):**
  - `ProxyControlNext.Network.v1` — канал `UI ↔ ProxyControl.Network.Service`
  - `ProxyControlNext.Firewall.v1` — канал `ProxyControl.Network.Service ↔ ProxyControl.Firewall.Service`
  - В тестах допускается переопределение имени канала через параметр/аргумент, чтобы тесты не конфликтовали друг с другом и не трогали системные службы.
- **Фрейминг:** 4-байтовый little-endian заголовок длины (`Int32`) + UTF-8 JSON тело (`System.Text.Json`), без `BinaryFormatter`.
- **Ограничения и надёжность:**
  - Максимальный размер сообщения: **1 MiB** (`1_048_576` байт). Сообщения больше лимита или `<= 0` немедленно отклоняются с кодом `MessageTooLarge` / `InvalidFrame`.
  - Тайм-ауты подключения и чтения/записи с поддержкой `CancellationToken`.
  - Версионирование протокола: поле `ProtocolVersion` (`"1.0"`) в каждом `IpcRequest` и `IpcResponse`. Несовпадение мажорной версии возвращает явную ошибку `VersionMismatch` с указанием версий клиента и сервера.
  - Correlation ID: обязательное поле `CorrelationId` (GUID), пробрасывается сквозь цепочку `UI → Network.Service → Firewall.Service` и пишется в диагностику.
  - Базовые Windows ACL: `PipeSecurity` ограничивает доступ к каналу `LocalSystem`, `BuiltinAdministratorsSid` и текущим владельцем процесса (в `--console` тестовом режиме — текущий пользователь).

### 2. Структура решения `ProxyControl.Next.sln`
Исходный `ProxyControl.sln` (`net8.0-windows`) сохраняется нетронутым для differential tests. Новое решение `ProxyControl.Next.sln` включает:
- `src/ProxyControl.Contracts` (`netstandard2.0`) — общие IPC-контракты, фрейминг, Named Pipe клиент/сервер, совместимые с `net48` и `net10.0`.
- `src/ProxyControl.Diagnostics` (`netstandard2.0`) — correlation ID, структурированное логирование и обязательная очистка секретов (`SecretSanitizer`).
- `src/ProxyControl.Domain` (`net10.0`) — единая доменная модель профилей, групп, правил, маршрутов, транспорта, `PolicyGeneration`, `PendingRestart`, `BlockOverlay`, конфликтов.
- `src/ProxyControl.Policy` (`net10.0`) — валидатор, детектор конфликтов, 10-уровневый движок приоритетов ADR 0002, симулятор «Почему это решение?».
- `src/ProxyControl.Migrations` (`net10.0`) — мигратор `settings.json` / `.bak` из ProxyControl 3.5.0 (`PCN-020`).
- `src/ProxyControl.Network.Service` (`net10.0-windows`) — Windows Service + `--console` режим, координатор политики и IPC.
- `src/ProxyControl.Firewall.Service` (`net48`) — Windows Service + `--console` режим, подчинённый владелец WFP/hosts (в `PCN-010` — только health/status/dry-coordination без реальных WFP-вызовов; без `<COMReference>`, собирается через `dotnet build`).
- `src/ProxyControl.App` (`net10.0-windows`, WPF) — Fluent Dark UI-оболочка с RU/EN ресурсами `.resx`, подключением к `Network.Service` и копированием sanitized-диагностики.
- `tests/ProxyControl.Tests` (`net10.0-windows`, xUnit) — unit- и integration-тесты IPC, sanitization, policy и миграции.

## Последствия
- Обе службы и UI собираются единой командой `dotnet build ProxyControl.Next.sln` без Visual Studio.
- Реальный WFP/TUN/WinINet/hosts в `PCN-010` не затрагивается.
- Контракты IPC версионированы и покрыты интеграционными тестами.
