# Handoff — PCN-010 & PCN-020

## Текущий статус

- Тикеты: `PCN-010` (Portable skeleton, две службы, IPC, Domain/Policy/Diagnostics) и `PCN-020` (Миграция ProxyControl)
- Ветка: `ProxyControlNEXT/NetworkService/PCN-010-skeleton-ipc` (изменения в рабочем дереве; коммиты не выполнялись из-за отсутствия `git user.name`/`user.email` и правила не делать push/merge без явного указания)
- Точка остановки: Все 9 проектов `ProxyControl.Next.sln` собираются без ошибок и предупреждений, 15/15 тестов пройдены (включая живой межпроцессный IPC `.NET 10 ↔ .NET Framework 4.8`), portable ZIP собран.

## Что сделано

- Лицензирование: `LICENSE` (GPL-3.0), `THIRD_PARTY_NOTICES.md`.
- Документация и ADR: `docs/adr/0004-ipc-and-solution-structure.md`, `tickets/PCN-010.md`, `tickets/PCN-020.md`.
- Решение `ProxyControl.Next.sln`:
  - `src/ProxyControl.Contracts` (`netstandard2.0`) — версионированный Named Pipe IPC, length-prefixed JSON фрейминг, 1 MiB лимит, тайм-ауты, correlation ID.
  - `src/ProxyControl.Diagnostics` (`netstandard2.0`) — `SecretSanitizer` + `InMemoryDiagnosticSink`.
  - `src/ProxyControl.Domain` (`net10.0`) — единая модель профилей, групп, правил, маршрутов, транспорта, `PolicyGeneration`, `BlockOverlay`, конфликтов.
  - `src/ProxyControl.Policy` (`net10.0`) — валидатор, 10-уровневый `PolicyEvaluator` (ADR 0002), `PolicyChangeClassifier` (`PendingRestart` vs `BlockOverlay`).
  - `src/ProxyControl.Migrations` (`net10.0`) — `ProxyControlMigrator` (dry run, immutable backup, `.bak` fallback, `Order`-конфликты, атомарная запись).
  - `src/ProxyControl.Network.Service` (`net10.0-windows`) — Windows Service + `--console` хост, ACL Named Pipes, координация с `Firewall.Service`.
  - `src/ProxyControl.Firewall.Service` (`net48`) — Windows Service + `--console` хост, ACL Named Pipes, noop WFP в `PCN-010`, без `<COMReference>`.
  - `src/ProxyControl.App` (`net10.0-windows`, WPF) — Fluent Dark UI-оболочка с RU/EN `.resx`, статусом обеих служб, тестом IPC и копированием sanitized-диагностики.
  - `tests/ProxyControl.Tests` (`net10.0-windows`, xUnit) — 15 unit и integration тестов.

## Доказательства

```text
dotnet build ProxyControl.Next.sln -c Release -> exit 0 (0 errors, 0 warnings)
dotnet test ProxyControl.Next.sln -c Release --no-build --verbosity normal -> exit 0 (15/15 passed, 0 failed, 3.68s)
Portable self-contained publish + ZIP -> artifacts\ProxyControl-NEXT-PCN010-portable.zip
```

## Что не проверено

- Запуск UI `ProxyControl.App.exe` и регистрация служб в чистой Windows 11 VM.
- Реальные ядра Xray/sing-box и сетевой трафик (этап `PCN-030`+).
- Реальный WFP/hosts (этапы `PCN-060`/`090` в изолированной Windows 11 VM).

## Следующий узкий шаг

Переход к `PCN-030`: перенос парсеров и генераторов конфигураций из `v2rayN` (`VMess`/`VLESS`/`Trojan`/`Shadowsocks` → Xray/sing-box) с записью каждого файла в `docs/PROVENANCE.md`, CLI-валидацией конфигов и тестами одного сервера в `ProxyOnly`.
