# Final Handoff — PCN-120 (Release Candidate 4.0.0-rc.1)

## Текущий статус

- Стадия: **Финальный этап `PCN-120` (Release Candidate `4.0.0-rc.1` готов к приёмке владельцем)**.
- Ветка: `ProxyControlNEXT/NetworkService/PCN-010-skeleton-ipc` (все изменения в рабочем дереве; `git commit`/`push`/`merge` не выполнялись без явного указания владельца и без настроенного `git user.name`/`user.email`).
- Решение `ProxyControl.Next.sln`: 11 проектов (`net10.0-windows`, `net10.0`, `net48`, `netstandard2.0`), сборка `Release` — `0` ошибок, `0` предупреждений.
- Тесты: **30 / 30 пройдено** (`0` сбоев, `0` пропущено), включая живой IPC `.NET 10 ↔ net48`, живой TCP HTTP/SOCKS5 policy proxy, fault-injection rollback с сохранением `BlockOverlay`, реальный `HostsProtectionEngine`, миграцию `PCN-020`, общую HTTP-подписку `PCN-040`, `SafeUpdateManager` `PCN-110` и паритет RU/EN ресурсов.
- Артефакт RC1: `artifacts\ProxyControl-NEXT-4.0.0-rc1-portable.zip` + `artifacts\ProxyControl-NEXT-4.0.0-rc1-portable.zip.sha256`.

## Что осталось только на стороне владельца

1. Настроить `git user.name` / `git user.email` и зафиксировать (commit) изменения на ветке, когда примете результат.
2. При желании прогнать чистый `ProxyControl-NEXT-4.0.0-rc1-portable.zip` в изолированной Windows 11 VM (`Register-Services.ps1 -ConfirmConsent`, реальный WFP/TUN, `Cleanup-All.ps1`).
