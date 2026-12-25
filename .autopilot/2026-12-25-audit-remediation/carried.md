# Перенесено из прошлой сборки (`2026-12-25-firewall-wfp-fixes`)

## Договорились — не пересматривать

- Для правил Firewall без хэша при первом запуске автоматически запоминать текущий SHA-256 (R02 прошлого прогона).
- Рядом с невалидным правилом Firewall должна быть кнопка «Принять новый хэш» (G01 прошлого прогона).
- В `WhiteList` разблокированное в Firewall приложение ходит напрямую (`Direct`); в `BlackList` — через выбранный прокси; если в `BlackList` прокси не выбран — блокируется и правило помечается как проблемное (R01, G02 прошлого прогона).
- `ExternalIpv6Block`, `PCN Raw Socket Block`, `PCN loopback-core-block` не трогать (R11).
- В режиме `Normal` + `ProxyOnly` показывать бейдж `Только через локальный прокси` без изменения WFP (R10, ASSUMPTION в режиме `full`).

## Не доделано

- Проверка хэша для прокси-правил (`BlackListRules`/`WhiteListRules`) — вне рамок.
- Автосинхронизация или обратный импорт правил `FireWall → Proxy` — вне рамок.
- Изменение WFP-поведения для `Normal` + `ProxyOnly` сторонних `Allow *` — требует отдельного согласования с пользователем (сейчас отображается UI-бейдж).

## Известные баги

- `dotnet test` в песочнице блокируется на loopback `testhost.exe` (`127.0.0.1` timeout/10013); сборки `ProxyControl` (Release), `ProxyControl.Firewall.Service` (net48 Release) и `ProxyControl.Tests` (Debug) зелёные.
- В `tests/ProxyControl.Tests/Ticket01CoreTests.cs` нет unit-теста на `ChildProcessInheritanceTracker.ResolveInheritedRulesForProcess` и ветку `ProxyControl.exe` в `isSelfOrEssential` (`FirewallPlanBuilder`).
- В сводке кнопки «Проверить хэши» статус `PendingCapture` считается вместе с `Mismatch` в счётчике «изменён».
- `ExecutableHashHelper.cs:113-116` при >2048 записях полностью сбрасывает кэш вместо частичного вытеснения.

## Изменено после сборки

- `c81afcd` — `fix(updater): останавливать и перезапускать ProxyControl.Firewall.Service при обновлении (4.0.0.39)`
- `e938535` — `fix: фильтр очистки UI-событий и автосинхронизация входящих Allow-правил с Брандмауэром Windows (4.0.0.40)`
- Незакоммиченные правки в рабочем дереве (предыдущие шаги этой сессии, `4.0.0.43`): часть CRITICAL/HIGH/Perf фиксов и `tests/ProxyControl.Tests/AuditRemediationTests.cs`.
