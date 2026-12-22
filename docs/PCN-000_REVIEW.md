# Review — PCN-000

## Standards review

| Severity | Файл:строка | Находка | Воспроизведение/обоснование |
|---|---|---|---|
| Info (Resolved) | `START_HERE.md`, `AGENTS.md`, `AI_AGENT_GUIDE.md`, `tickets/PCN-000.md` | Конфликт именования веток Git (`ProxyControlNEXTDevelop/...`) устранён по согласованию с владельцем: принята схема `ProxyControlNEXT/...`, ветка `ProxyControlNEXT/Baseline/PCN-000` создана. | Проверено `git branch --show-current`. |
| Info (Environment) | `docs/BASELINE_REPORT.md` | Установлен `.NET Framework 4.8` targeting pack: все 4 библиотеки `TinyWall` (`pylorak.Windows.WFP`, `pylorak.Windows.Services`, `pylorak.Windows`, `pylorak.Utilities`) собираются через `dotnet build` с 0 ошибок. `TinyWall.csproj` (WinForms + `<COMReference>`) требует VS MSBuild, но не блокирует сборку `ProxyControl.Firewall.Service` (`net48`) через `dotnet build`. | Подтверждено фактическим запуском `dotnet build`. |
| Info | `ProxyControl\.gitignore:369` | Добавлена строка `.upstream/` без перезаписи существующего содержимого `.gitignore`. | Соответствует шагу 2 `tickets/PCN-000.md`. |

Проверено:
- архитектурные границы и владельцы состояния не нарушены (production-код не переносился и не редактировался);
- соответствие `AGENTS.md` соблюдено (нет коммитов/пушей/мержей, нет перехода к `PCN-010`, нет правок `.csproj` или исходников);
- стиль документации и шаблонов сохранён;
- нет unrelated changes в исходниках `ProxyControl`, `TinyWall`, `v2rayN`;
- лицензии и provenance проверены, выявлен GPL-несовместимый `Microsoft.Samples/Privilege.cs`.

Вердикт: `Pass`.

## Spec review

| Severity | Файл:строка | Требование | Фактическое расхождение |
|---|---|---|---|
| High (Fact) | `docs/FEATURE_PARITY_MATRIX.md` (строка `Rule application`) | Проверить фактическую семантику `Direct/Proxy` vs `Block` в исходном ProxyControl. | В baseline 3.5.0 `TcpProxyService.UpdateConfig` вызывает `DisconnectAllClients()` (`TcpProxyService.cs:168-190`), разрывая все активные соединения, а `ShouldTerminateConnection` (`:316-322`) рвёт соединения при любой смене `Action`/`ProxyId`. Это честно зафиксировано в матрице и `BASELINE_REPORT.md`. |
| Low (Deviation approved by owner) | `docs/UPSTREAM.md:30-40` | Клонирование TinyWall/v2rayN в `.upstream/`. | По явному указанию владельца использованы уже имеющиеся чистые локальные копии `TinyWall` и `v2rayN` на точных SHA; `.upstream/` добавлен в `.gitignore`. |

Проверено:
- все критерии `tickets/PCN-000.md` выполнены или честно помечены с точным блокером (`TinyWall` build, Git ref conflict);
- самовольного расширения на `PCN-010` нет;
- сетевое состояние машины не изменялось;
- секреты и приватные подписки не использовались (в матрице протоколов только sanitized-примеры `example.invalid`).

Вердикт: `Pass`.

## Security review

`Not required` для изменений кода (production-код, WFP, IPC, службы, hosts, TUN, updater и secrets не затрагивались).

Примечания безопасности из аудита (для последующих тикетов):
1. `TinyWall/Microsoft.Samples/Privilege.cs` запрещён к переносу по лицензии (`Privilege.cs.LICENSE:12`).
2. `ProxyControl/Services/GithubUpdateService.cs:176-185` имитирует проверку целостности и бэкап через `Task.Delay(800)` — в `PCN-110` требуется реальная проверка SHA-256/подписи и откат.
3. `v2rayN` `UpdateService`/`DownloadService` не проверяют SHA-256 скачиваемых ядер — в `PCN-110` обязательна проверка.
4. `TinyWall` глобально пропускает `IS_LOOPBACK` (`TinyWallService.cs:613-614`) — в `PCN-060`/`072` обязательно заменить на узкие loopback-правила, чтобы `LAN-only` не обходил запрет через локальный proxy endpoint.
5. `ServiceLib.Tests` вывел предупреждение `NU1903` (GHSA-p3jp-9v83-76w9) для `Microsoft.DotNet.ILCompiler 10.0.12` (относится только к тестовому AOT-проекту v2rayN).

Вердикт: `Not applicable (research/docs only; findings recorded for PCN-010+)`.

## Доказательства исполнителя

- Запущенные команды относятся к точному baseline SHA: Да.
- Поведение проверено реальными вызовами/трафиком: `Not applicable` в `PCN-000` (запрещено тикетом).
- Непроверенное указано: Да (`TinyWall` компиляция без VS/MSBuild, любые runtime/WFP/TUN сценарии).
- Новые файлы проверены: Да.

## Итог

- Блокирующие ошибки: **Нет**.
- Неблокирующие замечания: оформить корневой `LICENSE` (GPL-3.0) и проверить лицензию `Hardcodet.NotifyIcon.Wpf` до первого переноса кода; в `ProxyControl.Firewall.Service` (`net48`) не использовать `<COMReference>`.
- Что требует повторного теста: ничего в рамках `PCN-000`.
