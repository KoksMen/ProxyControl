# Handoff — PCN-000

## Текущий статус

- Тикет: `PCN-000` (Baseline, лицензии и матрицы функций)
- Ветка: `ProxyControlNEXT/Baseline/PCN-000` (создана от `ProxyControlNEXTDevelop` на SHA `347274650ace81e46be8bf6d069f1f8bb0b020b3`; коммиты не выполнялись)
- Точка остановки: `PCN-000` полностью завершён, блокеры сняты. Готово к приёмке владельцем и переходу к `PCN-010`.
- Незавершённые процессы/фоновые задачи: Нет.

## Что сделано

- Скопирован стартовый комплект в корень `ProxyControl\` без конфликтов и без перезаписи существующего кода.
- В `ProxyControl\.gitignore` добавлена строка `.upstream/` с сохранением исходного содержимого.
- Подтверждены точные baseline SHA и чистый статус всех трёх репозиториев (`ProxyControl`, `TinyWall`, `v2rayN`).
- Выполнены доступные baseline-сборки и тесты (`ProxyControl`, `v2rayN ServiceLib`, `v2rayN.Windows`, `v2rayN ServiceLib.Tests` 315/315, попытка сборки `TinyWall` с точной фиксацией блокера `MSB4803`).
- Заполнены документы с доказательствами `file:line`:
  - `docs/FEATURE_PARITY_MATRIX.md`
  - `docs/PROTOCOL_SUPPORT_MATRIX.md`
  - `docs/WFP_CAPABILITY_MATRIX.md`
  - `docs/PROVENANCE.md`
  - `docs/BASELINE_REPORT.md`
  - `AGENTS.md` (раздел `## Команды` дополнен подтверждёнными командами)
  - `docs/PCN-000_REVIEW.md`
  - `docs/PCN-000_HANDOFF.md`
- Принятые решения/ADR: проверены ADR `0001`, `0002`, `0003` (новые ADR в `PCN-000` не требуются; IPC ADR потребуется перед `PCN-010`).

## Доказательства

### Команды и результаты

```text
git -C ProxyControl rev-parse HEAD  -> 347274650ace81e46be8bf6d069f1f8bb0b020b3 (clean)
git -C TinyWall rev-parse HEAD      -> 1d295e7bbaca790a8dfec142bebc46253df7a28f (clean)
git -C v2rayN rev-parse HEAD        -> 19d16763ac30fed73aa18338a92a9bc53c773996 (clean)

dotnet build ProxyControl\ProxyControl\ProxyControl.csproj -c Release -> exit 0 (0 errors, 84 warnings)
dotnet build v2rayN\v2rayN\ServiceLib\ServiceLib.csproj -c Release -> exit 0 (0 errors, 4 warnings)
dotnet build v2rayN\v2rayN\v2rayN.Windows\v2rayN.Windows.csproj -c Release -> exit 0 (0 errors, 126 warnings)
dotnet test v2rayN\v2rayN\ServiceLib.Tests\ServiceLib.Tests.csproj -c Release -> exit 1 (MTP/TUnit on .NET 10 does not use VSTest target)
dotnet run --project v2rayN\v2rayN\ServiceLib.Tests\ServiceLib.Tests.csproj -c Release -> exit 0 (315/315 passed, 0 failed, 0 skipped, 3.125s)
dotnet build TinyWall\pylorak.Windows.WFP\pylorak.Windows.WFP.csproj -c Release -> exit 0 (0 errors, 0 warnings)
dotnet build TinyWall\pylorak.Windows.Services\pylorak.Windows.Services.csproj -c Release -> exit 0 (0 errors, 0 warnings)
dotnet build TinyWall\TinyWall\TinyWall.csproj -c Release -> exit 1 (MSB4803: COMReference only; requires VS MSBuild)
```

### Поведенческие проверки

- Не применимо в `PCN-000` (запуск приложений, служб, WFP, TUN и сетевого трафика запрещён тикетом).

## Что не проверено

- Компиляция `TinyWall\TinyWall.csproj` через десктопный MSBuild (отсутствует Visual Studio / Build Tools + `.NET Framework 4.8` targeting pack).
- Runtime-поведение `ProxyControl`, `v2rayN`, `TinyWall` (WFP, TUN, WinINet, DNS, hosts).
- Лицензии конкретных целевых релизов `Xray-core`, `sing-box`, `wintun` и `Hardcodet.NotifyIcon.Wpf` (вынесено в checklist до `PCN-010`/`030`).

## Открытые проблемы

Блокеров для старта `PCN-010` нет.

## Следующий узкий шаг

После подтверждения владельца (коммит `PCN-000` и разрешение старта `PCN-010`): оформить корневой `LICENSE` (GPL-3.0), подготовить ADR по IPC (транспорт, версионирование, контракты, ACL) и спецификацию первого узкого тикета этапа `PCN-010` (solution skeleton).

## Риски

- Без установки `.NET Framework 4.8` targeting pack и десктопного MSBuild невозможно собирать `ProxyControl.Firewall.Service` (`net48`) на этой машине.
- Необходимо явно подтвердить лицензию `Hardcodet.NotifyIcon.Wpf` (возможная CPOL) при переходе на `.NET 10` (альтернатива — `H.NotifyIcon.Wpf` MIT, используемый в `v2rayN.Windows`).

## Состояние окружения

- Изменялись ли службы/WFP/hosts/TUN/WinINet: **Нет**.
- Как вернуть исходное состояние: в `ProxyControl` ничего не закоммичено; для отката достаточно удалить скопированные файлы документации/комплекта и вернуть 3 строки в `.gitignore` (не использовать `git reset --hard` / `git clean -fd`).
- В `TinyWall` и `v2rayN` исходные файлы не изменялись (только build output `bin/`/`obj/`, игнорируемые `.gitignore`).

## Что читать следующему агенту

- `AGENTS.md`
- `AI_AGENT_GUIDE.md`, разделы: `12` (архитектура процессов и IPC), `21` (лицензирование), `22` (`PCN-010`)
- Тикет: `tickets/PCN-000.md` (для контекста) → создать `tickets/PCN-010-*.md`
- ADR: `docs/adr/0001-process-architecture.md`, `0002`, `0003`
- Матрицы: `docs/BASELINE_REPORT.md`, `docs/PROVENANCE.md`
- Этот handoff: `docs/PCN-000_HANDOFF.md`
