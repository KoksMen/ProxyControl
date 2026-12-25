# Перенесено из прошлой сборки

## Договорились — не пересматривать
- Для правил Firewall без хэша при первом запуске автоматически запоминать текущий SHA-256 (R02).
- Рядом с невалидным правилом Firewall должна быть кнопка «Принять новый хэш» (G01).
- В `WhiteList` разблокированное в Firewall приложение ходит напрямую (`Direct`); в `BlackList` — через выбранный прокси; если в `BlackList` прокси не выбран — блокируется и правило помечается как проблемное (R01, G02).

## Не доделано
- Проверка хэша для прокси-правил (`BlackListRules`/`WhiteListRules`) — вне рамок (в брифе запрошено для firewall).
- Автосинхронизация или обратный импорт правил `FireWall → Proxy` — вне рамок.

## Известные баги
- `dotnet test` на этой машине блокируется локальным firewall/WFP (`testhost.exe` → `127.0.0.1` timeout/10013); сборки Debug/Release/net48 зелёные.
- Ветка 0 активных прокси-профилей в `WhiteList` для `TcpProxyService` и `PolicyCoordinator` пока без отдельных автотестов.
- Тест `WfpFilterPlanCompiler_SkipsAllowRuleOnHashMismatchOrMissing` не проверяет ветку `MissingFile`.
- `ExecutableHashHelper.cs:113-116` при >2048 записях полностью сбрасывает кэш вместо частичного вытеснения.
- Кнопка «Принять новый хэш» в `FirewallMonitorView.xaml:882` видна и для `MissingFile`.

## Изменено после сборки (`728dee0..HEAD`)
- `83ceb7a` fix: AllowEssentials удаляет старые пути/хэши ProxyControl, sing-box и xray и ставит Both
- `20003dd` fix: таймер удаления истёкших правил, перенос кнопки Принять новый хэш и защита ProxyControl.exe от самоблокировки в WFP
- `6744bc5` chore: добавлен скрипт подписи кода scripts/Sign-Release.ps1
- `e7010a6` fix(autostart): использовать Планировщик заданий с /RL HIGHEST вместо HKCU Run
- `bd93175` feat(ui): реальный редизайн FirewallMonitorView, панели пресетов, поиска логов и окна Что нового
- `0504928` fix(ui): ToolTip, placeholder и шрифты иконок в FirewallMonitorView, пресетах и фильтрах логов
- `9c8f544` fix(ui): 2-рядная панель FirewallMonitorView, цвет иконок и Segoe UI Emoji в заголовках Что нового
- `a6a41ce` fix: кнопка Принять новый хэш для PendingCapture и лимиты 10000 в Монитор/Логи
- `922c8ac` R2-F1: показ InheritToChildren и ExpirationMode для FireWall, сброс модалки, очистка всех списков, маппинг UiPolicySynchronizer
- `032f0be` R2-T02: раскрывающееся меню FireWall в трее, режимы прокси и редизайн Фаервол и Hosts
- `7480ac9` R2-T01: время действия правил, кнопка LAN и InheritToChildren в модалках
- `e947110` F2: дисковый регистр путей, OrdinalIgnoreCase, InheritToChildren и кнопка ProcessPickerWindow
- `13a6c17` F1: загрузка AllowLocalTraffic, маппинг InheritToChildren и вызов ChildProcessInheritanceTracker
- `3784b6f` T02b: чекбокс InheritToChildren и отдельный блок Заблокированные приложения
- `c93aec5` T03: иконки и перенос текста в окнах обновления и парсер changelog
- `dc85915` T02: окно выбора процесса с иконками, режим Minimal и подменю FireWall в трее
- `aacf8c4` T01: регистр путей, режим Minimal, локальный трафик и наследование дочерних процессов
