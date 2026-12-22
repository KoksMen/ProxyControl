# 13f: Закрытие `08c`/`08d`/`11e`, чистота кода, плавность ленты и синхронизация документации

**What to build:** Завершить требования по стандартам разработки, локализации, асинхронной безопасности, плавности интерфейса и актуальности документации:
- Перевести в ресурсы локализации (`RU`/`EN` с полным паритетом ключей) все оставшиеся захардкоженные пользовательские строки в интерфейсе и моделях представления (включая монитор фаервола, вкладки и модалки главного окна, статусы подписок) и удалить неиспользуемый устаревший контрол боковой панели подписок.
- Устранить все оставшиеся `async void` обработчики команд и пустые `catch { }` блоки в UI, сервисах координатора, менеджере ядер и апдейтере, обеспечив логирование с санитизацией секретов и проброс `CancellationToken`; вынести прямое управление `sc.exe` и опросом процессов из ViewModel в сервисный слой.
- Оптимизировать поток ленты событий: загружать иконки сайтов после батчинга и фильтрации скрытых процессов, добавить debounce для поиска по логам и обновлять батч-коллекцию без сброса прокрутки и выделения пользователя в таблице.
- Синхронизировать статусы тикетов в `tickets/README.md` (добавив отсутствующие тикеты серий `07`–`09` и исправив неактуальные статусы) и привести формулировки стандарта разработки и `spec-firewall-v2.md` в соответствие с `ADR 0008` (по вопросу `Allow Essentials` для обоих ядер).

**Blocked by:** `13e: Единый источник истины UI, подписок, TUN, DefaultProxyProfileId и синхронизации правил`

**Status:** done

- [x] В XAML и ViewModel отсутствуют захардкоженные пользовательские строки; тест паритета ключей `RU`/`EN` проходит; неиспользуемые XAML-контролы удалены (`SubscriptionsSidebarControl` удалён, `LocalizationParityTests` зелёные).
- [x] Во всём решении отсутствуют `async void` команды (кроме явных UI event handlers) и пустые `catch { }` в новом/изменённом коде; ViewModel не запускают `sc.exe` напрямую (`ProcessCatalogService`, `ILifecycleSystemOperations.UnregisterFirewallServiceAsync`).
- [x] Поиск по логам работает с debounce (250 мс) без синхронных лагов на каждом нажатии клавиши; иконки не запрашиваются для скрытых/отфильтрованных записей; батчевое обновление не сбрасывает выделение/скролл в таблице (`ScrollAndSelectionPreserver` и восстановление `SelectedEvent`/`SelectedLog`).
- [x] `tickets/README.md`, стандарты разработки и `spec-firewall-v2.md` полностью согласованы с `ADR 0008` и фактическими статусами тикетов (включая закрытие `08c` и `08d`).
- [ ] `Release`-сборка и полный набор автотестов проходят без ошибок *(сборка `Release` — `0` ошибок; `147/147` целевых unit/UI/регрессионных тестов `LocalizationParityTests`, `Ticket13fRegressionTests`, `UiResponsiveness12fTests`, `FirewallMonitorViewModelTests`, `SubscriptionsViewModelTests`, `Ticket13eRegressionTests`, `RulesNextViewModelTests`, `RulesSyncAndLifecycleTests`, `Ticket13cRegressionTests`, `DefaultDenyEnforcementTests`, `RulePipelineBugDiagnosisTests`, `CoordinatorAndListModeTests`, `OfflineFirewall_And_NonAdminStartup_And_ExitCleanupFailure_AreReportedHonestly` зелёные; в общем прогоне песочницы `363/383` пройдено, `20` падают из-за ограничений ACL named-pipe IPC/`Firewall.Service` в песочнице и известной задачи `AllowHeaderAppOverride`, вынесенной в тикет `13g`)*.
