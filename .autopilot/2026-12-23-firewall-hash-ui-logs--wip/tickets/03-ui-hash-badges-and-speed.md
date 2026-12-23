# 03 — UI: статусы хэша и «Принять новый хэш», проблемные правила BlackList и отзывчивость интерфейса

**Требования:** R04, G01, R05, G02, R02
**Зависит от:** 01, 02
**Зона:** `ProxyControl/ViewModels/` · `ProxyControl/Views/` · `ProxyControl/Services/AppLoggerService.cs` · `ProxyControl/Services/TrafficMonitorService.cs` · `ProxyControl/Services/UiPolicySynchronizer.cs` · `src/ProxyControl.Network.Service/PolicyCoordinator.cs` · `tests/ProxyControl.Tests/`
**Волна:** 3
**Ревью:** нет
**Модель:** обычная

## Что должно заработать

1. **Автозаполнение хэша старых правил (`R02`):** при старте / первой загрузке политики (`MainViewModel` / `UiPolicySynchronizer`) для всех существующих `SavedFirewallRule` с пустым `ExpectedFileHashSha256` и существующим файлом вычисляется текущий SHA-256 и сразу сохраняется в `settings.json`. При создании нового правила Firewall хэш также записывается сразу. Если файла нет — статус `MissingFile`.
2. **Невалидное правило и кнопка «Принять новый хэш» (`R04`, `G01`):** в `FirewallMonitorView.xaml` (`ActiveRuleItem` в `FirewallMonitorViewModel`) правила с несовпавшим хэшем или отсутствующим файлом помечаются бейджем `Невалидное правило (хэш не совпадает)` / `Файл не найден` (с tooltip ожидаемого и фактического хэша), а рядом отображается кнопка **`Принять новый хэш`**. Нажатие пересчитывает SHA-256, обновляет `SavedFirewallRule.ExpectedFileHashSha256`, сохраняет `settings.json`, снимает пометку невалидности и запускает повторное применение политики.
3. **Пометка проблемного правила в `BlackList` без прокси (`G02`):** когда `CurrentMode == BlackList` и не выбран/не включён `DefaultProxyProfileId`, правила Firewall `Allow` без явного Proxy/Direct-правила получают на `ActiveRuleItem` бейдж и tooltip «Проблемное: в BlackList не выбран прокси».
4. **Скорость и отзывчивость UI (`R05`):**
   - кэширование одного экземпляра `PolicyEvaluator` на поколение `_activePolicy` в `PolicyCoordinator` (вместо создания на каждый сокет);
   - вынос сканирования OS-сокетов, оценки правил и загрузки иконок (`IconHelper`) с UI-потока (`Task.Run` + кэш иконок);
   - батчинг `AppLoggerService` (сброс пачки раз в 250мс одним `DispatcherPriority.Background`, массовая обрезка выше 1000);
   - пропуск сортировки и `ReplaceAll` (`Reset`) на холостых тиках в `MainViewModel.RebuildLogsDisplay` и `FirewallMonitorViewModel.RefreshFilter`;
   - кэширование тяжёлых LINQ-геттеров (`RuleGroups`, `SelectedGroupApps`, `SelectedGroupRules`, `ExistingGroups`) в `MainViewModel` со сбросом при изменении исходных коллекций/фильтра;
   - снижение лишних `BeginInvoke` в `TrafficMonitorService.GetOrAddLiveProcess`.

## Из брифа, дословно

> «и приложения помечалось как-то типо как не валидное правило»
> «Должна быть рядом кнопка Принять новый хэш.»
> «Для приложений, правила которых были без хэша, нужно при первом запуске применить хэш.»
> «Если в блэклисте нет никакого прокси, тогда пускай блокируется, и в целом тогда помечай как-то, возможно, что правило проблемное.»
> «в целом хотелось бы улучшить скорость и отзывчивость UI»

## Разделы спецификации

Истории 3–4, 6–8, Решения §1–§3, `interfaces.md` §2–§3.

## Критерии приёмки

- [ ] При первом запуске старое правило Firewall без хэша автоматически получает и сохраняет SHA-256 существующего файла; отсутствующий файл получает статус `MissingFile`
- [ ] Новое правило Firewall, созданное из монитора/UI, сразу получает `ExpectedFileHashSha256`
- [ ] В `FirewallMonitorView` невалидное правило визуально помечено (tooltip с ожидаемым/фактическим хэшем), а кнопка «Принять новый хэш» обновляет хэш, сохраняет `settings.json`, снимает пометку и переприменяет политику
- [ ] При `BlackList` без выбранного/включённого прокси правила Firewall `Allow` без явного маршрута помечаются в UI как проблемные
- [ ] `PolicyCoordinator.Simulate` переиспользует закэшированный `PolicyEvaluator` на одно поколение политики
- [ ] `AppLoggerService` сбрасывает логи пачкой раз в 250мс; холостые тики `RebuildLogsDisplay` и `RefreshFilter` не вызывают `ReplaceAll`/`Reset`
- [ ] Увеличен `BuildNumber` в `Directory.Build.props` на `+1`, Release-сборка и тесты проходят
