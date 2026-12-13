# 14a: Видимость и проверка направления трафика (`Inbound` / `Outbound`) в событиях WFP, мониторе, логах и симуляторе

**What to build:** Обеспечить сквозную передачу и отображение реального направления заблокированного или смоделированного трафика (`Inbound` / `Outbound`), чтобы пользователь мог точно проверить, что заблокирован был именно входящий или именно исходящий трафик:
- В `RealWfpEnforcer.OnWfpNetEvent` считывать `NetEventData.direction` (`FWPM_DIRECTION_INBOUND` / `FWPM_DIRECTION_OUTBOUND`, с fallback по слою `ALE_AUTH_RECV_ACCEPT` vs `ALE_AUTH_CONNECT`) и передавать направление в `BlockedConnectionEventDto` (добавить поле `Direction`, сериализуемое через IPC).
- В `PolicyCoordinator.CompileFirewallPlan` и `WfpFilterPlanCompiler` включать направление правила (`Inbound` / `Outbound` / `Both`) в диагностическую строку `Reason` / `Explanation`, чтобы в журнале сразу было видно, какое правило и для какого направления сработало.
- В `FirewallMonitorEvent`, `FirewallMonitorViewModel` и `FirewallMonitorView.xaml` добавить отображение колонки/бейджа направления (`Outbound` / `Inbound`), фильтр по направлению (`All` / `Outbound` / `Inbound`) и корректное сохранение направления в `ConnectionLog` / вкладке `Logs` (`MainViewModel` + `MainWindow.xaml`) с полной `RU`/`EN` локализацией.
- В UI Симулятора правил (`RulesNextView.xaml` + `RulesNextViewModel.cs`) добавить выбор направления (`Outbound` / `Inbound`) и пробросить его в `PolicySimulateRequestDto.Direction`, чтобы пользователь мог вживую проверить блокировку входящего и исходящего трафика для любого приложения/адреса без перебора вручную.

**Blocked by:** None (can start immediately)

**Status:** ready

- [ ] `RealWfpEnforcer.OnWfpNetEvent` сохраняет фактическое направление (`Inbound` / `Outbound`) из `NetEventData.direction` в `BlockedConnectionEventDto`.
- [ ] Во вкладке монитора фаервола (`FirewallMonitorView`) и журнале (`Logs`) отображается направление каждого WFP-события, а также работает фильтр по направлению (`All` / `Outbound` / `Inbound`).
- [ ] Симулятор в `RulesNextView` позволяет выбрать направление (`Outbound` / `Inbound`) и корректно отражает результат оценки `PolicyEvaluator` для выбранного направления.
- [ ] Добавлены unit/UI-тесты на проброс `Direction` в `BlockedConnectionEventDto`, фильтрацию в `FirewallMonitorViewModel`, симулятор `RulesNextViewModel` и паритет ключей `RU`/`EN`.
