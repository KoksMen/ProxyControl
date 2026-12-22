# План реализации: Firewall v2 (`spec-firewall-v2.md`)

## Цель
Устранить задержки при изменении правил фаервола, включить базовые системные исключения в `Default Deny` «из коробки» (как в TinyWall), закрыть обход через `127.0.0.1:8000` при неопределённом PID и сделать сбор истории подключений непрерывным в фоне.

---

## Согласованная архитектура

### 1. Мгновенное применение WFP-правил без перезапуска ядра
- В `PolicyCoordinator` добавляется метод `ApplyFirewallOnlyAsync` (компиляция `FirewallPlanDto` и отправка в `ProxyControl.Firewall.Service` без остановки/перезапуска `CoreProcessManager`).
- `CoordinatorFirewallMonitorRuleApplier` (1-кликовые правила) и `AllowFirewallEssentialsAsync` вызывают `ApplyFirewallOnlyAsync` (~10–50 мс) вместо `ApplyAndRestartAsync`.
- Полный перезапуск ядра (`sing-box.exe` / `xray.exe`) остаётся только при изменении прокси-профилей, транспорта (`ProxyOnly`/`TunOnly`/`Mixed`) или глобального режима.

### 2. Автоматические базовые исключения в `Default Deny` (как в TinyWall)
- В `PolicyCoordinator.CompileFirewallPlan` при `ProtectionMode == FirewallProtectionMode.Normal` автоматически добавляются:
  - `SystemExceptionKind.Dns` (UDP/TCP 53) и `SystemExceptionKind.Dhcp` (UDP 67/68),
  - `Allow`-правила для `ProxyControl.exe`, `sing-box.exe` и `xray.exe` (при наличии исполняемых файлов),
  - `loopback` (`127.0.0.1`).
- Кнопка `Allow Essentials` в UI остаётся как опциональный ручной триггер/сброс.

### 3. Строгий *fail-closed* в `TcpProxyService` (`127.0.0.1:8000`)
- В режиме `Default Deny` (`Normal`/`BlockAll`), если `GetPidByPortAsync` не смог определить PID (`pid <= 0`) или имя процесса (`Unknown`), `TcpProxyService` немедленно блокирует соединение и фиксирует событие в истории.

### 4. Постоянный фоновый сбор истории
- В `MainViewModel` снимается ограничение `CurrentView == "FirewallMonitor"` для сбора WFP-событий и опроса соединений.
- События блокировок/запросов из `TcpProxyService` и `DnsProxyService` передаются в `FirewallMonitorVm` в реальном времени в фоне (с кольцевым буфером `MaxEvents = 1000`).

---

## План проверки
### Автотесты
```powershell
dotnet test ProxyControl/tests/ProxyControl.Tests/ProxyControl.Tests.csproj --no-restore -c Debug --filter "DefaultDenyEnforcementTests|FirewallMonitorViewModelTests|RulePipelineBugDiagnosisTests|CoordinatorAndListModeTests"
```
### Ручная проверка
1. Запустить `ProxyControl.exe` от имени Администратора, включить `Default Deny` (`Normal`).
2. Убедиться, что без нажатия `Allow Essentials` работают `DNS`, `DHCP`, `ProxyControl.exe` и прокси-ядро, а браузер без правила заблокирован.
3. Добавить 1-кликовое правило в мониторе — убедиться, что оно применяется мгновенно (без перезапуска `sing-box`/`xray`).
4. Перейти на другую вкладку, сделать запросы, вернуться в `FirewallMonitor` — убедиться, что события попали в историю.
