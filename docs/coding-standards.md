# Стандарты разработки (Coding Standards)

Связанные документы: [spec.md](spec.md) | [spec-firewall-v1.md](spec-firewall-v1.md) | [spec-firewall-v2.md](spec-firewall-v2.md) | [plan.md](plan.md) | [plan-firewall-v2.md](plan-firewall-v2.md)

## 1. Архитектурные ограничения
- **Разделение слоёв:** UI (`Views`, `ViewModels`) не обращается напрямую к WFP, службе Windows и ядерным бинарникам — управление идёт через сервисы/координатор и `ProxyControl.Firewall.Service`.
- **WFP `Default Deny`:** при включённом `Default Deny` весь исходящий трафик блокируется на уровне Windows WFP, кроме минимального белого списка (`ProxyControl.exe`, активное ядро `sing-box.exe` или `xray.exe`, базовый `loopback` с изоляцией внутреннего порта ядра, точечный DNS `53`/`853`/`443` для `dnscache`/`svchost`, `ProxyControl.exe` и разрешённого ядра без глобального открытия порта 53, DHCP v4/v6 и явных правил пользователя). Кнопка «Allow Essentials» согласно [ADR 0008](adr/0008-firewall-hardening-hosts-lock-and-ui-responsiveness.md) открывает `ProxyControl.exe`, **оба ядра** (`sing-box.exe` и `xray.exe`), точечный DNS (`53`/`853`/`443`) и системный DHCP (`67`/`68`, `546`/`547`).
- **Управление службой:** при запуске от Администратора приложение проверяет наличие и `binPath` службы `ProxyControl.Firewall.Service`, устанавливая или обновляя её автоматически.
- **Мгновенный WFP:** изменения правил фаервола применяются к `ProxyControl.Firewall.Service` без перезапуска `sing-box`/`xray`; ядро перезапускается только при смене профилей, транспорта или режима маршрутизации.

## 2. Организация кода
- **Локализация:** все пользовательские строки UI (`Views`, `ViewModels`) должны быть вынесены в `Resources/Strings.resx` и `Resources/Strings.ru.resx`. Захардкоженный текст в XAML и ViewModel запрещён.
- **Асинхронность и ошибки:**
  - Не использовать `async void` (кроме обработчиков событий UI), пробрасывать `CancellationToken` где применимо.
  - Пустые `catch { }` запрещены — ошибки должны логироваться через диагностический логгер или явно обрабатываться.

## 3. Обязательные проверки и тестирование
- **Сборка:** `dotnet build ProxyControl/ProxyControl/ProxyControl.csproj -c Release`
- **Тесты Firewall/Policy:** `dotnet test ProxyControl/tests/ProxyControl.Tests/ProxyControl.Tests.csproj --no-restore -c Debug --filter "DefaultDenyEnforcementTests|FirewallMonitorViewModelTests|RulePipelineBugDiagnosisTests|CoordinatorAndListModeTests"`
- **Ручная проверка WFP:** запуск `Release\ProxyControl.exe` от имени Администратора на живой Windows-системе для подтверждения статуса `Running` у `Firewall.Service` и реальной блокировки трафика при `Default Deny`.

## 4. Правила безопасности
- Никогда не скрывать отсутствие прав Администратора: если прав недостаточно для управления WFP, UI обязан показывать явный статус-баннер.
- Не расширять системный белый список WFP широкими исключениями (например, `svchost.exe` целиком) без отдельного согласования.
- **Fail-closed при неизвестном PID:** в режиме `Default Deny` `TcpProxyService` обязан блокировать соединение, если PID или имя процесса не определены.
- Не хранить секреты, токены и учётные данные в коде или репозитории.
