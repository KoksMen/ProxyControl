# Стандарты разработки (Coding Standards)

Связанные документы: [GLOSSARY.md](GLOSSARY.md) | [spec-checkpoint-separation-kpp1-kpp2.md](spec-checkpoint-separation-kpp1-kpp2.md) | [plan-kpp1-kpp2.md](plan-kpp1-kpp2.md) | [ADR 0008](adr/0008-firewall-hardening-hosts-lock-and-ui-responsiveness.md)

## 1. Архитектурные ограничения
- **Разделение слоёв:** UI (`Views`, `ViewModels`) не обращается напрямую к WFP, службе Windows и бинарникам ядер — управление идёт через сервисы/координатор и `ProxyControl.Firewall.Service`.
- **Разделение КПП 1 → КПП 2:**
  - **КПП 1 (FireWall)** решает только допуск или блокировку (`Allow` / `LanOnly` / `Block`) и не зависит от правил Proxy, профилей прокси и `BlackList`/`WhiteList`.
  - **КПП 2 (Proxy)** решает только маршрутизацию (`Direct` / `Proxy` / `Block`) и выполняется только после допуска со стороны КПП 1 (или при `Firewall = Disabled`).
- **WFP `Default Deny` (`Normal`):** весь исходящий трафик блокируется на уровне Windows WFP, кроме минимального белого списка (`ProxyControl.exe`, активное ядро `sing-box.exe` или `xray.exe`, узкий `loopback` без глобального открытия порта, точечный DNS `53`/`853`/`443` для `dnscache`/`svchost`, `ProxyControl.exe` и активного ядра, DHCP v4/v6 и явных правил FireWall). Кнопка «Allow Essentials» по [ADR 0008](adr/0008-firewall-hardening-hosts-lock-and-ui-responsiveness.md) открывает `ProxyControl.exe`, оба ядра (`sing-box.exe`, `xray.exe`), точечный DNS и системный DHCP.
- **Мгновенный WFP:** изменения правил FireWall применяются к `ProxyControl.Firewall.Service` без перезапуска `sing-box`/`xray`; ядро перезапускается только при смене профилей, транспорта или режима маршрутизации.

## 2. Организация кода
- **Локализация:** пользовательские строки UI (`Views`, `ViewModels`) выносятся в `ProxyControl/Resources/Strings.resx` и `ProxyControl/Resources/Strings.ru.resx`. Захардкоженный текст в XAML и ViewModel запрещён.
- **Асинхронность и ошибки:**
  - Не использовать `async void` (кроме обработчиков событий UI), передавать `CancellationToken`, где применимо.
  - Пустые `catch { }` запрещены — ошибки должны логироваться или явно обрабатываться.

## 3. Безопасность
- Никогда не скрывать отсутствие прав Администратора: при нехватке прав для управления WFP UI обязан показывать явный статус-баннер.
- Не расширять системный белый список WFP широкими исключениями (например, `svchost.exe` целиком) без отдельного согласования.
- **Fail-closed при неизвестном PID:** в режиме `Normal` (`Default Deny`) соединения от процессов, чей PID или путь действительно не удалось определить, должны блокироваться (`UnknownPidFailClosed`), при этом диагностика причин сбоя должна логироваться.
- Не хранить секреты, токены и учётные данные в коде или репозитории.

## 4. Проверенные команды и тестирование
Выполняются из корня репозитория `ProxyControl`:
- **Сборка `Release`:**
  `dotnet build ProxyControl/ProxyControl.csproj -c Release --no-restore -m:1 --disable-build-servers`
- **Тесты (точечный фильтр):**
  `dotnet test tests/ProxyControl.Tests/ProxyControl.Tests.csproj --no-restore -c Debug -m:1 --disable-build-servers --filter "FullyQualifiedName~DefaultDenyEnforcementTests"`
- **Полный набор тестов:**
  `dotnet test tests/ProxyControl.Tests/ProxyControl.Tests.csproj --no-restore -c Debug -m:1 --disable-build-servers`
- **Ручная проверка WFP:** запуск собранного `ProxyControl.exe` от имени Администратора на Windows для подтверждения статуса `Running` у `ProxyControl.Firewall.Service` и реальной фильтрации в `Normal` (`Default Deny`).
