# Тикет 09b: Автоматические базовые исключения в `Default Deny` (как в TinyWall)

- **Спецификация:** [spec-firewall-v2.md](../docs/spec-firewall-v2.md)
- **План:** [plan-firewall-v2.md](../docs/plan-firewall-v2.md)
- **Зависимости:** [09a-instant-wfp-without-core-restart.md](09a-instant-wfp-without-core-restart.md).

## Наблюдаемый результат
При включении режима `Default Deny` (`Normal`) сразу «из коробки» (без ручного нажатия `Allow Essentials`) работают `DNS` (UDP/TCP 53), `DHCP` (UDP 67/68), `ProxyControl.exe`, `sing-box.exe`, `xray.exe` и `loopback`, а браузеры и остальные приложения без явного правила остаются заблокированными.

## Критерии приёмки
- [x] В `Normal` (`Default Deny`) компилятор плана автоматически включает `DNS`, `DHCP`, `ProxyControl.exe`, `sing-box.exe`, `xray.exe` и `loopback`.
- [x] Сторонние приложения (браузеры, мессенджеры) без явного правила по-прежнему блокируются.
- [x] Автотесты компиляции `Default Deny` подтверждают наличие базовых исключений без расширения на сторонние приложения.

**Статус:** Выполнено и закрыто.
