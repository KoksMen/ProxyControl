# Тикет 08b: Реальная блокировка трафика в Windows WFP (`Default Deny` как в TinyWall)

- **Спецификация:** [spec-firewall-v1.md](../docs/spec-firewall-v1.md)
- **Зависимости:** [08a-firewall-service-autoinstall.md](08a-firewall-service-autoinstall.md) (`Firewall.Service` должен быть запущен).

## Наблюдаемый результат
При включении `Default Deny` приложения без явного правила (`Telegram.exe`, `curl` и т.д.) реально не могут выйти в сеть, а после добавления разрешающего правила в 1 клик — получают доступ.

## Критерии приёмки
- При `Default Deny` работают только `ProxyControl.exe`, `sing-box.exe`, `xray.exe`, `loopback`, системный DNS/DHCP и явно разрешённые правила.
- Приложение без правила не может установить исходящее соединение на живой Windows-системе.
- Добавление правила в 1 клик в мониторе восстанавливает доступ для этого приложения.
