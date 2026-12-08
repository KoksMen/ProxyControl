# Тикет 09e: Согласование путей `ProxyControl.exe` и ядер при `Default Deny` / `Allow Essentials`

- **Спецификация:** [spec-firewall-v2.md](../docs/spec-firewall-v2.md)
- **План:** [plan-firewall-v2.md](../docs/plan-firewall-v2.md)
- **Зависимости / Handoff:**
  - [08b-wfp-default-deny-tinywall.md](08b-wfp-default-deny-tinywall.md) ([Implement T08b](conversation://01694bc0-e469-4320-a988-435099235042))
  - [09b-default-deny-auto-essentials-tinywall.md](09b-default-deny-auto-essentials-tinywall.md) ([Implement T09b](conversation://f997dd92-2d55-4faf-a18a-4aa80c53b65f))

## Контекст проблемы (из практики)
При включённом `Default Deny` и нажатии `Allow Essentials` в UI возникает ошибка доступа к сокету:
`Сделана попытка доступа к сокету методом, запрещенным правами доступа. (vpn-http.xxteam.xyz:58443)` (`WSAEACCES` / `SocketException` 10013).

Причина: в правилах Firewall `sing-box.exe` и `xray.exe` разрешены по пути `bin\Debug\net10.0-windows\cores\...`, а `ProxyControl.exe` — по пути `bin\Release\net10.0-windows\ProxyControl.exe` (несоответствие путей `Debug` / `Release` или устаревшее правило от предыдущего запуска). В результате текущий запущенный процесс `ProxyControl.exe` (или ядро) блокируется WFP.

## Наблюдаемый результат
После включения `Default Deny` (и/или нажатия `Allow Essentials`) `ProxyControl.exe`, `sing-box.exe` и `xray.exe` всегда разрешаются по **актуальным путям текущего запущенного экземпляра**, независимо от того, запущена `Debug` или `Release` сборка, и без ручной чистки старых правил.

## Критерии приёмки
- [ ] Базовые исключения (`ProxyControl.exe`, `sing-box.exe`, `xray.exe`) формируются динамически от текущего `Environment.ProcessPath` / `AppContext.BaseDirectory`, а не из устаревших сохранённых путей другой конфигурации (`Debug`/`Release`).
- [ ] При старте приложения или применении `Default Deny` / `Allow Essentials` неактуальные пути системных бинарников обновляются/заменяются на текущие.
- [ ] Проверка узлов (например, `xXTeam - HTTP`) и подключение через ядро работают без `WSAEACCES` в режиме `Default Deny`.
- [ ] Автотест проверяет, что базовые исключения используют актуальный путь процесса и не блокируют собственный трафик `ProxyControl.exe`.
