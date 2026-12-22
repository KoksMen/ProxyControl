# AGENTS.md

Постоянные правила работы над проектом **ProxyControl NEXT**.

## 1. Документация и границы
- Перед изменениями сверяйся с [docs/GLOSSARY.md](docs/GLOSSARY.md), [docs/coding-standards.md](docs/coding-standards.md) и профильными ADR в [docs/adr/](docs/adr/).
- Для актуальной архитектуры КПП 1 → КПП 2 опирайся на [docs/spec-checkpoint-separation-kpp1-kpp2.md](docs/spec-checkpoint-separation-kpp1-kpp2.md) и [docs/plan-kpp1-kpp2.md](docs/plan-kpp1-kpp2.md).
- Не выходи за рамки согласованного scope; пункты из Out of Scope не реализуй без отдельного согласования.
- **Версионирование:** единый источник версии — `Directory.Build.props` (`VersionPrefix` = `4.0.0`, `BuildNumber` = дополнительная цифра сборки). После каждого тикета/правки обязательно увеличивай `BuildNumber` на `+1`, чтобы версия во всех изменяемых тестируемых компонентах (`ProxyControl`, `ProxyControl.Firewall.Service`, `ProxyControl.Network.Service`) обновилась синхронно (формат `4.0.0.x`). Не хардкодь версию в `.csproj` или `.cs`.

## 2. Проверенные команды (из корня репозитория `ProxyControl`)
- **Сборка Release:**
  `dotnet build ProxyControl/ProxyControl.csproj -c Release --no-restore -m:1 --disable-build-servers`
- **Точечный запуск тестов:**
  `dotnet test tests/ProxyControl.Tests/ProxyControl.Tests.csproj --no-restore -c Debug -m:1 --disable-build-servers --filter "FullyQualifiedName~DefaultDenyEnforcementTests"`
- **Полный прогон тестов:**
  `dotnet test tests/ProxyControl.Tests/ProxyControl.Tests.csproj --no-restore -c Debug -m:1 --disable-build-servers`

## 3. Отчёт после каждой задачи
Отвечай максимально коротко, чётко, понятно и без лишней технической воды. Обязательно сообщай:
- Что изменено (список файлов и суть в 1 строку) и результаты проверок (только реально запущенных после финальной правки).
- При завершении тикета или при наличии ручной проверки используй короткий формат:
  1. Тикет полностью выполнен?
  2. Что запускать для ручной проверки (полный путь и подтверждение, что все нужные файлы собраны на месте)?
  3. Что конкретно тестировать вручную, как и какой ожидаемый результат?
  4. Что не было сделано и какие есть проблемы/риски?
  5. Что ещё стоит знать, не задеты ли другие тикеты и от каких тикетов зависит корректная работа?
  6. Есть ли смысл это проверять вручную, или тут не сильно серьёзные изменения, которые не должны ничего сломать?
