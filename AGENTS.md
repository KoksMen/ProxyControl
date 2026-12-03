# AGENTS.md

Рабочие инструкции для `ProxyControl NEXT` (кодовая база `ProxyControl`, лицензия `GPL-3.0`).

## Источники истины (читать по необходимости)

- [docs/spec.md](docs/spec.md) — актуальная согласованная спецификация v1, расхождения с текущим кодом, критерии приёмки и `Out of Scope`. Читать перед любым планированием или реализацией.
- [docs/coding-standards.md](docs/coding-standards.md) — минимальные стандарты кода, архитектуры, безопасности и тестов. Читать перед правкой кода и при Standards review.
- [docs/GLOSSARY.md](docs/GLOSSARY.md) — канонические термины предметной области (`Default deny`, `BlackList`/`WhiteList`, `Block overlay`, `PendingRestart`, `Core selection`).
- `docs/adr/` — принятые архитектурные решения: [ADR 0002](docs/adr/0002-policy-semantics.md) (политика), [ADR 0003](docs/adr/0003-portability-and-lifecycle.md) (портативность), [ADR 0004](docs/adr/0004-ipc-and-solution-structure.md) (IPC), [ADR 0005](docs/adr/0005-two-process-evolution-from-v350.md) (эволюция v3.5.0 и 2 процесса с швом на 3), [ADR 0006](docs/adr/0006-cores-and-v350-stack-retention.md) (`.NET 10`, стек v3.5.0, `sing-box` ↔ `Xray`), [ADR 0007](docs/adr/0007-default-deny-and-blacklist-whitelist-semantics.md) (`Default Deny` + `BlackList`/`WhiteList`, `Out of Scope`, приёмка).
- [docs/FEATURE_PARITY_MATRIX.md](docs/FEATURE_PARITY_MATRIX.md) — инвентаризация обязательных функций `ProxyControl` v3.5.0.

При противоречии между кодом, тестами и документами остановись и сообщи владельцу; не переписывай спецификацию под поведение существующего кода.

## Неизменные инварианты

- **База UI и сети:** развивай оригинальный `ProxyControl` v3.5.0 (`ProxyControl/ProxyControl/`, целевой `net10.0-windows`) и его сетевой стек (`8000` / DNS `53` / `FastRuleIndex`).
- **Два процесса с швом на три:** в v1 работают `ProxyControl` (UI + `INetworkCoordinator` + сетевой стек) и `ProxyControl.Firewall.Service` (`net48`, WFP + `hosts`); сохраняй чистую контрактную границу `INetworkCoordinator` для возможного выноса в 3-й процесс.
- **Явное переключение ядер:** поставляются `sing-box` и `Xray`; пользователь явно выбирает одно активное ядро в настройках (как в Happ), неактивное ядро полностью выключается (включая `TUN`).
- **Fail-closed и Default Deny:** в `Normal`-режиме фаервола неизвестный трафик блокируется; `BlackList` направляет разрешённое в `Proxy`, `WhiteList` — в `Direct`; скрытый `Direct` fallback при отказе прокси запрещён.
- **Секреты:** маскируй пароли, UUID, ключи REALITY и токены подписок в логах, диагностике и тестах через `SecretSanitizer`.

## Ограничения на хосте разработчика

- Выполняй живые проверки WFP, Windows Firewall, `hosts`, WinINet, DNS, `TUN` и служб Windows **только в изолированной Windows 11 VM**; на основной системе их изменять запрещено.
- Выполняй `git push`, `merge` в `master` / `ProxyControlNEXTDevelop` и релизы только по явному указанию владельца.
- Используй feature-ветки от `ProxyControlNEXTDevelop` с префиксом `ProxyControlNEXT/<Area>/<Topic>`.

## Проверенные команды

```powershell
# Сборка исходного ProxyControl v3.5.0
dotnet build ProxyControl.sln -c Release

# Сборка ProxyControl.Next.sln
dotnet build ProxyControl.Next.sln -c Release

# Запуск автотестов NEXT
dotnet test ProxyControl.Next.sln -c Release --no-build
```

## Критерий готовности

Задача считается выполненной только при наличии фактического вывода сборки/тестов, проверке по `docs/coding-standards.md` и `docs/spec.md` и честном списке того, что осталось непроверенным (включая живую проверку в Windows 11 VM).
