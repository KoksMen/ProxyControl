# 01: База .NET 10, очистка решения и устранение NU1903

**What to build:** Оригинальный `ProxyControl` v3.5.0 переводится на `net10.0-windows` и становится единственной точкой входа UI в `ProxyControl.Next.sln` с сохранением его Fluent Dark интерфейса и рабочего сетевого стека (`8000` / DNS `53`). Отвергнутый greenfield UI (`ProxyControl.App`) и устаревшие тестовые архивы в `artifacts/` удаляются, предупреждения безопасности `NU1903` (SQLite) устраняются, а `README.md` приводится к лицензии `GPL-3.0`.

**Blocked by:** None (can start immediately)

**Status:** done

- [x] Оригинальный `ProxyControl` собирается под `net10.0-windows` и запускается с привычным Fluent Dark UI и рабочим стеком v3.5.0.
- [x] Отвергнутый greenfield UI удалён из решения и репозитория; старые тестовые сборки в `artifacts/` очищены.
- [x] `dotnet build ProxyControl.Next.sln -c Release` завершается с `0` ошибок и `0` предупреждений `NU1903`.
- [x] Все существующие автотесты (`dotnet test ProxyControl.Next.sln -c Release --no-build`) проходят.
- [x] `README.md` обновлён на лицензию `GPL-3.0`.
