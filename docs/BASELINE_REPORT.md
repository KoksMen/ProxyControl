# Baseline build/test report — PCN-000

> Заполнено исключительно фактическими результатами запусков `2026-12-02`.

## Окружение

| Параметр | Значение |
|---|---|
| Дата и время | `2026-12-02 21:28–21:40 +03:00` |
| ОС и build | `Microsoft Windows NT 10.0.26300.0` (Windows 11) |
| Архитектура | `x64` (`RID: win-x64`) |
| Git version | `git version 2.55.0.windows.5` |
| Установленные .NET SDK | `8.0.424`, `10.0.401` (`C:\Program Files\dotnet\sdk`) |
| Установленные runtimes | `Microsoft.AspNetCore.App` `8.0.8`, `8.0.30`, `9.0.10`, `10.0.11`, `10.0.12`; `Microsoft.NETCore.App` `8.0.30`, `9.0.20`, `10.0.11`, `10.0.12`; `Microsoft.WindowsDesktop.App` `8.0.30`, `9.0.20`, `10.0.11`, `10.0.12` |
| Visual Studio / MSBuild | `.NET Framework 4.8` Reference Assemblies (`C:\Program Files (x86)\Reference Assemblies\Microsoft\Framework\.NETFramework\v4.8`) **установлены** (`True`). Visual Studio / Build Tools (`vswhere.exe`, desktop MSBuild 17/18) не установлены; системный `v4.0.30319\MSBuild.exe` присутствует. |
| Другие инструменты | PowerShell (Windows), `dotnet` CLI |
| Виртуальная/основная система | Основная рабочая система (сетевое состояние не изменялось) |
| Ограничения окружения | 1) Без Visual Studio/MSBuild (.NET Framework) невозможна сборка `TinyWall` (`ResolveComReference` / `MSB4803`). 2) Внутри sandbox `dotnet` не имел доступа к `NuGet.Config` (`Access denied`), поэтому baseline-сборки выполнялись с доступом к пользовательскому NuGet-кэшу. |

## Проверка SHA

По согласованию с владельцем использованы уже имеющиеся локальные чистые копии `ProxyControl`, `TinyWall` и `v2rayN` в `d:\Antigravity projects\ProxyControl NEXT\`. В `ProxyControl\.gitignore` добавлена запись `.upstream/`.

| Проект | Ожидаемый SHA | Фактический SHA | Clean status (до работ) | Результат |
|---|---|---|---|---|
| ProxyControl | `347274650ace81e46be8bf6d069f1f8bb0b020b3` | `347274650ace81e46be8bf6d069f1f8bb0b020b3` | Clean (`master`) | Совпадает |
| TinyWall | `1d295e7bbaca790a8dfec142bebc46253df7a28f` | `1d295e7bbaca790a8dfec142bebc46253df7a28f` | Clean (`master`) | Совпадает |
| v2rayN | `19d16763ac30fed73aa18338a92a9bc53c773996` | `19d16763ac30fed73aa18338a92a9bc53c773996` | Clean (`master`) | Совпадает |

## ProxyControl baseline

Официальная команда/источник: `ProxyControl\README.md:111` (`dotnet build ProxyControl\ProxyControl.csproj -c Release`).

Фактически запущенные команды (cwd: `d:\Antigravity projects\ProxyControl NEXT`):

```powershell
dotnet build 'd:\Antigravity projects\ProxyControl NEXT\ProxyControl\ProxyControl\ProxyControl.csproj' -c Release
```

Результат:

- Exit code: `0`
- Build: Успешно (время 5.33 с)
- Tests: **Отсутствуют в репозитории** (в `ProxyControl.sln` нет тестовых проектов)
- Предупреждения: `84` (в основном nullable CS8618/CS8602/CS8604/CS8625 и CS0067)
- Ошибок: `0`
- Созданные артефакты: `ProxyControl\ProxyControl\bin\Release\net8.0-windows\*` (игнорируются `.gitignore`)
- Что не проверено: runtime-запуск приложения, WinINet, TUN, DNS-прокси (запрещено в `PCN-000`)

## TinyWall baseline

Официальная команда/источник: `TinyWall\README.md:20-29` (Visual Studio 2022/2026 — сборка проекта `TinyWall\TinyWall.csproj`; `build.ps1` и WiX `MsiSetup` не запускались по правилам `PCN-000`).

Фактически запущенные команды (cwd: `d:\Antigravity projects\ProxyControl NEXT`):

```powershell
dotnet build 'd:\Antigravity projects\ProxyControl NEXT\TinyWall\pylorak.Windows.WFP\pylorak.Windows.WFP.csproj' -c Release
dotnet build 'd:\Antigravity projects\ProxyControl NEXT\TinyWall\pylorak.Windows.Services\pylorak.Windows.Services.csproj' -c Release
dotnet build 'd:\Antigravity projects\ProxyControl NEXT\TinyWall\TinyWall\TinyWall.csproj' -c Release
```

Результат:

- `pylorak.Windows.WFP` (`net48`): Exit code `0`, `0` ошибок, `0` предупреждений (1.49 с)
- `pylorak.Windows.Services` + `pylorak.Windows` + `pylorak.Utilities` (`net48`): Exit code `0`, `0` ошибок, `0` предупреждений (1.97 с)
- `TinyWall.csproj` (WinForms UI + `<COMReference>`): Exit code `1` — `MSB4803: задача "ResolveComReference" не поддерживается в MSBuild версии .NET Core` (только из-за `<COMReference>` на `NetFwTypeLib` и `TaskScheduler`; требует desktop MSBuild из Visual Studio / Build Tools)
- Tests: Тестовых проектов в `TinyWall.sln` нет
- Созданные артефакты: `bin/Release/*.dll` для 4 библиотек и `obj/` для `TinyWall` (игнорируются `.gitignore`)
- Вывод для `PCN-010+`: `.NET Framework 4.8` проекты **собираются на этой машине через `dotnet build`**, если в `ProxyControl.Firewall.Service` не использовать `<COMReference>` (`tlbimp`).
- Что не проверено: сборка WinForms-проекта `TinyWall.csproj` через Visual Studio MSBuild и runtime WFP (запрещено на основной системе)

## v2rayN baseline

Официальная команда/источник: `.github/workflows/build-windows.yml` (`v2rayN.Windows\v2rayN.Windows.csproj`), `v2rayN\v2rayN\v2rayN.sln`, `ServiceLib\ServiceLib.csproj`, `ServiceLib.Tests\ServiceLib.Tests.csproj` (фреймворк тестирования `TUnit` / `Microsoft.Testing.Platform` на `.NET 10`).

Фактически запущенные команды (cwd: `d:\Antigravity projects\ProxyControl NEXT`):

```powershell
dotnet build 'd:\Antigravity projects\ProxyControl NEXT\v2rayN\v2rayN\ServiceLib\ServiceLib.csproj' -c Release
dotnet build 'd:\Antigravity projects\ProxyControl NEXT\v2rayN\v2rayN\v2rayN.Windows\v2rayN.Windows.csproj' -c Release
dotnet test 'd:\Antigravity projects\ProxyControl NEXT\v2rayN\v2rayN\ServiceLib.Tests\ServiceLib.Tests.csproj' -c Release
dotnet run --project 'd:\Antigravity projects\ProxyControl NEXT\v2rayN\v2rayN\ServiceLib.Tests\ServiceLib.Tests.csproj' -c Release
```

Результат:

- `ServiceLib` build: Exit code `0`, `0` ошибок, `4` предупреждения (`CS0618` obsolete `ConstItem`/`GUIItem.AutoUpdateInterval`), время 25.95 с
- `v2rayN.Windows` build: Exit code `0`, `0` ошибок, `126` предупреждений (`RXUIBIND010` и др.), время 27.05 с
- `dotnet test ServiceLib.Tests`: Exit code `1` — ожидаемая особенность `.NET 10` SDK + `Microsoft.Testing.Platform` (TUnit): `Testing with VSTest target is no longer supported by Microsoft.Testing.Platform on .NET 10 SDK and later`
- `dotnet run --project ServiceLib.Tests -c Release`: Exit code `0` — **Пройдено 315 из 315** (`сбой: 0`, `пропущено: 0`, `длительность: 3s 125ms`), предупреждения: `NU1903` (`Microsoft.DotNet.ILCompiler 10.0.12`, GHSA-p3jp-9v83-76w9) и `CS0618`
- Созданные артефакты: `bin/Release/net10.0/*` и `TestResults/ServiceLib.Tests-windows-net10.0-report.html` (игнорируются `.gitignore`)
- Что не проверено: runtime-запуск `v2rayN.Windows`, реальные ядра Xray/sing-box и сетевой трафик (запрещено в `PCN-000`)

## Закрытые вопросы и заметки по итогам PCN-000

| Область / Проект | Факт / Причина | Статус / Решение |
|---|---|---|
| **TinyWall `net48` build** | Установлен `.NET Framework 4.8` Developer Pack: все 4 библиотеки ядра (`pylorak.Windows.WFP`, `pylorak.Windows.Services`, `pylorak.Windows`, `pylorak.Utilities`) успешно собраны через `dotnet build` (`0` ошибок). Сам WinForms `TinyWall.csproj` требует VS MSBuild только из-за `<COMReference>`. | **Не блокирует `PCN-010`:** новый `ProxyControl.Firewall.Service` (`net48`) пишется без `<COMReference>` и собирается через `dotnet build`. |
| **Git branch naming** | Ветка `ProxyControlNEXTDevelop` конфликтовала с префиксом `ProxyControlNEXTDevelop/...`. | **Решено владельцем:** интеграционная ветка `ProxyControlNEXTDevelop`, рабочие ветки `ProxyControlNEXT/...` (создана `ProxyControlNEXT/Baseline/PCN-000`, документы обновлены). |
| **ProxyControl 3.5.0 rule application** | В baseline `TcpProxyService.UpdateConfig` вызывает `DisconnectAllClients()` (`TcpProxyService.cs:168-190`). | **Принято к сведению:** в NEXT реализуется целевая семантика ADR 0002 (`PendingRestart` для Direct/Proxy + немедленный `Block overlay`). |
| **TinyWall `Microsoft.Samples/Privilege.cs`** | `Privilege.cs.LICENSE:12` несовместим с GPL-3.0; используется только в auto-learning (out of scope). | **Закрыто:** файл не переносится и не используется. |

## Итог

- **Что доказано:**
  - Все 3 репозитория соответствуют зафиксированным SHA из `docs/UPSTREAM.md`.
  - `ProxyControl` собирается без ошибок (`net8.0-windows`).
  - `v2rayN` (`ServiceLib` и `v2rayN.Windows`) собирается без ошибок; все **315/315** unit-тестов `ServiceLib.Tests` проходят.
  - Все 4 `net48`-библиотеки `TinyWall` (`pylorak.Windows.WFP`, `pylorak.Windows.Services`, `pylorak.Windows`, `pylorak.Utilities`) собираются через `dotnet build` без ошибок и предупреждений.
  - Заполнены с доказательствами `file:line`: `docs/FEATURE_PARITY_MATRIX.md`, `docs/PROTOCOL_SUPPORT_MATRIX.md`, `docs/WFP_CAPABILITY_MATRIX.md`, `docs/PROVENANCE.md`.
  - Рабочая ветка `ProxyControlNEXT/Baseline/PCN-000` создана от `ProxyControlNEXTDevelop`.
- **Что не проверено в `PCN-000`:**
  - Сборка WinForms-проекта `TinyWall.csproj` через Visual Studio MSBuild (требует VS только для `<COMReference>`, не используется в NEXT).
  - Runtime/WFP/TUN/WinINet/DNS сценарии (запрещены в `PCN-000`, запланированы начиная с `PCN-050`/`060`).
- **Сетевое состояние машины изменялось:** `Нет`.
- **Готовность к review / переходу к `PCN-010`:** Готово к приёмке владельцем; технических блокеров для старта `PCN-010` нет.
