# Handoff — PCN-030 & PCN-040

## Текущий статус

- Тикеты: `PCN-030` (VMess/VLESS/Trojan/Shadowsocks + Xray/sing-box config gen + CLI validator + JobObject process manager) и `PCN-040` (Подписки и единый каталог со стабильным `profileId`).
- Ветка: `ProxyControlNEXT/NetworkService/PCN-010-skeleton-ipc`
- Точка остановки: Все 10 проектов `ProxyControl.Next.sln` собираются без ошибок и предупреждений; все unit и integration тесты зелёные; `docs/PROVENANCE.md` обновлён.

## Что сделано

- Расширены `ProxyControl.Domain` (`StreamTransportSettings`, `StreamSecuritySettings`, `SubscriptionSource`, `CoreEngineKind`, единый `ProxyProfile` для всех 7 протоколов).
- Создан `src/ProxyControl.Cores`:
  - `ShareLinkParser.cs` — `vmess://` (base64 JSON + стандартный URI), `vless://`, `trojan://`, `ss://` (legacy, SIP002, SS-2022, `obfs-local`, `v2ray-plugin` с отклонением `mux>0`), SIP008 JSON.
  - `ProfileCoreValidator.cs` — валидация протоколов/транспортов/шифров с учётом конкретного ядра (`Xray` vs `sing-box`).
  - `XrayConfigGenerator.cs` и `SingBoxConfigGenerator.cs` — генерация `ProxyOnly` JSON (без TUN на Xray; с нормализацией `vision`, `xudp`, WS early data, REALITY на sing-box).
  - `CoreProcessManager.cs` — CLI-валидация (`xray run -test -c` / `sing-box check -c`), `ArgumentList`, санитизация stdout/stderr и Windows Job Object (`KILL_ON_JOB_CLOSE`).
  - `SubscriptionImporter.cs` — staging-импорт Base64/plain/SIP008, защита от HTML/malformed, сохранение стабильных `ProfileId` (даже при переименовании сервера) и создание `PolicyConflict` (`MissingProxyProfile` → `Block`) при удалении используемого профиля.
- Добавлены тесты `ShareLinkAndCoreConfigTests.cs` и `SubscriptionImporterTests.cs`.
- Обновлён `docs/PROVENANCE.md` со ссылками на `v2rayN` SHA `19d16763ac30fed73aa18338a92a9bc53c773996`.

## Что требует проверки владельцем / изолированной Windows 11 VM

1. **На основной системе можно безопасно проверить прямо сейчас (без изменения сети/WFP/TUN):**
   - Запустить `dotnet test ProxyControl.Next.sln -c Release` и убедиться, что все тесты (включая живой IPC `.NET 10 ↔ net48`) зелёные.
   - Запустить в двух консолях `Firewall.Service --console` и `Network.Service --console`, затем открыть `ProxyControl.App.exe` из `artifacts\portable-stage\app\` — проверить отображение версий обеих служб, переключение RU/EN, кнопку «Тест IPC до Firewall» и «Копировать диагностику».
2. **Для следующих этапов (`PCN-050` TUN, `PCN-060` WFP Default Deny, `PCN-090` hosts):**
   - По правилам `AGENTS.md` реальные проверки WFP, TUN, WinINet, DNS и `hosts` выполняются только в **изолированной Windows 11 VM** (с реальными бинарями `xray.exe` / `sing-box.exe` и тестовым сервером без реальных приватных подписок).
