# Final Review — PCN-120 (Release Candidate 4.0.0-rc.1)

## Standards review

- **Архитектурные границы (ADR 0001 / 0004):**
  - `ProxyControl.App` (`.NET 10` WPF, Fluent Dark) — чистый UI, не владеет WFP/TUN/ядрами; автоматически запускает локальные службы в `--console` режиме при отсутствии системных служб.
  - `ProxyControl.Network.Service` (`.NET 10`) — единственный координатор политики, владелец `PolicyStore`, `PolicyCoordinator`, `LocalPolicyProxyServer`, парсеров/генераторов Xray/sing-box и подписок.
  - `ProxyControl.Firewall.Service` (`.NET Framework 4.8`) — подчинённый владелец WFP-плана (`WfpNextIds`, изолированные GUID) и `HostsProtectionEngine`; собирается через `dotnet build` без `<COMReference>`.
  - Legacy `ProxyControl\ProxyControl.csproj` и `ProxyControl.sln` (`net8.0-windows`) сохранены нетронутыми.
- **Качество сборки и тестов:** `dotnet build ProxyControl.Next.sln -c Release` — `0` ошибок, `0` предупреждений (все 11 проектов); `dotnet test` — **30 / 30 пройдено**.
- **Лицензирование и provenance:** корневые `LICENSE` (GPL-3.0) и `THIRD_PARTY_NOTICES.md` добавлены; `docs/PROVENANCE.md` ведётся со ссылками на SHA `19d16763ac30fed73aa18338a92a9bc53c773996`; GPL-несовместимый `TinyWall/Microsoft.Samples/Privilege.cs` исключён.

Вердикт Standards review: `Pass`.

## Spec review

- 10 уровней приоритета ADR 0002, асимметрия global `Block` vs app default, один политический родитель, `LAN-only` (включая через локальный proxy endpoint), `PendingRestart` для Direct/Proxy, немедленный `Block overlay` и сохранение `Block overlay` при ошибке отката маршрутизации подтверждены unit- и E2E-тестами.
- Общая подписка по URL (`https://...`, автоматическое распознавание `VMess`/`VLESS`/`Trojan`/`Shadowsocks`, стабильные `ProfileId`, сохранение рабочего набора при HTML/ошибке, `PolicyConflict` при удалении используемого профиля) подтверждена тестами.
- Миграция ProxyControl 3.5.0 (`DryRun`, неизменяемый backup, `.bak` fallback, `Order`-конфликты, неизменность исходников) подтверждена тестами.
- Hosts protection (`FileSystemWatcher`, SHA-256 эталон, `NotifyOnly`/`RestoreBaseline`, атомарный `File.Replace`) подтверждён сквозным IPC-тестом.
- Полный паритет RU/EN ресурсов (`Strings.resx` == `Strings.ru.resx`) подтверждён автоматическим тестом.

Вердикт Spec review: `Pass`.

## Security review

- **IPC:** локальные Named Pipes с Windows ACL (`LocalSystem`, `BuiltinAdministrators`, текущий пользователь), length-prefixed UTF-8 JSON без `BinaryFormatter`, лимит `1 MiB`, `ProtocolVersion` check (`VersionMismatch`).
- **Секреты:** `SecretSanitizer` маскирует пароли, UUID, REALITY `pbk`/`sid`, токены, `Authorization`, JSON-поля секретов и URL-токены подписок (подтверждено тестами).
- **Updater (`PCN-110`):** обязательная проверка SHA-256 (`CryptographicOperations.FixedTimeEquals`), строгая защита от ZIP path traversal (`../`), staging + backup + rollback.
- **Leak protection:** `LocalPolicyProxyServer` доказательно возвращает `403` на `Block` / `LAN-only` Internet, `502` без `Direct` fallback при недоступном upstream, и SOCKS5 `0x02` при `DefaultDeny`.
- **Окружение хоста:** WFP, системные службы, `hosts`, WinINet, DNS и TUN на основной машине разработчика не изменялись.

Вердикт Security review: `Pass`.
