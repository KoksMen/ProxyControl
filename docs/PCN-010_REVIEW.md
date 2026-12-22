# Review — PCN-010 & PCN-020

## Standards review

| Severity | Файл:строка | Находка | Воспроизведение/обоснование |
|---|---|---|---|
| None | — | Блокирующих нарушений не найдено. | Сборка `ProxyControl.Next.sln -c Release` прошла с 0 ошибок и 0 предупреждений; 15/15 unit и integration тестов зелёные. |

Проверено:
- архитектурные границы (ADR 0001 / 0004): `ProxyControl.App` не владеет WFP/TUN/ядрами; `ProxyControl.Network.Service` — единственный координатор; `ProxyControl.Firewall.Service` остаётся на `net48` и без `<COMReference>`;
- legacy `ProxyControl\ProxyControl.csproj` и `ProxyControl.sln` не изменялись;
- `BinaryFormatter` не используется (UTF-8 JSON с length-prefix фреймингом и лимитом 1 MiB);
- добавлены корневые `LICENSE` (GPL-3.0) и `THIRD_PARTY_NOTICES.md`; production-код TinyWall/v2rayN ещё не переносился.

Вердикт: `Pass`.

## Spec review

Проверено:
- все критерии `tickets/PCN-010.md` и `tickets/PCN-020.md` подтверждены кодом и тестами;
- 10 уровней приоритета ADR 0002, асимметрия global `Block` vs app default, один политический родитель, `LAN-only` (включая через loopback proxy), `PendingRestart` vs немедленный `Block overlay` и отсутствие скрытого `Direct` fallback покрыты unit-тестами;
- мигратор (`PCN-020`) не изменяет исходные файлы, создаёт read-only backup, поддерживает `.bak` fallback, выявляет `Order`-конфликты с показом старого победителя и пишет политику атомарно;
- в `ProxyControl.App` подключены ресурсы `Strings.resx` (EN) и `Strings.ru.resx` (RU) без захардкоженных строк в ViewModel;
- self-contained portable ZIP собран (`artifacts\ProxyControl-NEXT-PCN010-portable.zip`).

Вердикт: `Pass`.

## Security review

`Required` (затрагивает IPC, services, secrets sanitization и atomic storage).

Проверено:
- Named Pipes ограничены Windows ACL (`LocalSystem`, `BuiltinAdministrators`, текущий пользователь), локальное подключение `"."`;
- размер кадра ограничен `1 MiB` (проверено тестом `IpcClient_Rejects_Message_Exceeding_MaxSize`);
- несовпадение мажорной версии протокола отклоняется с `IpcErrorCode.VersionMismatch` (проверено тестом);
- `SecretSanitizer` маскирует пароли, UUID, ключи REALITY (`pbk`/`sid`), токены, `Authorization`-заголовки и JSON-поля секретов (проверено тестом);
- системные службы, WFP, `hosts`, WinINet, DNS и TUN на основной машине не затрагивались.

Вердикт: `Pass`.
