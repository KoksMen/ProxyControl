# 10e: Безопасность секретов, Unpin подписок, Profile-Title и парсер Xray JSON / HTTP / SOCKS

**What to build:** Закрыть утечки секретов и URL подписок в логах и UI, защитить `SubscriptionFetcher` от небезопасных редиректов, довести до конца сценарий `Unpin` → `Conflict (Block)` в UI, реализовать чтение заголовка `Profile-Title`, официально вынести `happ://crypt5/...` в `Out of Scope` в `docs/spec.md`, и расширить автоопределение протоколов (`http`/`socks` ссылки и стандартный Xray JSON).

**Blocked by:** `10a` (для проверки `!profile.IsPinned` в `PolicyEvaluator`).

**Parallelizable with:** `10b`, `10c`, `10f` (правки в `MainViewModel.cs` координировать с `10d`).

**Audit findings covered:** `S-01` (UI/синхронизация), `S-02`, `S-03`, `S-04`, `S-05`, `S-06`.

**Status:** ready-for-agent

## Согласованные требования

1. **Централизованное маскирование логов (`S-02`):**
   - `ProxyControl/Services/AppLoggerService.cs:83-110`: прогонять `message` через `SecretSanitizer.Sanitize(message)` внутри `AppLoggerService.Log(...)` до записи в `LogEntries` и на диск.
2. **Усиление `SecretSanitizer` для кастомных путей `3x-ui`, UUID и JSON (`S-03`):**
   - `src/ProxyControl.Diagnostics/SecretSanitizer.cs:29-47`:
     - добавить метод `MaskSubscriptionUrl(string url)` (формат `scheme://host/***REDACTED***` для любых путей, включая нестандартные пути `3x-ui`) и использовать его в `SubscriptionsViewModel.MaskedUrl` (`SubscriptionsViewModel.cs:128`);
     - добавить regex для голых RFC-4122 UUID;
     - расширить `SensitiveJsonFieldRegex` (`"id"`, `"spiderX"`, `"spider_x"`, `"url"`, `"pbk"`, `"sid"`, `"spx"`) и `KeyValueSecretRegex` (`uuid`, `publicKey`, `privateKey`, `shortId`, `spx`, `spiderX`).
3. **Защита от небезопасных редиректов в `SubscriptionFetcher` (`S-04`):**
   - `src/ProxyControl.Cores/SubscriptionFetcher.cs:34-43`: выставить `AllowAutoRedirect = false` и обрабатывать до 3–5 редиректов вручную с запретом downgrade `https -> http`, не-`http(s)` схем и редиректов на loopback/link-local адреса (`127.0.0.0/8`, `::1`, `169.254.0.0/16`, `fe80::/10`); очищать чувствительные заголовки при смене origin.
4. **Синхронизация `Unpin` → `Conflict (Block)` в UI (`S-01`):**
   - `ProxyControl/ViewModels/SubscriptionsViewModel.cs:359-366, 436-472`: в `TogglePinServerAsync` применять реальный `PolicyStateEnvelopeDto`, возвращённый `SaveDraftAsync`, вызывать `NotifyIfConflicts` и учитывать `draft.Rules` и `DefaultProxyProfileId` (не только `Apps`/`Groups`).
   - `ProxyControl/ViewModels/MainViewModel.cs:2949-2961`: после `TogglePinServerAsync` синхронизировать затронутые UI-правила и обновлять `FastRuleIndex`.
5. **Полное автоопределение протоколов и Xray JSON (`S-05`):**
   - `src/ProxyControl.Cores/ShareLinkParser.cs:34-54`: поддержать ссылки `http://`, `https://`, `socks://`, `socks5://` в подписках.
   - `src/ProxyControl.Cores/SubscriptionImporter.cs:122-136, 192-280`: поддержать как JSON-массив, так и одиночный объект `{ "outbounds": [...] }`, а также стандартные вложенные Xray/3x-ui схемы `settings.vnext[].{address,port,users[]}` и `settings.servers[].{address,port,password,method}` (плюс `http`/`socks` outbounds).
6. **`Profile-Title`, `happ://crypt5` в `Out of Scope` и мелкие баги UI (`S-06`):**
   - `src/ProxyControl.Cores/SubscriptionFetcher.cs:43-70`: извлекать заголовок ответа `Profile-Title` (поддержав `base64:` префикс, используемый в `3x-ui`/Happ) и использовать его как название подписки по умолчанию, если пользователь не задал имя вручную.
   - `docs/spec.md:36-38, 129-138`: официально перенести `happ://crypt5/...` в раздел `Out of Scope` v1 (оставив понятную ошибку валидации при вставке в `SubscriptionsViewModel.AddSubscriptionAsync`).
   - `SubscriptionsViewModel.cs:374-399`: добавить валидацию URL (`http://`/`https://`) в `UpdateSubscriptionAsync`.
   - `ProxyControl/ViewModels/MainViewModel.cs:5289-5297`: возвращать `Task<bool>` из `RefreshSubscriptionAsync`, показывать `"Error"` при сбое и брать `Servers.Count` из обновлённой группы в `SubscriptionsVm.Subscriptions`.

## Затрагиваемые файлы
- `src/ProxyControl.Diagnostics/SecretSanitizer.cs`
- `src/ProxyControl.Cores/SubscriptionFetcher.cs`, `ShareLinkParser.cs`, `SubscriptionImporter.cs`
- `ProxyControl/Services/AppLoggerService.cs`
- `ProxyControl/ViewModels/SubscriptionsViewModel.cs`, `MainViewModel.cs`
- `docs/spec.md`
- `tests/ProxyControl.Tests/SubscriptionsViewModelTests.cs`, `SubscriptionImporterTests.cs`, `UpdaterAndSubscriptionUrlTests.cs`, `ShareLinkAndCoreConfigTests.cs`

## Критерии приёмки
- [ ] Тесты подтверждают: `AppLoggerService` маскирует секреты; `SecretSanitizer.MaskSubscriptionUrl` скрывает кастомные пути `3x-ui`; UUID и поля REALITY маскируются; `SubscriptionFetcher` блокирует downgrade `https -> http` и редирект на `127.0.0.1`; `Profile-Title` извлекается; парсер понимает `http`/`socks5` и Xray `vnext[]`/`servers[]`; `Unpin` переводит `PolicyRule` в `Conflict (Block)` с уведомлением.
- [ ] `dotnet build ProxyControl.Next.sln -c Release` и все тесты подписок/диагностики проходят без ошибок.
