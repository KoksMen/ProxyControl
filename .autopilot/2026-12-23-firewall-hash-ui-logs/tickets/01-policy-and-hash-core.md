# 01 — Маршрутизация по списку (WhiteList/BlackList) и проверка SHA-256 в ядре Firewall

**Требования:** R01, G02, R02, R03
**Зависит от:** —
**Зона:** `src/ProxyControl.Contracts/` · `src/ProxyControl.Domain/` · `src/ProxyControl.Policy/` · `src/ProxyControl.Cores/` · `src/ProxyControl.Network.Service/` · `src/ProxyControl.Firewall.Service/` · `ProxyControl/Models/SaveData.cs` · `ProxyControl/Services/UiPolicySynchronizer.cs` · `ProxyControl/Services/TcpProxyService.cs` · `tests/ProxyControl.Tests/`
**Волна:** 1
**Ревью:** да — фундамент
**Модель:** сильная

## Что должно заработать

1. Разблокированное в Firewall (КПП 1) приложение работает строго по выбранному списку (КПП 2):
   - в `WhiteList` без явного Proxy-правила — всегда выходит напрямую (`Direct`), даже если ни один прокси-профиль не включён/не запущен;
   - в `BlackList` явные правила (`Direct`, `Block`, `Proxy(profileId)` на включённый профиль) выполняются по своему правилу;
   - в `BlackList` с выбранным включённым `DefaultProxyProfileId` — идёт через него;
   - в `BlackList` без выбранного/включённого `DefaultProxyProfileId` — блокируется (`MissingOrDisabledProxyProfile`); `UiPolicySynchronizer` не подменяет `AllowOutgoing` жёстким `GlobalDefaultRoute = Block`.
2. Общий `ExecutableHashHelper` (`ProxyControl.Contracts`, совместим с `net48` и `net8.0`) с безопасным вычислением SHA-256 и кэшем по `(path, length, lastWriteTimeUtcTicks)`.
3. Новые необязательные поля `ExpectedFileHashSha256` добавлены в `SavedFirewallRule`, `PolicyRule`, `FirewallRuleEntryDto` (обратная совместимость JSON/IPC).
4. `FirewallEvaluator` (КПП 1) возвращает явный `Block` (`ReasonCode = "ExecutableHashMismatch"`) и `WfpFilterPlanCompiler` не выпускает `Allow`-фильтр, если `ExpectedFileHashSha256` задан и не совпадает с файлом (или файл недоступен). Правила `Block` не подавляются.

## Из брифа, дословно

> «исправил проблем с тем, что даже если я разблокировал какое либо приложения в правилах firewall, то там интернет не работает, пока не будет выключен режим прокси (но проблема в том что я не обязательно должен хотетть его включать)»
> «приложения проверялись по хэшу (по крайней мере в firewall)»
> «если хэш не совпадал, то интернет не разрешался»
> «Оно должно работать, чтобы работало по выбранному списку. Если включен блэклист, но прокси там никакой, например, не выбрано, оно должно работать по правилу конкретного списка. Если в вайтлист добавлено, если выбран вайтлист, то пускай ходит в direct. Если включен блэклист, то ходит на то прокси, на котором оно включен блэклист. Если в блэклисте нет никакого прокси, тогда пускай блокируется, и в целом тогда помечай как-то, возможно, что правило проблемное.»

## Разделы спецификации

Истории 1–5, Решения §1–§2, `interfaces.md` §1–§4.

## Критерии приёмки

- [ ] В `WhiteList` без включённых прокси-профилей приложение с `Allow` в Firewall получает `Direct` (в `PolicyEvaluator` и `TcpProxyService`), а `CoreProcessManager`/`PolicyCoordinator` не падают из-за 0 профилей
- [ ] В `BlackList` с включённым `DefaultProxyProfileId` приложение без явного правила идёт в этот прокси; явные `Direct`/`Block`/`Proxy(profileId)` соблюдаются
- [ ] В `BlackList` без валидного `DefaultProxyProfileId` приложение без явного правила получает `Block` (`MissingOrDisabledProxyProfile`), а `AllowOutgoing` не перекрывается жёстким `GlobalDefaultRoute = Block` из `UiPolicySynchronizer`
- [ ] `ExecutableHashHelper.ComputeSha256Safe` и `VerifyFileHash` работают для обычных, отсутствующих и изменённых файлов с кэшированием по метаданным
- [ ] При несовпадении или отсутствии файла для `Allow`-правила с `ExpectedFileHashSha256` `FirewallEvaluator` возвращает `Block` (`ExecutableHashMismatch`), а `WfpFilterPlanCompiler` не выпускает `Allow`-фильтр; `Block`-правила сохраняются
- [ ] Увеличен `BuildNumber` в `Directory.Build.props` на `+1`, тесты проходят
