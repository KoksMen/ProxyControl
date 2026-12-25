# 02 — Бейджи SHA-256 / WFP / Дочерние / Прокси, кнопка «Проверить хэши» и уведомления

**Требования:** R06, R07, R08, R09, R10, R12
**Зависит от:** 01
**Зона:** `src/ProxyControl.Contracts/` · `src/ProxyControl.Network.Service/PolicyCoordinator.cs` · `ProxyControl/` · `Directory.Build.props`
**Волна:** 2
**Ревью:** нет
**Модель:** сильная

## Что должно заработать

В таблице правил фаервола (`FirewallMonitorView.xaml`) всегда отображается понятный статус-бейдж SHA-256: зелёный `SHA-256 OK` (с полным хэшем в tooltip), красный `Хэш изменён` + кнопка `Принять новый хэш`, янтарный `Файл не найден` (без кнопки `Принять новый хэш`), и дополнительный бейдж `Не применено в WFP` (с причиной из диагностики в tooltip), когда WFP пропустил правило. На родительских правилах с `InheritToChildren = true` виден компактный бейдж `↳ Дочерние`. В режиме `Normal` + `ProxyOnly` на сторонних `Allow *` правилах отображается бейдж `Только через локальный прокси` (без изменения логики WFP). На тулбаре есть кнопка «Проверить хэши», которая сбрасывает кэш `ExecutableHashHelper.ClearCache()`, перепроверяет все App-правила, обновляет бейджи и показывает сводное уведомление. При применении плана `PolicyCoordinator` пробрасывает `fwResult.Diagnostics` в `PolicyStateEnvelopeDto.FirewallDiagnostics`, а UI автоматически уведомляет о пропущенных пользовательских правилах (`ExecutableHashMismatch`, `UserAppRuleSkippedInvalidPath`, `UserRuleDomainOnlySkippedInWfp`).

## Из брифа, дословно

> «Add a compact UI badge (e.g. `↳ Дочерние`) on parent rules with `InheritToChildren = true`.»
> «Always show a clear status badge in `SHA-256 / Статус`: green `SHA-256 OK` (full hash in tooltip), red `Хэш изменён` + button `Принять новый хэш`, amber `Файл не найден`, and warning badge `Не применено в WFP` (diagnostic reason in tooltip).»
> «Add a "Проверить хэши" button on the Firewall rules toolbar that clears/refreshes the hash cache for all App rules, updates row badges, and shows a summary notification (e.g., «Проверено 19 правил: 17 ОК, 2 устарели»).»
> «Emit a toast/notification automatically when a plan apply skips any user rule (`ExecutableHashMismatch` / `UserAppRuleSkippedInvalidPath`).»
> «show an explicit badge `Только через локальный прокси` in the UI table»

## Разделы спецификации

Истории 9–13, 15. Границы §3, §4, §6 из `interfaces.md`.

## Критерии приёмки

- [ ] В `ExecutableHashHelper` добавлен потокобезопасный метод `ClearCache()`
- [ ] В `PolicyStateEnvelopeDto` добавлено опциональное свойство `IReadOnlyList<WfpRuleDiagnostic>? FirewallDiagnostics = null`; `PolicyCoordinator.ApplyPlanAsync` и `ApplyFirewallOnlyAsync` заполняют его из `fwResult.Diagnostics`
- [ ] В колонке `SHA-256 / Статус` всегда виден бейдж: зелёный `SHA-256 OK` (полный хэш в tooltip), красный `Хэш изменён` + кнопка `Принять новый хэш`, янтарный `Файл не найден` (кнопка `Принять новый хэш` скрыта для `MissingFile`), предупреждающий бейдж `Не применено в WFP` рядом (с причиной пропуска в tooltip)
- [ ] На правилах с `InheritToChildren == true` отображается компактный бейдж `↳ Дочерние`
- [ ] В режиме `Normal` + `ProxyOnly` на сторонних `Allow *` правилах (outbound/both, не essential, не `LanOnly`, не `Block`) отображается бейдж `Только через локальный прокси` без изменения WFP
- [ ] На тулбаре активных правил добавлена кнопка «Проверить хэши», вызывающая `ClearCache()`, пересчитывающая хэши всех App-правил, обновляющая строки и показывающая сводку (например, в `LastActionStatus`)
- [ ] При получении пропусков пользовательских правил (`ExecutableHashMismatch`, `UserAppRuleSkippedInvalidPath`, `UserRuleDomainOnlySkippedInWfp`) в `FirewallDiagnostics` UI автоматически показывает уведомление/статус и помечает соответствующие строки
- [ ] `BuildNumber` в `Directory.Build.props` увеличен на `+1` (до `37`)
- [ ] Сборка `ProxyControl.csproj` (`Release`) и `ProxyControl.Firewall.Service.csproj` (`net48`) проходит без ошибок
