# 01 — Время действия правил, кнопка LAN и наследование в модалках правил

**Требования:** R03, R04, R05
**Зависит от:** —
**Зона:** `src/ProxyControl.Contracts/` · `src/ProxyControl.Domain/` · `ProxyControl/Models/` · `ProxyControl/Services/UiPolicySynchronizer.cs` · `ProxyControl/ViewModels/FirewallMonitorViewModel.cs` · `ProxyControl/ViewModels/MainViewModel.cs` · `ProxyControl/MainWindow.xaml` · `ProxyControl/Resources/` · `Directory.Build.props`
**Волна:** 1
**Ревью:** нет
**Модель:** сильная

## Критерии приёмки
- [ ] Добавлен `RuleExpirationMode` (`Permanent`, `UntilAppRestart`, `UntilSystemReboot`, `For5Minutes`, `For30Minutes`, `For1Hour`, `For4Hours`, `For9Hours`, `For24Hours`) и поля `ExpirationMode` / `ExpiresAtUtc` в `PolicyRule`, `SavedFirewallRule`, `TrafficRule`, `FirewallRuleEntryDto`
- [ ] В `RuleModal` и `MonitorPresetModalOverlay` добавлен `ComboBox` выбора времени действия
- [ ] В `MainViewModel` при старте очищаются правила с `UntilAppRestart` и истёкшим `ExpiresAtUtc`
- [ ] В `RuleModal` и `MonitorPresetModalOverlay` рядом с `*` добавлена кнопка `LAN` (быстрый выбор `LanOnly` без обхода остальных правил)
- [ ] `InheritToChildren` добавлен в `ActiveRuleItem` и `MonitorPresetRuleRequest`, чекбокс добавлен в `MonitorPresetModalOverlay`, корректно загружается при редактировании
- [ ] `BuildNumber` увеличен на `+1`
- [ ] `dotnet build ProxyControl/ProxyControl.csproj -c Release --no-restore -m:1 --disable-build-servers` успешен
