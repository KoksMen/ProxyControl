# 02 — Inline-переключатель включения/выключения правил FireWall

**Требования:** R04
**Зависит от:** —
**Зона:** `ProxyControl/ViewModels/FirewallMonitorViewModel.cs` · `ProxyControl/Views/Hub/HubFirewallPanel.xaml` · `ProxyControl/Views/Hub/HubFirewallPanel.xaml.cs` · `tests/ProxyControl.Tests/`
**Волна:** 1
**Ревью:** нет
**Модель:** обычная

## Что должно заработать

В списке активных правил `HubFirewallPanel` каждое правило получает компактный `SmoothToggleSwitch` (галочку-тумблер) для мгновенного включения/выключения без открытия окна редактирования. При ошибке переключения тумблер откатывается и отображается ошибка.

## Из брифа, дословно

> «4) «Правило в FireWall нельзя просто выключить галочкой прямо в списке.» - надо доработать»

## Разделы спецификации

Спецификация §4 (R04).

## Критерии приёмки

- [ ] В `IFirewallMonitorRuleApplier`, `CoordinatorFirewallMonitorRuleApplier` и `FirewallMonitorViewModel` добавлен метод `UpdateRuleEnabledAsync(string ruleId, bool isEnabled, CancellationToken cancellationToken = default)`
- [ ] В строке `ActiveRules` в `HubFirewallPanel.xaml` добавлен компактный `SmoothToggleSwitch`, привязанный к `IsEnabled` и вызывающий `UpdateRuleEnabledAsync`
- [ ] При ошибке `UpdateRuleEnabledAsync` состояние `IsEnabled` в UI откатывается и выводится сообщение об ошибке
- [ ] Добавлен модульный тест в `tests/ProxyControl.Tests/`, проверяющий успешное включение/выключение и откат при ошибке через `IFirewallMonitorRuleApplier`
- [ ] В `Directory.Build.props` увеличен `BuildNumber` на `+1`
