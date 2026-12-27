# 05 — Полная RU/EN локализация Views/Hub/*

**Требования:** R01
**Зависит от:** 01, 02, 03, 04
**Зона:** `ProxyControl/Resources/Strings.resx` · `ProxyControl/Resources/Strings.ru.resx` · `ProxyControl/Views/Hub/`
**Волна:** 3
**Ревью:** нет
**Модель:** обычная

## Что должно заработать

При переключении языка `Русский | English` в Настройках все видимые тексты в `HubWindow` и всех 6 панелях (`HubProxiesPanel`, `HubRulesPanel`, `HubActivityPanel`, `HubLogsPanel`, `HubFirewallPanel`, `HubSettingsPanel`), включая модалки, контекстные меню, подсказки и динамические статусы из code-behind, мгновенно переводятся без перезапуска.

## Из брифа, дословно

> «1) «Язык не переключается. В настройках есть Русский / English, но тексты в Hub* зашиты на русском — при смене языка почти ничего не меняется.» - исправь»

## Разделы спецификации

Спецификация §1 (R01).

## Критерии приёмки

- [ ] Все захардкоженные русские строки в `ProxyControl/Views/Hub/*.xaml` заменены на `{DynamicResource Hub_*}` (или существующие ключи из `Strings*.resx`)
- [ ] Динамические строки в `ProxyControl/Views/Hub/*.xaml.cs` (включая `GlassTileStatusText`, `MotionTileStatusText`, `HubFirewallModeTextConverter`, `ApplyPendingRestartButton`) читают локализованные ресурсы и обновляются при `App.LocalizationReloaded`
- [ ] Все добавленные ключи присутствуют и в `Strings.resx` (EN), и в `Strings.ru.resx` (RU) с полным паритетом
- [ ] `LocalizationParityTests` проходит успешно (0 ошибок)
- [ ] В `Directory.Build.props` увеличен `BuildNumber` на `+1`
