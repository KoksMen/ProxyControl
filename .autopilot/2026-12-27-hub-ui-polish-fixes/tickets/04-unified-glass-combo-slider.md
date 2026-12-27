# 04 — Единый стеклянный вид ComboBox и Slider

**Требования:** R06
**Зависит от:** 01, 02
**Зона:** `ProxyControl/Themes/DarkTheme.xaml` · `ProxyControl/Themes/LightTheme.xaml` · `ProxyControl/Views/Hub/HubWindow.xaml` · `ProxyControl/Views/Hub/HubSettingsPanel.xaml` · `ProxyControl/Views/Hub/HubFirewallPanel.xaml` · `ProxyControl/Views/Hub/HubRulesPanel.xaml`
**Волна:** 2
**Ревью:** нет
**Модель:** обычная

## Что должно заработать

Все `ComboBox` и `Slider` в `HubWindow`, `HubSettingsPanel`, `HubFirewallPanel` и `HubRulesPanel` выглядят в едином воздушном стеклянном стиле Smooth (скруглённая полупрозрачная капсула, тонкий rim, hover/active подсветка, стеклянный popup без системных прямоугольных рамок).

## Из брифа, дословно

> «6) «Единый вид списков и ползунков. В HubWindow и Настройках кое-где остались обычные системные ComboBox и Slider вместо «стеклянных».» - исправь»

## Разделы спецификации

Спецификация §6 (R06).

## Критерии приёмки

- [ ] В `Themes/DarkTheme.xaml` и `Themes/LightTheme.xaml` глобальные стили `ComboBox`, `ComboBoxItem` и `Slider` оформлены в едином Smooth Glass pill стиле (с соблюдением `CornerRadius = Height / 2`, не `999`)
- [ ] Все `ComboBox` и `Slider` в `HubWindow.xaml` (включая строку FireWall и модалки) и `HubSettingsPanel.xaml` (`GlassOpacitySlider`, `SelectedDnsProvider` и остальные) используют единый стеклянный стиль
- [ ] Локальные стили в `HubFirewallPanel.xaml` и `HubRulesPanel.xaml` выровнены с глобальным стилем (при сохранении компактных высот `26/28/34`)
- [ ] В `Directory.Build.props` увеличен `BuildNumber` на `+1`
