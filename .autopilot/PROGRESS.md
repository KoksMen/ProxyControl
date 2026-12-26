<!-- autopilot:progress -->
# ProxyControl NEXT — что осталось

Последняя сборка: `.autopilot/2026-12-27-smooth-ui-rearch/` — **полный архитектурный редизайн с нуля** в стиле `fursonek/smooth` (ветка `feat/smooth-ui-redesign`, версия **`4.0.0.57`**):
- Единый 3-островковый парящий топ-бар (`40px` бренд/статус · **живая центральная пилюля `46px`** с узлом, пингом и скоростью ↓/↑ · `40px` действия/окно) вместо старых 3 этажей шапки.
- Выдвижной **`ProxyFlyoutOverlay`** (`Glass::over`, `Panel.ZIndex="800"`) с подписками, карточками узлов, пингом, спиннером и всеми кнопками управления прокси.
- Плавающий **левый стеклянный док-рейл (`84px`)** со скользящей вертикальной лавандовой капсулой (`Overview`, `Rules`, `Monitor`, `Logs`, `Firewall`, `Settings`).
- Новый стартовый экран **`OverviewPanel` (Control Center)** в Bento-сетке: Hero-статус/трафик, карточки КПП 1 ↔ КПП 2, живой мини-список процессов и сетка `4×2` быстрых действий.
- Категоризированный **Bento `Settings`** с пилюлями-фильтрами (`All`, `Core`, `Dns`, `Security`, `Appearance`, `System`).
- Release-сборка чистая (`0 errors`), `52/52` UI/регрессионных тестов зелёные.

## Договорились — не пересматривать

- Для правил Firewall без хэша при первом запуске автоматически запоминать текущий SHA-256 (прошлый прогон).
- Рядом с невалидным правилом Firewall должна быть кнопка «Принять новый хэш» (прошлый прогон).
- В `WhiteList` разблокированное в Firewall приложение ходит напрямую (`Direct`); в `BlackList` — через выбранный прокси; если в `BlackList` прокси не выбран — блокируется и правило помечается как проблемное (прошлый прогон).
- `ExternalIpv6Block`, `PCN Raw Socket Block`, `PCN loopback-core-block` не трогать.
- В режиме `Normal` + `ProxyOnly` показывать бейдж `Только через локальный прокси` без изменения WFP.

## Не доделано

- Из прошлой сборки (`2026-12-25-audit-remediation`, не бралось): `R07` (`FirewallPlanBuilder.cs`), `R12` (`SingBox/Xray DoH`), `R14` (`CreateDefaultPipe`), `R16` (`FirewallServiceInstaller.cs`), `R17` (`ExecutableHashHelper.cs`).

## Известные баги

- В `OverviewPanel` empty state для `Overview_NoActiveProcesses` не показан, когда список процессов пуст.
- Рекомендуется ручная проверка: drag окна вокруг `60px` 3-островкового топ-бара, высота/скролл `ProxyFlyoutOverlay` на минимальном размере `800×480`, живой рендер DWM Acrylic/Mica и DPI 100–150%.
- Из прошлых сборок: `SmoothUiThemeTests.cs` (проверка схождения `SmoothValueAnimator`), `ProcessPickerWindow.OnThemeChanged` (`Dispatcher.CheckAccess()`), `FirewallRuleEngine.cs:429`, `TrafficMonitorService.cs:157`, `DnsProxyService.cs:1708`.

## Правки без автопилота

<!-- дата — что — почему; пишет обычная сессия, следующая сборка разбирает -->
