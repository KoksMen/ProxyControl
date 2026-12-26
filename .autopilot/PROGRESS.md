<!-- autopilot:progress -->
# ProxyControl NEXT — что осталось

Последняя сборка: `.autopilot/2026-12-27-smooth-ui-redesign/` — редизайн всего интерфейса в стиле Smooth UI (ветка `feat/smooth-ui-redesign`, версия `4.0.0.55`): темы Dark/Light, `ThemeService` (DWM Acrylic/Mica + Solid fallback + `ui-theme.json`), `SmoothMotionHelper` (анимации 60 fps + Reduced Motion), плавающие островки `40px`, центральная пилюля навигации `46px` со скользящим индикатором, тонкий pill-скроллбар `7px` с `Page`-прокруткой, переработаны `MainWindow` (9 модалок `Glass::over`, карточка «Внешний вид», `BlurEffect` орбов, `ContextMenu`), `FirewallMonitorView`, `RulesNextView`, `ProcessPickerWindow`, `StatusToast` и `UpdateToast`. Release-сборка чистая, 52/52 UI/регрессионных тестов зелёные.

## Договорились — не пересматривать

- Для правил Firewall без хэша при первом запуске автоматически запоминать текущий SHA-256 (прошлый прогон).
- Рядом с невалидным правилом Firewall должна быть кнопка «Принять новый хэш» (прошлый прогон).
- В `WhiteList` разблокированное в Firewall приложение ходит напрямую (`Direct`); в `BlackList` — через выбранный прокси; если в `BlackList` прокси не выбран — блокируется и правило помечается как проблемное (прошлый прогон).
- `ExternalIpv6Block`, `PCN Raw Socket Block`, `PCN loopback-core-block` не трогать.
- В режиме `Normal` + `ProxyOnly` показывать бейдж `Только через локальный прокси` без изменения WFP.

## Не доделано

- Из прошлой сборки (`2026-12-25-audit-remediation`, не бралось в этот прогон):
  - `R07` — `FirewallPlanBuilder.cs`: проверка пути/хэша вместо имени файла.
  - `R12` — `SingBoxConfigGenerator` / `XrayConfigGenerator` (`detour: "direct"` / `https+local://` для `ActiveEngine` DoH).
  - `R14` — `NamedPipeIpcServer.CreateDefaultPipe` без `PipeSecurity`.
  - `R16` — `FirewallServiceInstaller.cs`: проверка ACL/Authenticode и отказ от парсинга `sc.exe`.
  - `R17` — `ExecutableHashHelper.cs`: ключ кэша с `LastWriteTimeUtc`.

## Известные баги

- `SmoothUiThemeTests.cs:286-309` — в обычном режиме тест `SmoothValueAnimator` не проверяет фактическое схождение и авто-отписку (только `IsRunning` и `Stop()`).
- `ProcessPickerWindow.xaml.cs:45-48` — `OnThemeChanged` вызывает `ApplyDwmAttributes` без проверки `Dispatcher.CheckAccess()` (безопасно при вызове с UI-потока).
- Живой визуальный прогон DWM Acrylic/Mica, контраста Dark/Light и DPI 100–150% на Windows 11 не выполнялся автоматически (требуется ручная проверка).
- Из прошлой сборки: `FirewallRuleEngine.cs:429`, `TrafficMonitorService.cs:157`, `DnsProxyService.cs:1708`, `dotnet test` с loopback/NamedPipe ACL требует запуска вне sandbox с правами администратора.

## Правки без автопилота

<!-- дата — что — почему; пишет обычная сессия, следующая сборка разбирает -->
