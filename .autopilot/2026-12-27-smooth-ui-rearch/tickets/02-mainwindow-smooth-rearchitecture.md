# 02 — Новая архитектура MainWindow: 3-островковый топ-бар, левый док-рейл, Quick Proxy Flyout, Overview и Bento Settings

**Требования:** R01, R02, R03, R04, R05i, R06i
**Зависит от:** 01
**Зона:** `ProxyControl/MainWindow.xaml` · `ProxyControl/MainWindow.xaml.cs` · `Directory.Build.props`
**Волна:** 2
**Ревью:** нет
**Модель:** сильная

## Что должно заработать

Когда пользователь открывает приложение, оно выглядит и ощущается как **полностью новое ПО в стиле `fursonek/smooth`**, сохраняя **100% прежнего функционала**:
1. **Единый парящий топ-бар (Row 0, ~60px с зазорами 10px)** вместо старых 3 этажей (старый 40px TitleBar + огромный 110px Proxy Header + отдельная строка вкладок):
   - **Левый островок (`40px`, `CornerRadius="20"`):** бренд-глиф, `ProxyControl`, версия (`tabular-nums`), две честные индикаторные точки (КПП 1 FireWall / КПП 2 Proxy).
   - **Центральная живая пилюля (`46px`, `CornerRadius="23"`, выше соседей!):** статус-точка, название активного узла, пинг (`ms`), живая скорость ↓/↑ (`tabular-nums`), шеврон. Клик открывает/закрывает **Quick Proxy Flyout**.
   - **Правый островок (`40px`, `CornerRadius="20"`):** Apply/Restart (янтарный при `PendingRestart`), Test Proxies, Pin, быстрый Dark/Light, Tray/Min/Max/Close.
2. **Плавающий левый стеклянный док-рейл (Row 1, Col 0, `84px`, `CornerRadius="22"`, зазоры `10px–12px`):**
   - **Вертикально скользящая лавандовая капсула** (`NavRailActiveIndicator`, `TranslateTransform.Y`, `260ms CubicEase(EaseOut)`).
   - Пункты: `Overview` (новый Smooth Control Center), `Rules`, `Monitor`, `Logs`, `Firewall`, `Settings`.
   - Внизу рейла: быстрые иконки `Glass/Solid` и `Dark/Light`.
3. **Выдвижной Quick Proxy & Subscriptions Flyout (`ProxyFlyoutOverlay`, `Glass::over`, `Panel.ZIndex="800"`):**
   - **Весь** прежний Proxy Header (вкладки подписок, карточки прокси, пинг, спиннер теста, пин, развёрнутый вид, добавить/править/удалить прокси) переезжает сюда!
   - Плавно выезжает под центральной `46px` пилюлей (`AnimateFadeSlideIn`). Закрывается кликом по backdrop, повторным кликом по пилюле, кнопкой `×` или `Esc`.
4. **Новый экран `Overview` (Smooth Bento Control Center):**
   - **Hero-островок:** статус службы, активный узел, крупный `tabular-nums` трафик ↓/↑, быстрые CTA (`Apply/Restart`, `Test Proxies`, `Open Proxy Deck`).
   - **Карточки двух КПП (КПП 1 FireWall ↔ КПП 2 Proxy):** честный статус, быстрый переход в `Firewall` / `Rules` / `Simulator`.
   - **Живой мини-список процессов** (подключённый к реальному списку процессов трафика `MainViewModel`, клик → переход в `Monitor`).
   - **Сетка быстрых действий `4×2` (`SmoothBentoTileBtn`)** в духе Smooth Quick Settings: Proxy Service, Firewall, DNS, Simulator, Dark/Light, Glass/Solid, Reduced Motion, Settings.
5. **Re-architected `Settings` (Bento Hub с пилюлями категорий):**
   - Сверху плавающая полоса категорий (`Все` / `Сеть и ядро` / `DNS и защита` / `Firewall и Hosts` / `Внешний вид` / `Система`), фильтрующая/фокусирующая существующие карточки настроек с плавным fade+slide.
6. **Полное сохранение контрактов тестов и функциональности:**
   - `WindowRootBorder` → единственный `Grid` (`2` `RowDefinition`, `0` `ColumnDefinition`).
   - Все 9 модальных оверлеев — прямые потомки `rootGrid`, `Grid.RowSpan="2"`, `WindowChrome.IsHitTestVisibleInChrome="True"`, строгий `Panel.ZIndex` (999..3000, `ConfirmModalOverlay` максимальный), `ExitPromptModalOverlay` содержит `SurfaceMediumBrush`, `AccentBtn`, `DangerBtn`.
   - `TabItem Tag="Rules"` сохраняет 5 карточек `WrapPanel` (`ActualHeight == 68`, margins `0,0,8,6`/`0,0,0,6`, Card 0 & 1 с `#1B1F29` пилюлями на 2 и 3 `RadioButton`).
   - Все `TabControl` с `helpers:TabContentCache.IsCached="True"`; `OpenRuleModalCommand` и `SavePresetCommand` в `WrapPanel`.
   - `Directory.Build.props`: `BuildNumber` увеличен с `56` на `57`.

## Критерии приёмки

- [ ] Топ-бар состоит из 3 плавающих островков (`40px` / **`46px` центральная пилюля** / `40px`), старого 110px Proxy Header над контентом больше нет
- [ ] Весь функционал Proxy Header доступен внутри `ProxyFlyoutOverlay` по клику на центральную пилюлю
- [ ] Левый плавающий стеклянный док-рейл (`84px`) переключает `Overview`, `Rules`, `Monitor`, `Logs`, `Firewall`, `Settings` с вертикально скользящим индикатором
- [ ] Экран `Overview` работает с живыми данными (статус, узел, скорость, КПП 1/2, топ процессов, `4×2` плитки быстрых действий)
- [ ] `Settings` имеет категорийные пилюли-фильтры (`All`, `Core`, `Dns`, `Security`, `Appearance`, `System`)
- [ ] Release-сборка 0 ошибок; все 52+ UI/регрессионных тестов зелёные; `BuildNumber` = `57`
