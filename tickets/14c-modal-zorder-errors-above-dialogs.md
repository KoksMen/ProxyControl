# 14c: Исправление Z-порядка модальных окон в `MainWindow.xaml` (ошибки всегда поверх диалогов)

**What to build:** Устранить дефект в [`MainWindow.xaml`](file:///d:/Antigravity%20projects/ProxyControl%20NEXT/ProxyControl/ProxyControl/MainWindow.xaml), из-за которого диалоговое окно ошибок и подтверждений (`IsConfirmModalVisible`, вызываемое через `ShowMessage` / `ShowConfirmation`, в том числе при ошибке добавления/обновления подписки в `SaveProxyFromModalAsync`) появляется **под** другими модальными окнами:
- Задать контейнеру `IsConfirmModalVisible` наивысший `Panel.ZIndex` (выше `ProxyModalOverlay` `1000`, `RuleModalOverlay` `999`, `DeleteModalOverlay` `1100`, `UpdateFoundModalOverlay`/`WhatsNewModalOverlay` `1900` и `UpdateModalOverlay` `2000`, например `Panel.ZIndex="3000"`).
- Проверить контейнерное размещение всех модальных оверлеев в `MainWindow.xaml`: убрать некорректные `Grid.RowSpan="2"` внутри 2-колоночного `Grid` (или вынести модальные оверлеи на уровень корневого `Grid` окна и/или добавить `Grid.ColumnSpan="2"`), чтобы модалки и диалоги ошибок всегда перекрывали всю клиентскую область, включая боковую панель прокси и шапку.
- Убедиться, что обработка `Esc` и `Enter` в `MainWindow.OnPreviewKeyDown` корректно приоритетно закрывает/подтверждает `IsConfirmModalVisible`, когда оно открыто поверх `ProxyModalOverlay` или `RuleModalOverlay`.

**Blocked by:** None (can start immediately)

**Status:** ready

- [ ] При ошибке добавления/редактирования подписки внутри `ProxyModalOverlay` (или при ошибке в `RuleModalOverlay`) окно ошибки (`IsConfirmModalVisible`) отображается **поверх** активного модального окна и затемняет его, кнопка `OK` и клавиша `Esc`/`Enter` закрывают только окно ошибки, не закрывая родительскую модалку.
- [ ] Все модальные оверлеи перекрывают обе колонки главного окна (боковую панель и основную рабочую область) без смещения.
- [ ] Сборка и UI-проверка (и/или тест визуального дерева / XAML-инварианта `Panel.ZIndex`) подтверждают, что `ZIndex` диалога ошибок строго больше всех остальных модальных оверлеев.
