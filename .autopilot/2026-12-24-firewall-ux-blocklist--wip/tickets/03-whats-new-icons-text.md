# 03 — Окно «Что нового» и уведомление об обновлении: иконки и отображение текста

**Требования:** R09
**Зависит от:** 02
**Зона:** `ProxyControl/MainWindow.xaml` · `ProxyControl/Views/UpdateToast.xaml` · `ProxyControl/Services/ChangelogService.cs`
**Волна:** 3
**Ревью:** нет
**Модель:** обычная

## Что должно заработать

1. В `WhatsNewModalOverlay`, `UpdateFoundModalOverlay` и `UpdateToast.xaml` для эмодзи-иконок явно задан `FontFamily="Segoe UI Emoji"` (либо надёжные простые символы), чтобы вместо квадратов `□` отображались корректные иконки.
2. В шаблонах элементов changelog (`Title` + бейдж `Tag`) горизонтальный `StackPanel` заменён на `Grid` с колонками `*` и `Auto`, добавлен `TextWrapping="Wrap"` для `Title` и `Description`, чтобы текст и бейджи не обрезались.
3. `ChangelogService.ParseMarkdownChangelog` поддерживает заголовки `##`/`###`, нумерованные списки и очищает markdown-разметку (`**bold**`, `` `code` ``).

## Из брифа, дословно

> «Исправить иконки и отображение текста в том окне которое появляется тогда когда выходит описание того что нового в обновлении»

## Разделы спецификации

История 11; `interfaces.md` §7.

## Критерии приёмки

- [ ] Иконки в `WhatsNewModalOverlay`, `UpdateFoundModalOverlay` и `UpdateToast.xaml` отображаются с `FontFamily="Segoe UI Emoji"` без квадратов `□`
- [ ] Длинный `Title` и бейдж `Tag` в обеих модалках корректно переносятся и не выходят за пределы карточки
- [ ] `ChangelogService.ParseMarkdownChangelog` очищает `**bold**` и `` `code` `` и распознаёт `##`/`###` и нумерованные списки
- [ ] `BuildNumber` в `Directory.Build.props` увеличен на `+1`
- [ ] `dotnet build ProxyControl/ProxyControl.csproj -c Release --no-restore -m:1 --disable-build-servers` успешен
