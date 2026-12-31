# 03 — Понятность интерфейса, плашка «Применить», DoH и переводы

**Требования:** R13, R14, R15, R16
**Зависит от:** 02
**Зона:** `ProxyControl/Views/Hub/HubWindow.xaml` · `ProxyControl/Views/Hub/HubRulesPanel.xaml` · `ProxyControl/Views/Hub/HubSettingsPanel.xaml` · `ProxyControl/Views/Hub/HubProxiesPanel.xaml` · `ProxyControl/Views/Hub/HubActivityPanel.xaml` · `ProxyControl/Views/Hub/HubLogsPanel.xaml` · `ProxyControl/Resources/Strings.resx` · `ProxyControl/Resources/Strings.ru.resx` · `ProxyControl/ViewModels/MainViewModel.cs` · `Directory.Build.props`
**Волна:** 3
**Ревью:** нет
**Модель:** обычная

## Что должно заработать

1. **R13 (Почему нет интернета при выключенном прокси):** На главном экране `HubWindow.xaml`, когда прокси выключен, а FireWall активен в строгом режиме (`Normal` / `BlockAll`), отображается понятное пояснение («Доступ в сеть ограничен правилами FireWall…») и быстрый переход к смене режима FireWall.
2. **R14 (Плашка «Применить» и кнопка «Сохранить»):** В `HubRulesPanel` и `HubSettingsPanel` при `HasPendingRestart == true` показывается заметная полоса с кнопкой «Применить изменения». Кнопка «Сохранить» из блока «Ядро и сеть» перенесена в свой блок «DNS и защита», чтобы не вводить в заблуждение.
3. **R15 (DoH Авто / Вручную):** В `HubSettingsPanel` рядом с полем «Адрес DoH» добавлен понятный переключатель «Автоматически / Вручную». В автоматическом режиме поле заблокировано с подсказкой; в ручном режиме ввод не сбрасывается молча.
4. **R16 (Пустые состояния, переводы и прогресс):** Добавлены понятные заглушки в пустых списках (`HubProxiesPanel`, `HubRulesPanel`, `HubActivityPanel`, `HubLogsPanel`). Переведены на русский (и синхронизированы в `Strings.resx` / `Strings.ru.resx`) статусы DNS (`Unknown/Checking/Online/Offline`), фильтры логов (`All/Proxy/Direct/Blocked/Outbound/Inbound`), периоды активности (`LiveSession/Today/Yesterday/CustomRange`). Полоса прогресса в `HubProxiesPanel` привязана также к `IsCheckingAllProxies`.

## Из брифа, дословно

> «UI #1: «Я выключил прокси, почему нет интернета?!»»
> «UI #2: Спрятанная кнопка «Применить» и обманчивая кнопка «Сохранить»»
> «UI #6: Поле «Адрес DoH» молча стирает то, что ты ввёл»
> «UI #7: Пустые экраны и английские слова в русском интерфейсе»

## Разделы спецификации

Истории 11–14.

## Критерии приёмки

- [ ] На главном экране показано понятное пояснение при выключенном прокси и строгом FireWall
- [ ] Полоса «Применить изменения» отображается в `HubRulesPanel` и `HubSettingsPanel` при `HasPendingRestart`
- [ ] Кнопка «Сохранить» находится в блоке «DNS и защита»
- [ ] Для DoH есть переключатель «Автоматически / Вручную», ручной адрес сохраняется
- [ ] Пустые списки показывают понятные заглушки; английские статусы/фильтры переведены через `Strings.*.resx`
- [ ] Полоса загрузки в «Узлах прокси» работает при проверке всех узлов
- [ ] `BuildNumber` в `Directory.Build.props` увеличен на `+1`
- [ ] Сборка Release проходит без ошибок
