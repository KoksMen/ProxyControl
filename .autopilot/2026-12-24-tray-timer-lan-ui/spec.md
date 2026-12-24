# Спецификация: трей FireWall/Proxy, время действия правил, LAN/дочерние в FireWall и редизайн «Фаервол и Hosts»

## Задача
1. В трее вместо раскрывающегося меню FireWall видна просто надпись; нет переключения режима прокси (`Mixed`/`SystemProxy`/`Tun`).
2. Для правил нет настройки времени действия как в TinyWall (постоянное, до перезапуска ПО, до перезагрузки ПК, на 5м/30м/1ч/4ч/9ч/24ч).
3. В модалках правил FireWall нет удобной кнопки «Разрешить локальные адреса (LAN)» без обхода других правил через прокси/sing-box.
4. Чекбокс «Для дочерних процессов» (`InheritToChildren`) отсутствует в модалке пресета `MonitorPresetModalOverlay` и не загружается при редактировании `ActiveRuleItem`.
5. Раздел настроек «Фаервол и Hosts» перегружен, выглядит неаккуратно и неудобен по UX.

## Истории
| # | Метка | История | Приёмка |
|---|---|---|---|
| 1 | R01 | Подменю FireWall в трее реально раскрывается и содержит: «Показать соединения», выбор режима FireWall (`Normal`/`Minimal`/`AllowOutgoing`/`BlockAll`/`Disabled`), «Разрешить локальный трафик» | `MenuItem.Template` с `<Popup>` и `IsItemsHost="True"` на `Tray_FirewallMenu`; все пункты кликабельны |
| 2 | R02 | В трее можно выбрать режим списка (`WhiteList`/`BlackList`) и режим прокси (`SystemProxy`/`Tun`/`Mixed`) | команды `TraySetSystemProxyModeCommand`, `TraySetTunModeCommand`, `TraySetMixedModeCommand` + отметка активного режима |
| 3 | R03 | Для правил можно выбрать время действия (`Permanent`, `UntilAppRestart`, `UntilSystemReboot`, `For5Minutes`, `For30Minutes`, `For1Hour`, `For4Hours`, `For9Hours`, `For24Hours`) | сохраняется в моделях, отображается в `RuleModal` и `MonitorPresetModalOverlay`, истёкшие правила очищаются |
| 4 | R04 | В `RuleModal` и `MonitorPresetModalOverlay` есть кнопка быстрого включения локальных адресов (`LAN`) без обхода других правил | `SetModalLanOnlyCommand` / `SetPresetLanOnlyCommand` выставляет `LanOnly` |
| 5 | R05 | Чекбокс «Для дочерних процессов» (`InheritToChildren`) доступен в `RuleModal` и `MonitorPresetModalOverlay` и корректно загружается при редактировании | `ActiveRuleItem.InheritToChildren`, `MonitorPresetRuleRequest.InheritToChildren`, чекбокс в обеих модалках |
| 6 | R06 | Раздел настроек «Фаервол и Hosts» разделён на 2 аккуратные карточки (`FireWall (WFP)` и `Hosts`) с чистой сеткой и иерархией кнопок | ровные отступы, статус не сжимается, кнопки сгруппированы логично |

## Вне рамок
Нет.
