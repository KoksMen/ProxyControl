# Provenance и лицензирование

## Baseline репозитории

См. `docs/UPSTREAM.md`. Ни один production-файл не переносится без ссылки на зафиксированный SHA и записи в реестре ниже.

| Репозиторий | Зафиксированный SHA | Фактическая лицензия в checkout | Замечания |
|---|---|---|---|
| `KoksMen/ProxyControl` | `347274650ace81e46be8bf6d069f1f8bb0b020b3` | В `README.md:18` заявлен MIT; файл `LICENSE` в корне baseline **отсутствует** | Владелец подтвердил авторство ProxyControl и согласовал оформление производного репозитория под **GPL-3.0**. |
| `pylorak/TinyWall` | `1d295e7bbaca790a8dfec142bebc46253df7a28f` | **GPL-3.0** (`LICENSE.txt:1-621`, `README.md:80`), `Copyright © 2011 Károly Pados` | Содержит сторонние файлы с иными лицензиями (см. ниже). `README.md:71` требует выбрать для форка название, отличное от «TinyWall». |
| `2dust/v2rayN` | `19d16763ac30fed73aa18338a92a9bc53c773996` | **GPL-3.0-or-later** (`LICENSE:1-674`), `Copyright (C) 2019-Present 2dust` | Встроенный `GlobalHotKeys/LICENSE` — **WTFPL v2** (`Copyright (C) 2004 Sam Hocevar`). |

## Запрещённые / требующие особого внимания файлы upstream

| Upstream repo | Upstream path | Лицензия | Решение для ProxyControl NEXT |
|---|---|---|---|
| `pylorak/TinyWall` | `Microsoft.Samples/Privilege.cs` (`Privilege.cs.LICENSE:12`, Sec 2.2) | Microsoft Shared Source License (MSDN Magazine Sample Code) | **ЗАПРЕЩЕНО К ПЕРЕНОСУ:** лицензия прямо запрещает объединение/распространение с GPL («Identified Software»). Используется только в `FirewallLogWatcher` (auto-learning), который и так out of scope. |
| `pylorak/TinyWall` | `pylorak.Windows/IconTools.cs` | Автор Bradley Smith (2010/2014), без явного заголовка лицензии | Не переносить без отдельной проверки лицензии (в NEXT не требуется). |
| `pylorak/TinyWall` | `Microsoft.Samples/TaskDialog/*` | Public Domain (`LICENSE.txt:1-2`) | Не требуется для WPF UI NEXT. |
| `pylorak/TinyWall` | `TinyWall/DarkModeCS.cs` | MIT (`BlueMystic`, `.NET Foundation`) | Не требуется для WPF UI NEXT (только WinForms). |

## Реестр перенесённого / адаптированного кода

| Upstream repo | SHA | Upstream path | Local path | SPDX/license | Copyright/notice | Локальные изменения | Тикет |
|---|---|---|---|---|---|---|---|
| `2dust/v2rayN` | `19d16763ac30fed73aa18338a92a9bc53c773996` | `v2rayN/ServiceLib/Handler/Fmt/{VmessFmt,VLESSFmt,TrojanFmt,ShadowsocksFmt,BaseFmt}.cs` | `src/ProxyControl.Cores/ShareLinkParser.cs` | GPL-3.0-or-later | Copyright (C) 2019-Present 2dust | Чистая адаптация под единую модель `ProxyProfile`, добавлен `StableSourceKey`, удалены out-of-scope протоколы. | `PCN-030` |
| `2dust/v2rayN` | `19d16763ac30fed73aa18338a92a9bc53c773996` | `v2rayN/ServiceLib/Handler/Builder/NodeValidator.cs` | `src/ProxyControl.Cores/ProfileCoreValidator.cs` | GPL-3.0-or-later | Copyright (C) 2019-Present 2dust | Исправлена валидация шифров Shadowsocks с учётом конкретного ядра (`Xray` vs `sing-box`). | `PCN-030` |
| `2dust/v2rayN` | `19d16763ac30fed73aa18338a92a9bc53c773996` | `v2rayN/ServiceLib/Services/CoreConfig/V2ray/V2rayOutboundService.cs` | `src/ProxyControl.Cores/XrayConfigGenerator.cs` | GPL-3.0-or-later | Copyright (C) 2019-Present 2dust | Упрощённая генерация `ProxyOnly` JSON без TUN (ADR 0001). | `PCN-030` |
| `2dust/v2rayN` | `19d16763ac30fed73aa18338a92a9bc53c773996` | `v2rayN/ServiceLib/Services/CoreConfig/Singbox/SingboxOutboundService.cs` | `src/ProxyControl.Cores/SingBoxConfigGenerator.cs` | GPL-3.0-or-later | Copyright (C) 2019-Present 2dust | Генерация `ProxyOnly` JSON для sing-box (`xudp`, нормализация `vision`, WS early data, REALITY). | `PCN-030` |
| `2dust/v2rayN` | `19d16763ac30fed73aa18338a92a9bc53c773996` | `v2rayN/ServiceLib/Handler/SubscriptionHandler.cs`, `ConfigDbHandler.cs` | `src/ProxyControl.Cores/SubscriptionImporter.cs` | GPL-3.0-or-later | Copyright (C) 2019-Present 2dust | Заменён случайный `IndexId` на стабильный `ProfileId`; добавлена генерация `PolicyConflict` при удалении используемого профиля. | `PCN-040` |
| `pylorak/TinyWall` | `1d295e7bbaca790a8dfec142bebc46253df7a28f` | `pylorak.Windows.WFP/*.cs` | `src/ProxyControl.Firewall.Wfp/*.cs` | GPL-3.0 | Copyright © 2015 Károly Pados | Неизменённая WFP P/Invoke библиотека (`Privilege.cs` и WinForms исключены); в `RealWfpEnforcer.cs` используются новые изолированные GUID `WfpNextIds`. | `PCN-060` |

## Зависимости и ядра

| Компонент | Версия/commit | Источник | Лицензия | Notice/файл | Проверено |
|---|---|---|---|---|---|
| Xray-core | Фиксируется в `PCN-030` | `https://github.com/XTLS/Xray-core` (`CoreInfoManager.cs:150-173`) | MPL-2.0 (требует проверки LICENSE при фиксации релиза) | При фиксации версии в `PCN-030` | Частично (URL в baseline) |
| sing-box | В ProxyControl baseline: `v1.11.4` (`TunService.cs:27-31`, SHA-256 zip `8A681DBD...`, exe `6A96A3EC...`); целевая версия фиксируется в `PCN-030`/`050` | `https://github.com/SagerNet/sing-box` | GPL-3.0-or-later (требует проверки LICENSE целевого релиза) | При фиксации версии | Частично (baseline ProxyControl) |
| wintun | Встроен/управляется `sing-box` (отдельный `wintun.dll` в baseline ProxyControl не хранится) | `https://www.wintun.net/` / `sing-box` | GPL-2.0 / prebuilt signed driver (проверить notice в целевом релизе) | При фиксации `sing-box` | Нет |
| NuGet: ProxyControl baseline | `DnsClient` 1.8.0, `Hardcodet.NotifyIcon.Wpf` 2.0.1, `Microsoft.Data.Sqlite` 8.0.11 (`ProxyControl.csproj:34-36`) | NuGet.org | Apache-2.0 / CPOL-1.02 (проверить `Hardcodet.NotifyIcon.Wpf`) / MIT | Проверить при миграции в `.NET 10` (`PCN-010`) | Частично (список зафиксирован) |
| NuGet: TinyWall baseline | `Nullable` 1.3.0 (build-time), `System.Memory` 4.5.4, `System.Text.Json` 6.0.11 (`TinyWall.csproj:58-63`) | NuGet.org | MIT | Не требуются на `.NET 10`; для `net48` `Firewall.Service` — сохранить notices | Да |
| NuGet: v2rayN `ServiceLib` baseline | `Downloader` 7.1.0, `IPNetwork2` 5.0.1, `ReactiveUI` 28.1.0, `sqlite-net-e` 1.11.285, `SQLite` 3.54.1, `NLog` 6.2.2, `WebDav.Client` 2.9.0, `YamlDotNet` 18.1.0, `QRCoder` 1.9.0, `CliWrap` 3.10.5, `ZXing.Net.Bindings.SkiaSharp` 0.16.22 (`Directory.Packages.props:8-35`) | NuGet.org | Различные OSS-лицензии (брать в NEXT только реально нужные пакеты с проверкой SPDX) | При переносе в `PCN-030`/`040` | Частично (список зафиксирован) |

## Checklist до первого переноса production-кода

- [x] Прочитаны LICENSE всех трёх baseline checkout (`ProxyControl`: отсутствует, README MIT; `TinyWall`: `LICENSE.txt` GPL-3.0 + `Privilege.cs.LICENSE` несовместимый с GPL; `v2rayN`: `LICENSE` GPL-3.0-or-later).
- [x] Подтверждено право владельца на исходный ProxyControl (зафиксировано в `AI_AGENT_GUIDE.md` и `docs/UPSTREAM.md`).
- [x] Подготовлено явное GPL-3.0 оформление производного репозитория (добавлены корневые `LICENSE` GPL-3.0 и `THIRD_PARTY_NOTICES.md`).
- [x] Выявлены copyright и notices TinyWall/v2rayN, а также запрещённый к переносу `Microsoft.Samples/Privilege.cs`.
- [ ] Проверены сторонние компоненты с отдельными лицензиями (в частности `Hardcodet.NotifyIcon.Wpf` и лицензии целевых релизов `Xray`/`sing-box`/`wintun` до `PCN-030`).
- [x] Определён способ сопровождения upstream changes (см. раздел ниже и `docs/UPSTREAM.md`).
- [x] Зафиксировано требование не называть производный firewall-бинарь официальным TinyWall (`ProxyControl.Firewall.Service`).
- [x] Подготовлен реестр provenance для заполнения при каждом переносе начиная с `PCN-010`.

## Обновление upstream

Для каждого обновления SHA приложить:

- старый и новый SHA;
- список изменённых используемых файлов;
- license changes;
- изменения поведения;
- повторные build/test результаты;
- решение владельца.
