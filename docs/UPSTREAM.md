# Зафиксированные upstream-версии

Эти SHA получены через GitHub API при сборке стартового комплекта. Они являются обязательной baseline-версией, а не указанием следовать текущему `master`.

| Проект | Репозиторий | Зафиксированный commit |
|---|---|---|
| ProxyControl | https://github.com/KoksMen/ProxyControl | `347274650ace81e46be8bf6d069f1f8bb0b020b3` |
| TinyWall | https://github.com/pylorak/TinyWall | `1d295e7bbaca790a8dfec142bebc46253df7a28f` |
| v2rayN | https://github.com/2dust/v2rayN | `19d16763ac30fed73aa18338a92a9bc53c773996` |

## ProxyControl как корневой репозиторий

До создания новых веток проверь:

```bash
git rev-parse HEAD
git status --short
```

Baseline HEAD должен соответствовать:

```text
347274650ace81e46be8bf6d069f1f8bb0b020b3
```

Если репозиторий уже содержит другие изменения, не выполняй reset, clean или checkout поверх них. Сообщи владельцу.

## TinyWall и v2rayN для исследования

Исходники размещаются в игнорируемой папке `.upstream` внутри рабочего репозитория. Перед клонированием добавь `.upstream/` к существующему `.gitignore`, сохранив его текущее содержимое.

```bash
mkdir -p .upstream

git clone https://github.com/pylorak/TinyWall.git .upstream/TinyWall
git -C .upstream/TinyWall checkout 1d295e7bbaca790a8dfec142bebc46253df7a28f

git clone https://github.com/2dust/v2rayN.git .upstream/v2rayN
git -C .upstream/v2rayN checkout 19d16763ac30fed73aa18338a92a9bc53c773996
```

Проверка:

```bash
git -C .upstream/TinyWall rev-parse HEAD
git -C .upstream/v2rayN rev-parse HEAD
git -C .upstream/TinyWall status --short
git -C .upstream/v2rayN status --short
```

Если GitHub недоступен, остановись и сообщи. Не заменяй SHA на текущий `master` и не используй случайное зеркало.

## Подтверждённые на момент исследования факты

- ProxyControl: версия 3.5.0, `.NET 8`, WPF/MVVM.
- TinyWall: версия 3.6.1, `.NET Framework 4.8`, Windows Service + WFP.
- v2rayN `ServiceLib`: `.NET 10`; решение содержит `ServiceLib.Tests`.

Эти факты проверяются повторно после checkout. При расхождении зафиксируй файл и строку.

## Лицензии

- TinyWall: GPL-3.0, отдельные компоненты могут иметь собственные notices.
- v2rayN: GPL-3.0.
- ProxyControl: README заявляет MIT, но в baseline корне файл LICENSE не был обнаружен при исследовании. Владелец подтвердил авторство и согласовал оформление объединённой GPL-3.0 версии.

До переноса кода:

1. Открой лицензии в каждом checkout.
2. Заполни `docs/PROVENANCE.md`.
3. Зафиксируй notices зависимостей и ядер.
4. Подготовь GPL-3.0 оформление нового производного репозитория.
5. Не копируй файлы без записи upstream path + SHA + local path.

## Обновление baseline SHA

Обновление SHA не является рутинным `git pull`.

Требуется:

- отдельный тикет;
- список upstream changes;
- влияние на спецификацию и матрицы;
- повторный license/provenance review;
- решение владельца;
- новые baseline build/test результаты.
