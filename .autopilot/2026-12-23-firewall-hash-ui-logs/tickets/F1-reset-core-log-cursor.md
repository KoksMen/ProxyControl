# F1 — Сброс курсора логов ядра при перезапуске Network.Service / CoreProcessManager

**Требования:** R06
**Зависит от:** —
**Зона:** `ProxyControl/ViewModels/MainViewModel.cs` · `src/ProxyControl.Cores/CoreProcessManager.cs` · `src/ProxyControl.Contracts/RealOperationsDtos.cs` · `tests/ProxyControl.Tests/`
**Волна:** 4
**Ревью:** да — ремонт ветки
**Модель:** сильная

## Что должно заработать

После перезапуска `Network.Service` или `CoreProcessManager` (когда `_nextConnectionLogSequence` сбрасывается к `0`) клиент `MainViewModel` не должен терять новые логи соединений из-за устаревшего `_lastCoreLogSequence`.

## Из брифа, дословно

> «исправить что кучи запросов и обращений к интернету просто нету в логах»

## Разделы спецификации

История 9, Решение §4, `interfaces.md` §5.

## Критерии приёмки

- [ ] `_lastCoreLogSequence` корректно сбрасывается при перезапуске сервиса/ядра (например, через идентификатор экземпляра/сессии или при обнаружении отката курсора / сброса при старте/остановке сервиса), и новые логи после перезапуска попадают в `ConnectionLogs`
- [ ] Добавлен модульный тест, проверяющий, что при сбросе последовательности новые события не отбрасываются
- [ ] Увеличен `BuildNumber` в `Directory.Build.props` на `+1` (`18 → 19`), Release и Test сборки проходят без ошибок
