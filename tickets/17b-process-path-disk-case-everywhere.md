# 17b: Регистр путей во всех движках и сетевые UNC-пути

**Что сделать:**
- Доделать восстановление реального регистра диска (`NormalizeFullPathWithDiskCase`) в:
  - `CoreBypassProcessNames` (`SingBoxConfigGenerator`),
  - `FormatXrayProcessEntry` (`XrayConfigGenerator`).
- В `AppPathMatcher.ResolveWindowsDiskPathCase` аккуратно обработать или явно задокументировать/нормализовать UNC-пути (`\\server\share\...`), не ломая существующую обработку обычных `X:\...` путей.
- Увеличить дополнительную цифру версии (`4.0.0.x`).

**Блокируется:** `17a`.

**Статус:** done

## Критерии приёмки и проверка
- [x] Unit-тесты: путь в нижнем регистре (`c:\users\...\telegram.exe`) восстанавливается до реального регистра диска и для правил, и для `CoreBypassProcessNames` (`sing-box`), и для `xray`.
- [x] Unit-тесты: UNC-путь и несуществующий путь обрабатываются без исключений и без утечки хендлов `FindFirstFileW`.
- [x] `ProxyControl.Tests` (не-IPC) проходит.
