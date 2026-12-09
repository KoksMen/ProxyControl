# 11d: Защита остановки DNS-прокси и fail-closed для битых DNS-пакетов

**What to build:** Остановка локального DNS-прокси выполняется чисто и без гонки освобождения токена отмены с уже обрабатываемыми запросами. В режиме `Default Deny` (`Normal` или `BlockAll`) повреждённые или нераспознанные DNS-запросы не пересылаются скрытно в `Direct`, а блокируются по принципу `fail-closed`.

**Blocked by:** None (can start immediately)

**Status:** ready-for-agent

- [ ] При параллельной обработке запросов и вызове остановки DNS-прокси не возникает `ObjectDisposedException` из-за преждевременного освобождения токена отмены.
- [ ] В режимах `Normal` и `BlockAll` нераспознанный/битый DNS-пакет не отправляется напрямую в `Direct`, а отклоняется (`SERVFAIL` или сброс по `fail-closed`).
- [ ] В режимах `AllowOutgoing` / `Disabled` поведение для легитимного DNS-трафика сохраняется без регрессий.
- [ ] Unit/интеграционные тесты проверяют конкурентную остановку DNS-прокси и `fail-closed` обработку некорректных пакетов в `Normal`.
- [ ] `dotnet build ProxyControl.Next.sln -c Release` и `dotnet test ProxyControl.Next.sln -c Release --no-build` проходят без ошибок.
