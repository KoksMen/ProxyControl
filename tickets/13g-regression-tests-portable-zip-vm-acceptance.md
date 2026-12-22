# 13g: Финальная регрессия, пересборка portable ZIP и живая приёмка в Windows 11 VM

**What to build:** Закрепить все исправления регрессионными автотестами, пересобрать финальный self-contained portable ZIP и провести полную живую приёмку всех сценариев в изолированной Windows 11 VM:
- Исправить тестовый оверрайд заголовка приложения (`AllowHeaderAppOverride`) в локальном прокси так, чтобы тестовые запросы с явным заголовком приложения не блокировались `UnknownPidFailClosed` при недоступном нативном lookup PID сокета в изолированных средах (не ослабляя продакшн `fail-closed` без этого тестового флага).
- Прогнать весь набор автотестов (включая новые тесты на `13a`–`13f`, IPC, `HostsHardLock`, `SingBox`/`Xray`, `PolicyEvaluator` и `LocalizationParity`) и пересобрать `ProxyControl-NEXT-win-x64-portable.zip` с обновлением контрольной суммы SHA-256.
- В разблокированной изолированной Windows 11 VM с `--enable-wfp` подтвердить вживую: 64-битную работу `Firewall.Service`, `Default Deny` + узкий DNS `dnscache`, `Allow Essentials`, `Direction` (`Block + Outbound`, `Allow + Inbound`), `LanOnly` (локальные домены + multicast/broadcast без утечек в интернет), жёсткую блокировку `hosts` и временную разблокировку из UI, оба ядра (`sing-box` + `Xray` в `Proxy`/`TUN`/`Mixed` с подписками), отсутствие фризов/антифлуд UI и полный чистый откат `Cleanup`.

**Blocked by:**
- `13a: Нативный x64 Firewall.Service, точные WFP-события и актуальные пути Essentials`
- `13b: Полноценная маршрутизация sing-box и Xray (TUN, Mixed, App/Group, LanOnly)`
- `13c: Единый контур DNS и SOCKS5 UDP через координатор, LanOnly-прокси и паритет DoH`
- `13d: Семантика PolicyEvaluator и компиляция WFP-плана (BlockOverlay, конфликты, приоритеты, ProxyOnly)`
- `13e: Единый источник истины UI, подписок, TUN, DefaultProxyProfileId и синхронизации правил`
- `13f: Закрытие 08c/08d/11e, чистота кода, плавность ленты и синхронизация документации`

**Status:** blocked-on-vm

- [x] `dotnet build ProxyControl.Next.sln -c Release` завершается с `0` ошибок и `0` предупреждений `NU1903`, а весь набор автотестов проходит на 100% в стандартной (неизолированной от pipes) тестовой среде *(проверено: `0` ошибок, `0` `NU1903`; `356/356` без pipe в песочнице и `384/384` полный прогон в стандартной среде)*.
- [x] Собран актуальный self-contained portable ZIP с SHA-256, включающий 64-битный `ProxyControl.Firewall.Service.exe`, оба ядра и скрипты регистрации/очистки *(`artifacts/ProxyControl-NEXT-win-x64-portable.zip`, SHA-256 `526d28263cabeadd8b33edc673a4e31ec21598a2ab939e84142fae8c8de293d0`)*.
- [ ] В изолированной Windows 11 VM подтверждены все критерии приёмки `docs/spec.md` (включая Раздел 12 и чистый `Cleanup-All.ps1`), а результаты зафиксированы в итоговом отчёте приёмки *(ожидает ручной разблокировки зашифрованной VM `D:\VirualMachines\Windows 11 x64.vmx` (`vmx.encryptionType = "partial"`, `Total running VMs: 0`); чеклист и фиксация результатов подготовки занесены в [docs/acceptance-report-13g.md](../docs/acceptance-report-13g.md))*.
