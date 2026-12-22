# 10b: Единое имя службы Firewall, WFP-правила ядра и конфиги sing-box / Xray

**What to build:** Устранить критические дыры и несостыковки в WFP, Windows-службе фаервола и генераторах конфигов `sing-box`/`Xray` по итогам аудита (`docs/audit-report-09.md`) и согласованным решениям: единое каноничное имя службы `ProxyControl.Firewall.Service`, работа `Default Deny` при 1 профиле, защита loopback-порта ядра и блокировка неактивного ядра, корректные `BlockAll`/`LanOnly` (включая IPv6), канонизация путей `8.3` и исправление предупреждений/ошибок в `RealWfpEnforcer`.

**Blocked by:** None (can start immediately)

**Parallelizable with:** `10a`, `10c`, `10d`, `10e`, `10f`.

**Audit findings covered:** `F-01`, `F-02`, `F-03`, `F-06`, `F-07`, `F-08`, `P-01`, `P-06`.

**Status:** done (остаточный обход через кнопку «Allow Essentials» вынесен в [11a](11a-allow-essentials-active-core-only.md))

## Согласованные требования

1. **Каноничное имя Windows-службы `ProxyControl.Firewall.Service` (`F-01`, `F-07`):**
   - Закрепить единое имя службы **`ProxyControl.Firewall.Service`** (соответствует EXE и `docs/coding-standards.md`).
   - Обновить `src/ProxyControl.Firewall.Service/WfpNextIds.cs:13`, `scripts/Register-Services.ps1:56` и `scripts/Cleanup-All.ps1:26,52,71` на `ProxyControl.Firewall.Service`.
   - В `scripts/Cleanup-All.ps1` оставить очистку **обоих** имён (`ProxyControl.Firewall.Service` и устаревшего `ProxyControlNextFirewallService`), чтобы гарантированно удалять старые установки.
   - В `ProxyControl/Services/FirewallServiceInstaller.cs:133,170` проверять `config.ExitCode != 0` после `sc.exe config` и возвращать ошибку до попытки `sc.exe start`.
2. **Работа `Default Deny` при 1 профиле и защита loopback-порта ядра (`P-01`, `F-02`):**
   - `src/ProxyControl.Cores/SingBoxConfigGenerator.cs:133-145,199-210,230-242` и `src/ProxyControl.Cores/XrayConfigGenerator.cs:123-147,194-206,218-229,378`: всегда генерировать inbound forwarding-правила (`mixed-in` / `socks-in`+`http-in`) при `validProfiles.Count >= 1` (не только `> 1`), чтобы per-app `Proxy`-трафик в `Normal (Default Deny)` не падал в `final = "block"`.
   - Всегда включать обязательную per-session авторизацию на внутреннем порту ядра (даже при 1 профиле; убрать `"noauth"` в `XrayConfigGenerator.cs:123`).
   - В `src/ProxyControl.Contracts/WfpFilterPlanCompiler.cs:225-260` и `src/ProxyControl.Network.Service/PolicyCoordinator.cs:979-994` защитить внутренний порт ядра на loopback (`127.0.0.1:<port>` и `[::1]:<port>`) более высоким WFP `Block`-правилом для всех процессов, кроме `ProxyControl.exe`, сохранив базовый loopback для остальных локальных сервисов.
3. **Авто-исключения только для активного ядра (`F-03`):**
   - `src/ProxyControl.Network.Service/PolicyCoordinator.cs:936-977`: в режиме `Normal` авто-разрешать `DNS`, `DHCP`, `ProxyControl.exe` и **только активное ядро** (`sing-box.exe` *или* `xray.exe`; неактивное ядро всегда заблокировано).
   - Если upstream-серверы заданы по IP/CIDR — использовать узкие IP/CIDR правила для активного ядра; если по домену — разрешённый outbound для активного ядра.
   - Синхронизировать формулировки в `docs/spec.md` и `docs/spec-firewall-v2.md` (убрать противоречие).
4. **`BlockAll` и `LanOnly` (IPv4 + IPv6) в ядрах и `TcpProxyService` (`P-06`, `F-08`):**
   - В `SingBoxConfigGenerator.cs:212-228` и `XrayConfigGenerator.cs:208-216` не эмитить разрешающие (`Direct`/`Proxy`) пользовательские правила при `ProtectionMode == FirewallProtectionMode.BlockAll`.
   - В `SingBoxConfigGenerator.cs:329-332` для каждого `LanOnly`-правила добавлять парное правило `ip_is_private: false -> block` для той же области.
   - В `XrayConfigGenerator.cs:409-419` применять `LanOnly` для всех `MatchKind` (не только `Any`) и добавить IPv6 private/loopback CIDRs (`::1/128`, `fc00::/7`, `fe80::/10`).
   - В `ProxyControl/Services/TcpProxyService.cs:1309-1332` делегировать проверку LAN-адресов в `WfpFilterPlanCompiler.IsLanAddress(ip)`.
5. **Надёжность `RealWfpEnforcer` (`F-06`):**
   - `src/ProxyControl.Firewall.Service/RealWfpEnforcer.cs:246-258`: исправить предупреждения `CS8600`/`CS8602` (`foreach (Filter? f in en)`).
   - `:331-338, 414-458`: канонизировать существующие пути EXE (разворачивать `8.3` и симлинки через `GetFinalPathNameByHandle` / `FwpmGetAppIdFromFileName0`).
   - `:68, 134, 170-280`: убрать мёртвый фильтр `when (!spec.IsOverlay)` и заменить пустые `catch { }` на явную обработку идемпотентных кодов WFP + логирование остальных ошибок.

## Затрагиваемые файлы
- `src/ProxyControl.Firewall.Service/WfpNextIds.cs`, `RealWfpEnforcer.cs`
- `src/ProxyControl.Contracts/WfpFilterPlanCompiler.cs`
- `src/ProxyControl.Cores/SingBoxConfigGenerator.cs`, `XrayConfigGenerator.cs`
- `src/ProxyControl.Network.Service/PolicyCoordinator.cs` (только секция компиляции правил ядра/loopback)
- `ProxyControl/Services/FirewallServiceInstaller.cs`, `TcpProxyService.cs` (`ClassifyNetworkZone`)
- `scripts/Register-Services.ps1`, `scripts/Cleanup-All.ps1`
- `docs/spec.md`, `docs/spec-firewall-v2.md`
- `tests/ProxyControl.Tests/FirewallServiceRegressionTests.cs`, `FirewallServiceInstallerTests.cs`, `UnifiedCoreRoutingTests.cs`, `DefaultDenyEnforcementTests.cs`

## Критерии приёмки
- [x] Служба везде называется `ProxyControl.Firewall.Service`, а `Cleanup-All.ps1` удаляет и `ProxyControl.Firewall.Service`, и `ProxyControlNextFirewallService`.
- [x] Тесты подтверждают: 1 профиль в `Normal (Default Deny)` корректно маршрутизирует `Proxy`-трафик в обоих ядрах (`sing-box --check` и `xray -test` зелёные); неактивное ядро не получает авто-разрешений; внутренний порт ядра требует auth и закрыт от чужих процессов; `BlockAll` не эмитит allow-правил; `LanOnly` покрывает IPv4 и IPv6. *(Примечание: ручная кнопка «Allow Essentials» по-прежнему добавляет оба ядра — см. тикет `11a`.)*
- [x] `RealWfpEnforcer.cs` собирается с `0` предупреждений компилятора (`CS8600`/`CS8602`).
- [x] `dotnet build ProxyControl.Next.sln -c Release` и затронутые тесты проходят без ошибок.
