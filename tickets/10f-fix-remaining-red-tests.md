# 10f: Исправление 2 оставшихся красных автотестов (119/119 зелёных)

**What to build:** Исправить 2 оставшихся падающих автотеста в `ProxyControl.Next.sln` (по итогам аудита `docs/audit-report-09.md`), чтобы полный прогон `dotnet test ProxyControl.Next.sln -c Release --no-build` стабильно проходил `119/119` без флаков и конфликтов портов.

**Blocked by:** None (can start immediately)

**Parallelizable with:** `10a`, `10b`, `10c`, `10d`, `10e` (полностью независим).

**Audit findings covered:** 2 актуальных красных теста из раздела 3 `docs/audit-report-09.md`.

**Status:** ready-for-agent

## Согласованные требования

1. **`RealProductionFeaturesTests.TcpProxyService_Forwards_Real_Traffic_Through_Upstream_HttpConnect_Proxy`:**
   - `tests/ProxyControl.Tests/RealProductionFeaturesTests.cs:47-51`: фикстура `upstreamProxy` сейчас создаётся с `PolicyDocument.CreateEmpty()` (`ProtectionMode = FirewallProtectionMode.Normal`), из-за чего `upstreamProxy` честно блокирует неизвестный процесс `testhost.exe` (`403` → `502 Bad Gateway` на `frontProxy`).
   - Явно задать в фикстуре `upstreamProxy` `ProtectionMode = FirewallProtectionMode.AllowOutgoing` (сохранив строгий `Normal (Default Deny)` на тестируемом `frontProxy`).
2. **`EndToEndProductTests.EndToEnd_PolicyApply_BlockOverlayRollback_HostsProtection_And_BlockedLog_Over_Real_Ipc`:**
   - `tests/ProxyControl.Tests/EndToEndProductTests.cs:95`: при параллельном прогоне xUnit конфликтует с другими тестовыми классами (`UnifiedCoreRoutingTests`, `CoordinatorAndListModeTests`) за фиксированный порт `127.0.0.1:10809` реального `sing-box`.
   - Сделать внутренний порт ядра конфигурируемым в тестах (или объединить все классы, запускающие реальное ядро на `10809`, в общую xUnit-коллекцию `[Collection("RealCorePort")]` с `DisableParallelization = true`).

## Затрагиваемые файлы
- `tests/ProxyControl.Tests/RealProductionFeaturesTests.cs`
- `tests/ProxyControl.Tests/EndToEndProductTests.cs` (и при выборе `[Collection]` — `UnifiedCoreRoutingTests.cs`, `CoordinatorAndListModeTests.cs`)

## Критерии приёмки
- [ ] Полный прогон `dotnet test ProxyControl.Next.sln -c Release --no-build` проходит на **100%** (0 упавших тестов) минимум 2 раза подряд.
- [ ] Не ослабляется ни одна реальная проверка `Default Deny` / `fail-closed` в продакшн-коде.
