# 01 — Ядро: регистр путей, режим Minimal, локальный трафик и наследование дочерних процессов

**Требования:** R01, R02, R06, R08
**Зависит от:** —
**Зона:** `src/ProxyControl.Contracts/` · `src/ProxyControl.Domain/` · `src/ProxyControl.Policy/` · `src/ProxyControl.Cores/` · `src/ProxyControl.Network.Service/` · `src/ProxyControl.Firewall.Wfp/` · `src/ProxyControl.Firewall.Service/` · `ProxyControl/Services/TrafficMonitorService.cs` · `ProxyControl/Models/SaveData.cs` · `ProxyControl/Models/RuleModels.cs` · `tests/ProxyControl.Tests/`
**Волна:** 1
**Ревью:** да — фундамент
**Модель:** сильная

## Что должно заработать

1. Пути и имена приложений в логах, мониторе трафика и WFP приводятся к единому регистру; словари в `TrafficMonitorService` сравнивают ключи регистронезависимо (`OrdinalIgnoreCase`); `AppIdFilterCondition` / `RealWfpEnforcer` корректно используют lowercase kernel path.
2. В `FirewallMode` и `FirewallProtectionMode` добавлен режим `Minimal = 4` (весь трафик разрешён, кроме явных `Block`-правил и `BlockOverlayRules`).
3. В `PolicyDocument` / `AppConfig` / `FirewallPlanBuilder` / `WfpFilterPlanCompiler` / `FirewallEvaluator` добавлен флаг `AllowLocalTraffic` (разрешает подсети `LanV4Subnets`/`LanV6Subnets`, приоритет выше `DefaultDeny`, ниже явных `Block`).
4. В моделях правил (`PolicyRule`, `FirewallRuleEntryDto`, `SavedFirewallRule`, `TrafficRule`) добавлен флаг `InheritToChildren`; в `Firewall.Service` реализован `ChildProcessInheritanceTracker` (запущенные и новые дочерние процессы через `CreateToolhelp32Snapshot` + проверка `CreationTime` + безопасный fallback при недоступности `Win32_ProcessStartTrace`).

## Из брифа, дословно

> «я заметил что я могу разблокировать приложение, но это же приложение в логах появляется с разным размером букв, то все маленькое, то всё большое, то смесь часть букв большая а часть маленькая - это нужно исправить»
> «правила не распространяются на дочерние процессы - нужно это доработать и сделать настройку как в TinyWall»
> «функция разблокировать локальный трафик»
> «режим минимальный, что бы когда я его включал, весь трафик работал, кроме того ПО что я явно отметил под блокировку»

## Разделы спецификации

Истории 1–4, 8, 10; `interfaces.md` §1–3.

## Критерии приёмки

- [ ] `TrafficMonitorService` использует `StringComparer.OrdinalIgnoreCase` для статистики и группировки процессов
- [ ] `NativeProcessIdentityResolver` и `WfpPathAndEndpointHelper` нормализуют пути через `AppPathMatcher.NormalizeFullPathWithDiskCase` (без падений при отсутствующем файле)
- [ ] `FirewallMode.Minimal` и `FirewallProtectionMode.Minimal` поддержаны в `FirewallPlanBuilder`, `WfpFilterPlanCompiler` и `FirewallEvaluator`
- [ ] `AllowLocalTraffic` добавляет разрешение для `LanV4Subnets`/`LanV6Subnets` ниже явных `Block`-правил
- [ ] `InheritToChildren` сохраняется и применяется к дочерним процессам с защитой от PID reuse и циклов
- [ ] `BuildNumber` в `Directory.Build.props` увеличен на `+1`
- [ ] `dotnet build ProxyControl/ProxyControl.csproj -c Release --no-restore -m:1 --disable-build-servers` успешен
