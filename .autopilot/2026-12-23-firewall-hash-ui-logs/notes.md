# Заметки по кодовой базе (ProxyControl)

Собрано в фазе Спецификация на основе исследования репозитория `d:\Antigravity projects\ProxyControl NEXT\ProxyControl`.

## Команды и версия
- `Directory.Build.props`: `VersionPrefix=4.0.0`, `BuildNumber=15` (текущая версия `4.0.0.15`). После каждого таска увеличивать `BuildNumber` на `+1`.
- Сборка Release: `dotnet build ProxyControl/ProxyControl.csproj -c Release --no-restore -m:1 --disable-build-servers`
- Тесты (полные): `dotnet test tests/ProxyControl.Tests/ProxyControl.Tests.csproj --no-restore -c Debug -m:1 --disable-build-servers`
- Тесты (точечные): `dotnet test tests/ProxyControl.Tests/ProxyControl.Tests.csproj --no-restore -c Debug -m:1 --disable-build-servers --filter "FullyQualifiedName~<Class>"`

## 1. КПП 1 / КПП 2, `ListMode` (`BlackList`/`WhiteList`) и пустой прокси
- `src/ProxyControl.Domain/Enums.cs`: `TransportMode` (`ProxyOnly`, `TunOnly`, `Mixed`), `FirewallProtectionMode` (`Normal`, `AllowOutgoing`, ...), `PolicyListMode` (`BlackList`, `WhiteList`).
- `src/ProxyControl.Domain/PolicyModels.cs`: `PolicyDocument` (`ProtectionMode`, `GlobalTransportMode`, `ListMode`, `DefaultProxyProfileId`, `GlobalDefaultRoute`, `FirewallRules`, `ProxyRules`, `Apps`, `Profiles`).
- `ProxyControl/Models/SaveData.cs`: `AppConfig` (`CurrentMode`, `BlackListSelectedProxyId`, `DefaultProxyProfileId`, `RoutingMode`, `FirewallRules`).
- `ProxyControl/Services/UiPolicySynchronizer.cs:350–354`: `BuildPolicyDocumentFromUi` задаёт `GlobalDefaultRoute = Block` при `BlackList` без `defaultProxyId`, перекрывая fallback в `ProxyEvaluator.Evaluate:204`.
- `src/ProxyControl.Policy/ProxyEvaluator.cs:204–267, 315–327, 392–405`: `EvaluateModeDefault` и `FinalizeDecision` возвращают `RouteAction.Block` (`MissingOrDisabledProxyProfile`) при `BlackList` без `DefaultProxyProfileId`.
- `src/ProxyControl.Cores/CorePolicyCompilationHelper.cs:185–190, 1205–1219`: `ResolveStage2Level9OutboundTag` и `ResolveOutboundTag` возвращают `"block"` при пустом/отключённом профиле в `BlackList`.
- `src/ProxyControl.Cores/SingBoxConfigGenerator.cs:74`, `XrayConfigGenerator.cs:86`, `PolicyCoordinator.cs:592`: бросают `InvalidOperationException` при 0 включённых профилях, из-за чего ядро не стартует (`GetActiveCoreSocksPort() == null`).
- `ProxyControl/Services/TcpProxyService.cs:1875, 1954–1956`: `ResolveActionWithReasonAsync` возвращает `RuleAction.Block` при `sim.Action == "Proxy"` и отсутствии активного порта ядра.
- `src/ProxyControl.Network.Service/FirewallPlanBuilder.cs:388–401`: в `Normal` + `ProxyOnly` для правил `Allow` сторонних приложений вместо широкого прямого интернета эмитируется только loopback (`127.0.0.1:LocalProxyPort`, `LocalDnsPort`).

## 2. Правила Firewall и проверка SHA-256
- Сейчас поля хэша в правилах/WFP нет.
- `ProxyControl/Models/SaveData.cs:113–126`: `SavedFirewallRule`.
- `src/ProxyControl.Domain/PolicyModels.cs:81–96`: `PolicyRule` (`ScopeId` хранит `AppPath` при `ScopeKind == RuleScopeKind.App`).
- `src/ProxyControl.Contracts/RealOperationsDtos.cs:6–21`: `FirewallRuleEntryDto`, `FirewallPlanDto`.
- `src/ProxyControl.Contracts/WfpFilterPlanCompiler.cs:884–896`: `CompileRuleEntry` (пропускает некорневые пути с `UserAppRuleSkippedInvalidPath`).
- `src/ProxyControl.Firewall.Service/FirewallRuleEngine.cs`, `RealWfpEnforcer.cs:383–398, 603–665`.
- `ProxyControl/ViewModels/FirewallMonitorViewModel.cs:136–170`: `ActiveRuleItem`; `ProxyControl/Views/FirewallMonitorView.xaml`.
- Существующий образец безопасного SHA-256 с ретраями для занятых файлов: `src/ProxyControl.Firewall.Service/HostsProtectionEngine.cs:827–860`.

## 3. Узкие места UI
- `ProxyControl/ViewModels/MainViewModel.cs:7240–7304`: `PollLiveOsConnectionsAsync` (раз в 3с) вызывает `PolicyCoordinator.Simulate` (`line 322`), который на каждый сокет создаёт `new PolicyEvaluator(_activePolicy)` (словари + `DetectConflicts`), и синхронный `IconHelper.GetIconByPath`.
- `MainViewModel.cs:7038–7117`: `RebuildLogsDisplay` каждые 275мс делает `OrderByDescending` и `ReplaceAll` (`Reset`).
- `FirewallMonitorViewModel.cs:2500–2538`: `RefreshFilter` каждые 275мс делает сортировку и `ReplaceAll` (`Reset`).
- `MainViewModel.cs:820, 1330, 1417, 1970`: некешируемые тяжёлые LINQ-геттеры `RuleGroups`, `SelectedGroupApps`, `SelectedGroupRules`, `ExistingGroups`.
- `ProxyControl/Services/AppLoggerService.cs:244–252`: `BeginInvoke` на каждую строку лога + `RemoveAt(0)`.
- `ProxyControl/Services/TrafficMonitorService.cs:129, 265–344`: частый `BeginInvoke` и `Reset` при `PrependBatchAndTrim`.

## 4. Пропуски в логах и мониторе
- `SingBoxConfigGenerator.cs:316` (`log.level = "warn"`), `XrayConfigGenerator.cs:365` (`log.loglevel = "warning"`), `CoreProcessManager.cs:479–494` — вывод ядра пишется только в `InMemoryDiagnosticSink`, IPC-канала в UI нет (весь `TunOnly` и часть `Mixed` не попадают в `ConnectionLogs`).
- `TcpProxyService.cs:3210–3300`: `HandleSocks5UdpAssociate` не вызывает `OnConnectionLog` и не создаёт `ConnectionItem`.
- `LiveOsConnectionScanner.cs:1–80`: только TCP `Established`/`SynSent`, без UDP.
- `RealWfpEnforcer.cs:508`: подписка только на `CLASSIFY_DROP`.
- `NetEventSubscription.cs`: глушит исключения в native callback (`catch { Debug.Assert(false); }`).
- `FirewallRuleEngine.cs`: `_blockedEvents` ограничен `500` записями.
- `MainViewModel.cs:6883–6890, 7242`: `ShouldDeferViewUi("FirewallMonitor")` отключает опрос OS-сокетов, когда вкладка не активна.
