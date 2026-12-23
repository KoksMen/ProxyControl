using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using ProxyControl.Contracts;
using ProxyControl.Cores;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Policy;
using ProxyControl.Services;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

[Collection("UiLocalization")]
public sealed class Ticket17DiagnosticReproTests
{
    [Fact]
    public async Task RuleModal_Rejects_DuplicateAndConflictingRules_AndBlocksConcurrentCommandExecution()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-t17-rule-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        string pipeName = "pcn-t17-fw-" + Guid.NewGuid().ToString("N");
        using var fwServer = new NamedPipeIpcServer(pipeName, (req, _) => Task.FromResult(IpcResponse.Ok(req.CorrelationId)));
        fwServer.Start();

        try
        {
            var store = new PolicyStore(tempDir);
            var fwClient = new NamedPipeIpcClient(pipeName, "Test", "4.0.0");
            using var coord = new PolicyCoordinator(
                store,
                fwClient,
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
            await coord.InitializeAsync();

            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps(), skipStartupSideEffects: true);
            try
            {

            // 1. Add initial Proxy rule
            vm.OpenRuleModalCommand.Execute(null);
            vm.ModalSaveAsFirewallOnly = false;
            vm.ModalProcessName = @"C:\Apps\browser.exe";
            vm.ModalHost = "2ip.io";
            vm.ModalAction = RuleAction.Direct;
            await vm.SaveRuleFromModalAsync();
            Assert.False(vm.IsModalVisible);
            Assert.Single(vm.RulesList);

            // 2. Attempt exact duplicate Proxy rule -> MUST reject & keep modal open
            vm.OpenRuleModalCommand.Execute(null);
            vm.ModalSaveAsFirewallOnly = false;
            vm.ModalProcessName = @"C:\Apps\browser.exe";
            vm.ModalHost = "2ip.io";
            vm.ModalAction = RuleAction.Direct;
            await vm.SaveRuleFromModalAsync();
            Assert.True(vm.IsModalVisible, "Duplicate rule should be rejected cleanly with modal still open.");
            Assert.Single(vm.RulesList);

            // 3. Attempt conflicting-action Proxy rule (same app + destination, different action) -> MUST reject & alert
            vm.ModalAction = RuleAction.Block;
            await vm.SaveRuleFromModalAsync();
            Assert.True(vm.IsModalVisible, "Conflicting-action rule on same app+destination should be rejected with notification.");
            Assert.Single(vm.RulesList);
            vm.CloseModalCommand.Execute(null);

            // 4. FireWall contour: exact duplicate & conflicting-action rules MUST also be rejected
            vm.OpenRuleModalCommand.Execute(null);
            vm.ModalSaveAsFirewallOnly = true;
            vm.ModalProcessName = @"C:\Apps\browser.exe";
            vm.ModalHost = "2ip.io";
            vm.ModalFirewallAction = "Allow";
            vm.ModalBlockDirection = BlockDirection.Outbound;
            await vm.SaveRuleFromModalAsync();
            Assert.False(vm.IsModalVisible);

            int fwCountAfterFirst = vm.FirewallMonitorVm.ActiveRules.Count;

            vm.OpenRuleModalCommand.Execute(null);
            vm.ModalSaveAsFirewallOnly = true;
            vm.ModalProcessName = @"C:\Apps\browser.exe";
            vm.ModalHost = "2ip.io";
            vm.ModalFirewallAction = "Block";
            vm.ModalBlockDirection = BlockDirection.Outbound;
            await vm.SaveRuleFromModalAsync();
            Assert.True(vm.IsModalVisible, "Conflicting FireWall rule on same app+host+direction should be rejected.");
            Assert.Equal(fwCountAfterFirst, vm.FirewallMonitorVm.ActiveRules.Count);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public async Task RuleModal_EditMode_SavesMultiHosts_AsSeparateNormalizedEntries()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-t17l-multihost-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        string pipeName = "pcn-t17l-fw-" + Guid.NewGuid().ToString("N");
        using var fwServer = new NamedPipeIpcServer(pipeName, (req, _) => Task.FromResult(IpcResponse.Ok(req.CorrelationId)));
        fwServer.Start();

        try
        {
            var store = new PolicyStore(tempDir);
            var fwClient = new NamedPipeIpcClient(pipeName, "Test", "4.0.0");
            using var coord = new PolicyCoordinator(
                store,
                fwClient,
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
            await coord.InitializeAsync();

            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                vm.OpenRuleModalCommand.Execute(null);
                vm.ModalSaveAsFirewallOnly = false;
                vm.ModalProcessName = @"C:\Apps\browser.exe";
                vm.ModalHost = "example.com";
                vm.ModalAction = RuleAction.Direct;
                await vm.SaveRuleFromModalAsync();
                Assert.False(vm.IsModalVisible);
                var rule = Assert.Single(vm.RulesList);

                vm.EditRuleCommand.Execute(rule);
                Assert.True(vm.IsEditMode);
                vm.ModalHost = "alpha.example.com, beta.example.com; gamma.example.com";
                await vm.SaveRuleFromModalAsync();
                Assert.False(vm.IsModalVisible);

                Assert.Equal(
                    new[] { "alpha.example.com", "beta.example.com", "gamma.example.com" },
                    rule.TargetHosts);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public async Task PresetModal_CanExecuteBlocksReentrancy_AndRejectsDuplicateOrConflictingRules()
    {
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var coord = new DelayedCoord(PolicyDocument.CreateEmpty() with
        {
            Profiles = new[] { new ProxyProfile("p1", "MainProxy", ProfileProtocol.Socks5, "127.0.0.1", 1080, IsEnabled: true) },
            DefaultProxyProfileId = "p1"
        }, gate.Task);

        var applier = new CoordinatorFirewallMonitorRuleApplier(coord);
        using var vm = new FirewallMonitorViewModel(applier);

        var evt = new FirewallMonitorEvent
        {
            ProcessName = "browser.exe",
            ProcessPath = @"C:\Apps\browser.exe",
            Destination = "2ip.io",
            Port = 443,
            Transport = MonitorTransport.Wfp,
            Direction = TrafficDirection.Outbound,
            Decision = MonitorDecision.BlockedDefaultDeny
        };

        await vm.OpenPresetModalAsync(evt, OneClickRuleActionKind.AllowDomainDirect);

        // Execute ConfirmPresetModalCommand twice before the delayed apply completes
        Assert.True(vm.ConfirmPresetModalCommand.CanExecute(null));
        vm.ConfirmPresetModalCommand.Execute(null);
        Assert.False(vm.ConfirmPresetModalCommand.CanExecute(null), "Confirm button must lock immediately while saving.");
        vm.ConfirmPresetModalCommand.Execute(null);

        gate.SetResult();
        await Task.Delay(100);

        Assert.Equal(1, coord.SaveDraftCount);

        // Now open preset again for conflicting action on the same (app, destination) -> must reject
        await vm.OpenPresetModalAsync(evt, OneClickRuleActionKind.BlockForeverOverlay);
        await vm.ConfirmPresetModalAsync();
        Assert.True(vm.IsPresetModalVisible, "Conflicting preset action must keep modal open and warn user.");
        Assert.Equal(1, coord.SaveDraftCount);
    }

    [Fact]
    public async Task ApplyFirewallOnlyAsync_InMixedMode_AppliesInstantlyWithoutCoreReload_AndSetsPendingRestart()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-t17-fwonly-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        string pipeName = "pcn-t17-fwonly-" + Guid.NewGuid().ToString("N");
        using var fwServer = new NamedPipeIpcServer(pipeName, (req, _) => Task.FromResult(IpcResponse.Ok(req.CorrelationId)));
        fwServer.Start();

        try
        {
            var store = new PolicyStore(tempDir);
            var fwClient = new NamedPipeIpcClient(pipeName, "Test", "4.0.0");
            using var coord = new PolicyCoordinator(
                store,
                fwClient,
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
            coord.SkipCoreCliValidationForTest = true;

            // Even with a missing core executable path, Mixed FireWall-only apply must NOT try to restart/validate the core CLI synchronously.
            coord.CoreExecutableOverrideForTest = Path.Combine(tempDir, "nonexistent-sing-box.exe");

            var profile = new ProxyProfile("p1", "MainHttp", ProfileProtocol.Http, "127.0.0.1", 8888, IsEnabled: true);
            var initial = PolicyDocument.CreateEmpty() with
            {
                ProtectionMode = FirewallProtectionMode.Normal,
                GlobalTransportMode = TransportMode.Mixed,
                ListMode = PolicyListMode.WhiteList,
                DefaultProxyProfileId = "p1",
                Profiles = new[] { profile },
                FirewallRules = new[]
                {
                    new PolicyRule("fw-1", RuleScopeKind.App, @"C:\Apps\app1.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
                }
            };

            await coord.SaveDraftAsync(initial, "init", CancellationToken.None);
            // Set active policy directly without starting real sing-box binary, or simulate active policy transition:
            var withNewFwRule = initial with
            {
                FirewallRules = initial.FirewallRules.Concat(new[]
                {
                    new PolicyRule("fw-2", RuleScopeKind.App, @"C:\Apps\app2.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
                }).ToArray()
            };

            await coord.SaveDraftAsync(withNewFwRule, "add-fw2", CancellationToken.None);
            var (fwOk, _, fwErr, fwState) = await coord.ApplyFirewallOnlyAsync("fw2-only", simulateFirewallFailure: false, CancellationToken.None);

            Assert.True(fwOk, fwErr);
            // Core tunnel now differs from active Mixed core config -> requires manual Proxy Restart banner rather than blocking FW apply!
            Assert.True(fwState.HasPendingRestart);
        }
        finally
        {
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public async Task ProxyOnly_DirectConnectionFailure_UpdatesMonitorToFailedInsteadOfDirect()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-t17-mon-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        string pipeName = "pcn-t17-mon-" + Guid.NewGuid().ToString("N");
        using var fwServer = new NamedPipeIpcServer(pipeName, (req, _) => Task.FromResult(IpcResponse.Ok(req.CorrelationId)));
        fwServer.Start();

        try
        {
            var store = new PolicyStore(tempDir);
            var fwClient = new NamedPipeIpcClient(pipeName, "Test", "4.0.0");
            using var coordinator = new PolicyCoordinator(
                store,
                fwClient,
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
            await coordinator.InitializeAsync();

            var doc = PolicyDocument.CreateEmpty() with
            {
                ProtectionMode = FirewallProtectionMode.Normal,
                GlobalTransportMode = TransportMode.ProxyOnly,
                ListMode = PolicyListMode.WhiteList,
                GlobalDefaultRoute = new RouteDecision(RouteAction.Direct),
                FirewallRules = new[]
                {
                    new PolicyRule("fw-browser", RuleScopeKind.App, @"C:\Apps\browser.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
                }
            };
            await coordinator.SaveDraftAsync(doc, "init", CancellationToken.None);
            var (initOk, _, initErr, _) = await coordinator.ApplyAndRestartAsync("init-apply", simulateFirewallFailure: false, CancellationToken.None);
            Assert.True(initOk, initErr);

            var monitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
            var logs = new List<ConnectionLog>();
            var proxy = new TcpProxyService(monitor)
            {
                BindAddress = IPAddress.Loopback,
                LocalPort = 0,
                EnableSystemProxyManagement = false,
                AllowHeaderAppOverride = true,
                PidLookupOverride = _ => Task.FromResult(0)
            };
            proxy.OnConnectionLog += logs.Add;
            proxy.AttachCoordinator(coordinator);
            proxy.UpdateConfig(new AppConfig { LocalProxyPort = 0, IsSystemProxyEnabled = false, CurrentMode = RuleMode.WhiteList }, new List<ProxyItem>());
            proxy.Start();

            try
            {
                using var client = new TcpClient();
                await client.ConnectAsync(IPAddress.Loopback, proxy.ListeningPort);
                using NetworkStream ns = client.GetStream();
                byte[] reqBytes = Encoding.ASCII.GetBytes(
                    "CONNECT invalid.nonexistent.local:443 HTTP/1.1\r\n" +
                    "Host: invalid.nonexistent.local:443\r\n" +
                    "X-ProxyControl-App: C:\\Apps\\browser.exe\r\n\r\n");
                await ns.WriteAsync(reqBytes);

                using var respStream = new MemoryStream();
                var buf = new byte[1024];
                int read;
                while ((read = await ns.ReadAsync(buf)) > 0)
                {
                    respStream.Write(buf, 0, read);
                }
                string response = Encoding.ASCII.GetString(respStream.ToArray());
                Assert.True(response.Contains("502", StringComparison.Ordinal), $"Unexpected HTTP response: {response}");

                Assert.Contains(logs, l => l.Host.Contains("invalid.nonexistent.local") && l.Result.Contains("Failed", StringComparison.OrdinalIgnoreCase));
            }
            finally
            {
                proxy.Stop();
            }
        }
        finally
        {
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public void FullPath_UiDisplay_UsesShortExecutableName_WhileCoreAndConflictPreserveFullPaths()
    {
        // 1. UI rule group AppRuleInfo, TrafficRule, and ActiveRuleItem must show short exe name while preserving full path
        string fullBrowserPath = @"C:\Program Files\Yandex\YandexBrowser\Application\browser.exe";
        var appInfo = new AppRuleInfo
        {
            AppName = fullBrowserPath,
            RuleCount = 1
        };
        Assert.Equal("browser.exe", appInfo.DisplayName);
        Assert.Equal(fullBrowserPath, appInfo.AppName);

        var trafficRule = new TrafficRule
        {
            TargetApps = new List<string> { fullBrowserPath },
            TargetHosts = new List<string> { "2ip.io" }
        };
        Assert.Equal("browser.exe", trafficRule.TargetAppsDisplay);
        Assert.Equal(fullBrowserPath, trafficRule.TargetAppsFullTooltip);

        var activeFwRule = new ActiveRuleItem
        {
            RuleId = "fw-1",
            Scope = fullBrowserPath,
            Pattern = "*"
        };
        Assert.Equal("browser.exe", activeFwRule.ScopeDisplay);
        Assert.Equal(fullBrowserPath, activeFwRule.Scope);

        // 1b. Windows-configured System DoH endpoints are whitelisted strictly for dnscache when provided at runtime
        FirewallPlanDto dohPlan = FirewallPlanBuilder.Build(
            PolicyDocument.CreateEmpty() with { ProtectionMode = FirewallProtectionMode.Normal, EnableDoh = false },
            new FirewallPlanBuildOptions { SystemDohEndpoints = new[] { "1.1.1.1:443", "8.8.8.8:443" } });
        Assert.Contains("1.1.1.1:443", dohPlan.AllowedDohEndpoints);
        Assert.Contains("8.8.8.8:443", dohPlan.AllowedDohEndpoints);

        // 1c. DNS IP-to-Domain correlation enriches Monitor & Logs IP entries and prefers exact forward domains over PTR
        DnsDomainCorrelationService.ClearForTest();
        try
        {
            var ptrIp = IPAddress.Parse("198.51.100.42");
            DnsDomainCorrelationService.RecordHostnameAddresses("ptr.isp.example", new[] { ptrIp }, isExactForward: false);
            DnsDomainCorrelationService.RecordHostnameAddresses("2ip.io", new[] { ptrIp }, isExactForward: true);
            // PTR must not overwrite exact forward domain
            DnsDomainCorrelationService.RecordHostnameAddresses("cdn-edge.isp.example", new[] { ptrIp }, isExactForward: false);

            var wfpEvt = new FirewallMonitorEvent
            {
                ProcessName = "browser.exe",
                Destination = "198.51.100.42",
                Port = 443,
                Transport = MonitorTransport.Wfp,
                Decision = MonitorDecision.BlockedWfp
            };
            Assert.Equal("2ip.io (198.51.100.42:443)", wfpEvt.DestinationDisplay);
            Assert.Equal("2ip.io", wfpEvt.PreferredRuleDestination);

            var connLog = new ConnectionLog
            {
                ProcessName = "browser.exe",
                Host = "198.51.100.42:443"
            };
            Assert.Equal("2ip.io (198.51.100.42:443)", connLog.HostDisplay);
            Assert.Equal("2ip.io", connLog.PreferredRuleHost);
        }
        finally
        {
            DnsDomainCorrelationService.ClearForTest();
        }

        // 2. Two distinct directories with the same exe name MUST NOT collapse into one key in CorePolicyCompilationHelper
        var profile = new ProxyProfile("p1", "MainHttp", ProfileProtocol.Http, "127.0.0.1", 8888, IsEnabled: true);
        var doc = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = TransportMode.Mixed,
            ListMode = PolicyListMode.WhiteList,
            DefaultProxyProfileId = "p1",
            Profiles = new[] { profile },
            FirewallRules = new[]
            {
                new PolicyRule("fw-a", RuleScopeKind.App, @"C:\FolderA\app.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-b", RuleScopeKind.App, @"C:\FolderB\app.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Block), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("pr-b", RuleScopeKind.App, @"C:\FolderB\app.exe", DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Proxy, "p1"), Origin: PolicyRuleOrigin.Proxy)
            }
        };

        string sbJson = SingBoxConfigGenerator.GenerateMultiProfileTransportConfig(
            doc.Profiles,
            new SingBoxRuntimeOptions(TransportMode: TransportMode.Mixed),
            doc,
            doc.DefaultProxyProfileId);
        using var sbParsed = JsonDocument.Parse(sbJson);
        JsonElement routeRules = sbParsed.RootElement.GetProperty("route").GetProperty("rules");

        // FolderA\app.exe has FireWall Allow * and NO ProxyRule for example.com -> MUST emit Direct rule containing C:\FolderA\app.exe!
        Assert.Contains(routeRules.EnumerateArray(), r =>
            r.TryGetProperty("outbound", out JsonElement ob)
            && ob.GetString() == "direct"
            && r.TryGetProperty("process_path", out JsonElement pp)
            && pp.EnumerateArray().Any(p => string.Equals(p.GetString(), @"C:\FolderA\app.exe", StringComparison.OrdinalIgnoreCase)));
        // FolderB\app.exe is BLOCKED at KPP 1 -> MUST NOT get a Proxy rule for example.com even though FolderA\app.exe shares basename "app.exe"!
        Assert.DoesNotContain(routeRules.EnumerateArray(), r =>
            r.TryGetProperty("outbound", out JsonElement ob)
            && ob.GetString() == "proxy-p1"
            && r.TryGetProperty("process_path", out JsonElement pp)
            && pp.EnumerateArray().Any(p => string.Equals(p.GetString(), @"C:\FolderB\app.exe", StringComparison.OrdinalIgnoreCase)));

        // 3. Conflict detector must catch bare process name vs rooted path overlap on same destination
        var conflictDoc = PolicyDocument.CreateEmpty() with
        {
            FirewallRules = new[]
            {
                new PolicyRule("fw-bare", RuleScopeKind.App, "browser.exe", DestinationMatchKind.ExactDomain, "2ip.io", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-full", RuleScopeKind.App, @"C:\Program Files\Yandex\YandexBrowser\Application\browser.exe", DestinationMatchKind.ExactDomain, "2ip.io", new RouteDecision(RouteAction.Block), Origin: PolicyRuleOrigin.Firewall)
            }
        };
        IReadOnlyList<PolicyConflict> conflicts = FirewallEvaluator.DetectConflicts(conflictDoc, DateTimeOffset.UtcNow);
        Assert.NotEmpty(conflicts);
    }

    private sealed class DelayedCoord : INetworkCoordinator
    {
        private readonly Task _delayTask;
        public PolicyDocument CurrentDoc { get; private set; }
        public int SaveDraftCount { get; private set; }

        public DelayedCoord(PolicyDocument initial, Task delayTask)
        {
            CurrentDoc = PolicyDocumentSchemaMigrator.Normalize(initial);
            _delayTask = delayTask;
        }

        public event Action? PolicyChanged;
        public PolicyGenerationStatus Status => PolicyGenerationStatus.Active;
        public bool HasPendingRestart => false;
        public bool IsInitialSetupRequired => false;
        public int LocalProxyPort { get; set; } = 8000;
        public int LocalDnsPort => 53;
        public RuleApplicationMode RuleApplicationMode { get => CurrentDoc.RuleApplicationMode; set { } }
        public FirewallMode ActiveProtectionMode => FirewallMode.Normal;
        public bool HasActivePolicy => true;

        public Task<PolicyStateEnvelopeDto> InitializeAsync(CancellationToken cancellationToken = default) => Task.FromResult(BuildEnvelope());
        public Task<PolicyStateEnvelopeDto> GetPolicyStateAsync(CancellationToken cancellationToken = default) => Task.FromResult(BuildEnvelope());

        public async Task<PolicyStateEnvelopeDto> SaveDraftAsync(PolicySaveRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            await _delayTask.ConfigureAwait(false);
            SaveDraftCount++;
            CurrentDoc = PolicyDocumentSchemaMigrator.Normalize(
                JsonSerializer.Deserialize<PolicyDocument>(request.PolicyJson, UiPolicySynchronizer.CoordinatorJsonOptions) ?? PolicyDocument.CreateEmpty());
            PolicyChanged?.Invoke();
            return BuildEnvelope();
        }

        public Task<PolicyApplyResponseDto> ApplyAndRestartAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new PolicyApplyResponseDto { Success = true, State = BuildEnvelope() });
        public Task<PolicyApplyResponseDto> ApplyFirewallOnlyAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new PolicyApplyResponseDto { Success = true, State = BuildEnvelope() });
        public Task<PolicyStateEnvelopeDto> StopProtectionAsync(ProtectionStopRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(BuildEnvelope());
        public CoordinatorSimulationResultDto EvaluateConnection(PolicySimulateRequestDto request) => new() { Action = "Direct" };
        public string EvaluateDomainAction(string domain) => "Direct";
        public Task<CoordinatorActionResultDto> ImportShareUriAsync(ImportUriRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto { Success = true });
        public Task<CoordinatorActionResultDto> ImportSubscriptionAsync(ImportSubscriptionRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto { Success = true });
        public Task<CoordinatorActionResultDto> AddAndFetchSubscriptionUrlAsync(AddSubscriptionUrlRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto { Success = true });
        public Task<CoordinatorActionResultDto> RefreshAllSubscriptionsAsync(string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto { Success = true });
        public Task<NetworkServiceStatusDto> GetStatusAsync(string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new NetworkServiceStatusDto());
        public Task<IReadOnlyList<BlockedConnectionEventDto>> GetBlockedEventsAsync(CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyList<BlockedConnectionEventDto>>(Array.Empty<BlockedConnectionEventDto>());
        public Task<IReadOnlyList<CoreConnectionLogDto>> GetRecentCoreConnectionLogsAsync(long afterSequence = 0, DateTimeOffset? sinceUtc = null, CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyList<CoreConnectionLogDto>>(Array.Empty<CoreConnectionLogDto>());
        public Task RecordBlockedEventAsync(BlockedConnectionEventDto blockedEvent, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task<HostsStatusDto?> GetHostsStatusAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> ApproveHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> SetHostsPolicyAsync(SetHostsPolicyRequestDto request, CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RestoreHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> TemporaryUnlockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RelockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public int? GetActiveCoreSocksPort() => null;
        public string? GetActiveCoreAuthPassword() => null;
        public void Dispose() { }

        private PolicyStateEnvelopeDto BuildEnvelope() => new()
        {
            ActivePolicyJson = JsonSerializer.Serialize(CurrentDoc, UiPolicySynchronizer.CoordinatorJsonOptions),
            DraftPolicyJson = JsonSerializer.Serialize(CurrentDoc, UiPolicySynchronizer.CoordinatorJsonOptions),
            ActiveGeneration = CurrentDoc.Generation,
            RuleApplicationMode = CurrentDoc.RuleApplicationMode
        };
    }

    private sealed class FakeLifecycleOps : ILifecycleSystemOperations
    {
        public bool IsAdministrator => true;
        public void DisableSafetyNet() { }
        public void RestoreSystemProxy() { }
        public void RestoreSystemDnsIfManagedByProxyControl() { }
        public void FlushSystemDnsCache() { }
        public void StopOrphanedManagedProcesses() { }
        public Task CleanupFirewallServiceAndWfpAsync() => Task.CompletedTask;
        public Task RemoveTunAdaptersAsync() => Task.CompletedTask;
        public bool RestoreHostsBaselineFallback() => true;
        public Task<ExitWfpPromptResult> ShowWfpExitPromptAsync(CancellationToken cancellationToken = default) => Task.FromResult(new ExitWfpPromptResult(ExitWfpChoice.DisableWfpAndExit));
        public Task<bool> ShowWfpCleanupFailurePromptAsync(string sanitizedError, CancellationToken cancellationToken = default) => Task.FromResult(false);
        public void ShutdownApplication() { }
        public bool RestartAsAdmin() => true;
        public Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default) => Task.FromResult("Running");
    }

    [Theory]
    [InlineData(TransportMode.Mixed)]
    [InlineData(TransportMode.TunOnly)]
    [InlineData(TransportMode.ProxyOnly)]
    public void Telegram_WhiteList_NormalFirewall_WithAllowOutboundRule_WfpAndCoreRouting(TransportMode transportMode)
    {
        const string telegramExe = @"C:\Users\rinsh\AppData\Roaming\Telegram Desktop\Telegram.exe";
        const string singBoxExe = @"C:\Cores\sing-box.exe";
        const string proxyControlExe = @"C:\App\ProxyControl.exe";

        var profile = new ProxyProfile(
            "p1",
            "xXTeam",
            ProfileProtocol.Https,
            "vpn-http.xxteam.xyz",
            58443,
            IsEnabled: true,
            Username: "u",
            Password: "p",
            UseTls: true);

        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 42,
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = transportMode,
            ListMode = PolicyListMode.WhiteList,
            ActiveCore = CoreEngineKind.SingBox,
            LocalProxyPort = 8000,
            Profiles = new[] { profile },
            FirewallRules = new[]
            {
                new PolicyRule("fw-tg", RuleScopeKind.App, telegramExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Direction: TrafficDirection.Outbound, Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule(EssentialRuleConventions.ProxyControlRuleId, RuleScopeKind.App, proxyControlExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule(EssentialRuleConventions.SingBoxRuleId, RuleScopeKind.App, singBoxExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            }
        };

        FirewallPlanDto fwPlan = FirewallPlanBuilder.Build(policy, new FirewallPlanBuildOptions
        {
            ActiveCoreExePath = singBoxExe,
            ProxyControlExePath = proxyControlExe,
            CoreInternalMixedPort = 10808
        });
        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(fwPlan, fileExists: _ => true);

        bool hasTelegramDirectAllow = compiled.Filters.Any(f =>
            f.Layer == WfpLayerKind.AleAuthConnectV4
            && f.Action == FirewallRuleAction.Allow
            && string.Equals(f.AppPath, telegramExe, StringComparison.OrdinalIgnoreCase)
            && f.RemoteAddress == null);

        if (transportMode == TransportMode.ProxyOnly)
        {
            // In ProxyOnly + Normal, Ticket15f suppresses broad Allow * for third-party apps (only 127.0.0.1:8000 is permitted).
            Assert.False(hasTelegramDirectAllow);
        }
        else
        {
            Assert.True(hasTelegramDirectAllow, $"Expected WFP Allow * for Telegram.exe in {transportMode} + Normal");
            Assert.Contains(compiled.Filters, f =>
                f.Layer == WfpLayerKind.AleAuthConnectV4
                && f.Action == FirewallRuleAction.Allow
                && string.Equals(f.AppPath, singBoxExe, StringComparison.OrdinalIgnoreCase)
                && f.RemoteAddress == null);
        }
    }

    [Fact]
    public void SingBoxConfigGenerator_RestoresOnDiskPathCasing_ForLowercaseFirewallRulePaths()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "pcn-case-" + Guid.NewGuid().ToString("N"));
        string mixedSubDir = Path.Combine(tempDir, "Telegram Desktop");
        Directory.CreateDirectory(mixedSubDir);
        string realExePath = Path.Combine(mixedSubDir, "Telegram.exe");
        File.WriteAllBytes(realExePath, new byte[] { 0x4D, 0x5A });
        string lowerExePath = realExePath.ToLowerInvariant();

        try
        {
            Assert.Equal(realExePath, AppPathMatcher.NormalizeFullPathWithDiskCase(lowerExePath), StringComparer.Ordinal);
            Assert.Equal(@"C:\Apps\NonExistentApp.exe", AppPathMatcher.NormalizeFullPathWithDiskCase(@"C:\Apps\NonExistentApp.exe"), StringComparer.Ordinal);

            var profile = new ProxyProfile(
                "p1",
                "Main",
                ProfileProtocol.Https,
                "203.0.113.10",
                443,
                IsEnabled: true,
                Username: "u",
                Password: "p",
                UseTls: true);

            var policy = PolicyDocument.CreateEmpty() with
            {
                Generation = 1,
                ProtectionMode = FirewallProtectionMode.Normal,
                GlobalTransportMode = TransportMode.Mixed,
                ListMode = PolicyListMode.WhiteList,
                ActiveCore = CoreEngineKind.SingBox,
                Profiles = new[] { profile },
                FirewallRules = new[]
                {
                    new PolicyRule("fw-tg-lower", RuleScopeKind.App, lowerExePath, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Direction: TrafficDirection.Outbound, Origin: PolicyRuleOrigin.Firewall)
                }
            };

            string json = SingBoxConfigGenerator.GenerateTransportConfig(
                profile,
                new SingBoxRuntimeOptions(TransportMode: TransportMode.Mixed),
                policy);

            Assert.Contains(realExePath.Replace("\\", "\\\\"), json, StringComparison.Ordinal);
            Assert.DoesNotContain(lowerExePath.Replace("\\", "\\\\"), json, StringComparison.Ordinal);
        }
        finally
        {
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public void SingBoxAndXray_RestoreOnDiskPathCasing_ForBypassAndRules_AndHandleUncAndMissingPathsSafely()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "pcn-case-17b-" + Guid.NewGuid().ToString("N"));
        string mixedSubDir = Path.Combine(tempDir, "Telegram Desktop");
        string bypassSubDir = Path.Combine(tempDir, "Core Bin");
        Directory.CreateDirectory(mixedSubDir);
        Directory.CreateDirectory(bypassSubDir);
        string realExePath = Path.Combine(mixedSubDir, "Telegram.exe");
        string realBypassPath = Path.Combine(bypassSubDir, "HelperCore.exe");
        File.WriteAllBytes(realExePath, new byte[] { 0x4D, 0x5A });
        File.WriteAllBytes(realBypassPath, new byte[] { 0x4D, 0x5A });

        string lowerExePath = realExePath.ToLowerInvariant();
        string lowerBypassPath = realBypassPath.ToLowerInvariant();

        try
        {
            // UNC and extended UNC paths must be normalized safely without throwing or probing SMB via FindFirstFileW
            string uncPath = @"\\example-server\Share\Apps\Telegram.exe";
            string extendedUncPath = @"\\?\UNC\example-server\Share\Apps\Telegram.exe";
            Assert.Equal(uncPath, AppPathMatcher.NormalizeFullPathWithDiskCase(uncPath), StringComparer.Ordinal);
            Assert.Equal(uncPath, AppPathMatcher.NormalizeFullPathWithDiskCase(extendedUncPath), StringComparer.Ordinal);

            // Non-existent path and wildcard path must fall back cleanly without exceptions
            string missingPath = Path.Combine(tempDir, "MissingFolder", "ghost.exe");
            Assert.Equal(missingPath, AppPathMatcher.NormalizeFullPathWithDiskCase(missingPath), StringComparer.Ordinal);
            string wildcardPath = Path.Combine(tempDir, "Bad*Name", "app.exe");
            Assert.Equal(wildcardPath, AppPathMatcher.NormalizeFullPathWithDiskCase(wildcardPath), StringComparer.Ordinal);

            var profile = new ProxyProfile(
                "p1",
                "Main",
                ProfileProtocol.Https,
                "203.0.113.10",
                443,
                IsEnabled: true,
                Username: "u",
                Password: "p",
                UseTls: true);

            var policy = PolicyDocument.CreateEmpty() with
            {
                Generation = 1,
                ProtectionMode = FirewallProtectionMode.Normal,
                GlobalTransportMode = TransportMode.Mixed,
                ListMode = PolicyListMode.WhiteList,
                ActiveCore = CoreEngineKind.SingBox,
                Profiles = new[] { profile },
                FirewallRules = new[]
                {
                    new PolicyRule("fw-tg-lower", RuleScopeKind.App, lowerExePath, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Direction: TrafficDirection.Outbound, Origin: PolicyRuleOrigin.Firewall)
                }
            };

            string singBoxJson = SingBoxConfigGenerator.GenerateTransportConfig(
                profile,
                new SingBoxRuntimeOptions(
                    TransportMode: TransportMode.Mixed,
                    CoreBypassProcessNames: new[] { lowerBypassPath }),
                policy);

            Assert.Contains(realBypassPath.Replace("\\", "\\\\"), singBoxJson, StringComparison.Ordinal);
            Assert.DoesNotContain(lowerBypassPath.Replace("\\", "\\\\"), singBoxJson, StringComparison.Ordinal);
            Assert.Contains(realExePath.Replace("\\", "\\\\"), singBoxJson, StringComparison.Ordinal);
            Assert.DoesNotContain(lowerExePath.Replace("\\", "\\\\"), singBoxJson, StringComparison.Ordinal);

            string xrayJson = XrayConfigGenerator.GenerateTransportConfig(
                profile,
                new XrayRuntimeOptions(
                    TransportMode: TransportMode.Mixed,
                    CoreBypassProcessNames: new[] { lowerBypassPath }),
                policy with { ActiveCore = CoreEngineKind.Xray });

            string realExeXray = realExePath.Replace('\\', '/');
            string lowerExeXray = lowerExePath.Replace('\\', '/');
            string realBypassXray = realBypassPath.Replace('\\', '/');
            string lowerBypassXray = lowerBypassPath.Replace('\\', '/');

            Assert.Contains(realBypassXray, xrayJson, StringComparison.Ordinal);
            Assert.DoesNotContain(lowerBypassXray, xrayJson, StringComparison.Ordinal);
            Assert.Contains(realExeXray, xrayJson, StringComparison.Ordinal);
            Assert.DoesNotContain(lowerExeXray, xrayJson, StringComparison.Ordinal);
        }
        finally
        {
            TryDeleteDir(tempDir);
        }
    }

    [Theory]
    [InlineData(TransportMode.ProxyOnly, false)]
    [InlineData(TransportMode.Mixed, true)]
    [InlineData(TransportMode.TunOnly, true)]
    public void SingBoxConfigGenerator_SetsAutoDetectInterface_OnlyWhenTunIsActive(TransportMode mode, bool expectedAutoDetect)
    {
        var profile = new ProxyProfile(
            "p1",
            "Main",
            ProfileProtocol.Https,
            "203.0.113.10",
            443,
            IsEnabled: true,
            Username: "u",
            Password: "p",
            UseTls: true);

        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = mode,
            ListMode = PolicyListMode.WhiteList,
            ActiveCore = CoreEngineKind.SingBox,
            Profiles = new[] { profile }
        };

        string json = SingBoxConfigGenerator.GenerateTransportConfig(
            profile,
            new SingBoxRuntimeOptions(TransportMode: mode),
            policy);

        using JsonDocument doc = JsonDocument.Parse(json);
        bool actual = doc.RootElement.GetProperty("route").GetProperty("auto_detect_interface").GetBoolean();
        Assert.Equal(expectedAutoDetect, actual);
    }

    [Fact]
    public void WfpFilterAttributionTracker_PreservesPreviousGenerationReasons_AndSuppressesUnknownDropsWhenDisabled()
    {
        var tracker = new WfpFilterAttributionTracker(maxRetiredEntries: 2);
        tracker.CommitPlan(
            isFirewallDisabled: false,
            new[] { (4211016UL, WfpFilterAttributionTracker.DefaultDenyReason, WfpLayerKind.AleAuthConnectV4) });

        // Simulate re-applying a new plan with multiple active filters exceeding maxRetiredEntries
        tracker.CommitPlan(
            isFirewallDisabled: false,
            new[]
            {
                (4225902UL, WfpFilterAttributionTracker.DefaultDenyReason, WfpLayerKind.AleAuthConnectV4),
                (4225903UL, "SystemExceptionDns", WfpLayerKind.AleAuthConnectV4),
                (4225904UL, "AllowRule", WfpLayerKind.AleAuthConnectV4)
            });

        // Delayed NetEvent for retired filterId must still resolve to DefaultDeny, NOT ExternalOrUnknownReason
        Assert.True(tracker.TryResolveBlockedEvent(4211016UL, out string prevReason, out WfpLayerKind? prevLayer));
        Assert.Equal(WfpFilterAttributionTracker.DefaultDenyReason, prevReason);
        Assert.Equal(WfpLayerKind.AleAuthConnectV4, prevLayer);

        // Active filters remain resolvable even when active count > maxRetiredEntries
        Assert.True(tracker.TryResolveBlockedEvent(4225902UL, out string activeReason, out _));
        Assert.Equal(WfpFilterAttributionTracker.DefaultDenyReason, activeReason);

        // Unknown external filter while firewall is enabled is attributed as ExternalOrUnknownReason
        Assert.True(tracker.TryResolveBlockedEvent(9999999UL, out string unknownReason, out WfpLayerKind? unknownLayer));
        Assert.Equal(WfpFilterAttributionTracker.ExternalOrUnknownReason, unknownReason);
        Assert.Null(unknownLayer);

        // When firewall is disabled, unknown external filter drops must NOT be emitted as ProxyControl blocks
        tracker.CommitPlan(isFirewallDisabled: true);
        Assert.False(tracker.TryResolveBlockedEvent(9999999UL, out _, out _));
        // But delayed event from our own just-removed filter still resolves
        Assert.True(tracker.TryResolveBlockedEvent(4225904UL, out string lastReason, out _));
        Assert.Equal("AllowRule", lastReason);
    }

    [Fact]
    public void WfpFilterAttributionTracker_ReplaceActiveFilters_MovesRemovedOverlaysToArchiveAndKeepsCoreAndNewOverlaysActive()
    {
        var tracker = new WfpFilterAttributionTracker(maxRetiredEntries: 1);
        tracker.CommitPlan(
            isFirewallDisabled: false,
            new[]
            {
                (100UL, WfpFilterAttributionTracker.DefaultDenyReason, WfpLayerKind.AleAuthConnectV4),
                (200UL, "OverlayBlockV1", WfpLayerKind.BlockOverlayV4)
            });

        // Replace overlay 200 -> 300: 200 moves to archive (count=1), 300 enters active
        tracker.ReplaceActiveFilters(
            new[] { 200UL },
            new[] { (300UL, "OverlayBlockV2", WfpLayerKind.BlockOverlayV4) });

        // Both core (100), archived overlay (200), and new overlay (300) still resolve right after swap
        Assert.True(tracker.TryResolveBlockedEvent(100UL, out string coreReason, out WfpLayerKind? coreLayer));
        Assert.Equal(WfpFilterAttributionTracker.DefaultDenyReason, coreReason);
        Assert.Equal(WfpLayerKind.AleAuthConnectV4, coreLayer);

        Assert.True(tracker.TryResolveBlockedEvent(200UL, out string v1Reason, out WfpLayerKind? v1Layer));
        Assert.Equal("OverlayBlockV1", v1Reason);
        Assert.Equal(WfpLayerKind.BlockOverlayV4, v1Layer);

        Assert.True(tracker.TryResolveBlockedEvent(300UL, out string v2Reason, out WfpLayerKind? v2Layer));
        Assert.Equal("OverlayBlockV2", v2Reason);
        Assert.Equal(WfpLayerKind.BlockOverlayV4, v2Layer);

        // Replace overlay 300 -> 400: 300 enters archive and evicts 200 (proves 200 was retired, not still active)
        tracker.ReplaceActiveFilters(
            new[] { 300UL },
            new[] { (400UL, "OverlayBlockV3", WfpLayerKind.BlockOverlayV4) });

        // 200 was evicted from archive -> now resolves as ExternalOrUnknownReason
        Assert.True(tracker.TryResolveBlockedEvent(200UL, out string evictedReason, out WfpLayerKind? evictedLayer));
        Assert.Equal(WfpFilterAttributionTracker.ExternalOrUnknownReason, evictedReason);
        Assert.Null(evictedLayer);

        // 300 is currently in archive
        Assert.True(tracker.TryResolveBlockedEvent(300UL, out string archivedReason, out _));
        Assert.Equal("OverlayBlockV2", archivedReason);

        // Core 100 and new overlay 400 remain active and untouched
        Assert.True(tracker.TryResolveBlockedEvent(100UL, out string coreReasonAfter, out _));
        Assert.Equal(WfpFilterAttributionTracker.DefaultDenyReason, coreReasonAfter);
        Assert.True(tracker.TryResolveBlockedEvent(400UL, out string activeOverlayReason, out _));
        Assert.Equal("OverlayBlockV3", activeOverlayReason);
    }

    [Fact]
    public async Task FirewallMonitor_OneClickAllowInbound_DoesNotCollideWithExistingOutbound_AndLabelsExternalWfp()
    {
        var extEvt = new FirewallMonitorEvent
        {
            ProcessName = "sing-box.exe",
            ProcessPath = @"C:\Cores\sing-box.exe",
            Destination = "172.19.0.2",
            Port = 10006,
            Transport = MonitorTransport.Wfp,
            Direction = TrafficDirection.Outbound,
            Decision = MonitorDecision.BlockedWfp,
            RuleIdOrReason = WfpFilterAttributionTracker.ExternalOrUnknownReason
        };
        Assert.Equal(FirewallMonitorViewModel.GetLocalizedString("Fw_DecisionExternalWfp", string.Empty), extEvt.DecisionDisplay);

        var initialDoc = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = TransportMode.Mixed,
            FirewallRules = new[]
            {
                new PolicyRule("fw-out", RuleScopeKind.App, @"C:\Apps\browser.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Direction: TrafficDirection.Outbound, Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("proxy-both", RuleScopeKind.App, @"C:\Apps\browser.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Direction: TrafficDirection.Both, Origin: PolicyRuleOrigin.Proxy)
            }
        };

        var coordinator = new DelayedCoord(initialDoc, Task.CompletedTask);
        var applier = new CoordinatorFirewallMonitorRuleApplier(coordinator);
        var vm = new FirewallMonitorViewModel(applier);

        var inboundBlockedEvt = new FirewallMonitorEvent
        {
            ProcessName = "browser.exe",
            ProcessPath = @"C:\Apps\browser.exe",
            Destination = "192.168.0.101",
            Port = 5353,
            Transport = MonitorTransport.Wfp,
            Direction = TrafficDirection.Inbound,
            Decision = MonitorDecision.BlockedDefaultDeny,
            RuleIdOrReason = WfpFilterAttributionTracker.DefaultDenyReason
        };

        await vm.ApplyOneClickActionAsync(inboundBlockedEvt, OneClickRuleActionKind.AllowAppDirect);

        Assert.Contains(coordinator.CurrentDoc.FirewallRules!, r => r.RuleId == "fw-out");
        Assert.Contains(coordinator.CurrentDoc.FirewallRules!, r =>
            r.Direction == TrafficDirection.Inbound
            && r.Decision.Action == RouteAction.Direct
            && string.Equals(r.ScopeId, @"C:\Apps\browser.exe", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void UiPolicySynchronizer_WhenDnsProtectionDisabled_IgnoresStaleCustomDnsAndDoh()
    {
        var sync = new UiPolicySynchronizer();
        var config = new AppConfig
        {
            EnableDnsProtection = false,
            DnsHost = "89.36.160.155",
            EnableDoh = true,
            DohEndpoint = "https://cloudflare-dns.com/dns-query"
        };

        var input = new UiPolicySyncInput(
            SelectedFirewallMode: FirewallMode.Normal,
            RoutingMode: ProxyRoutingMode.Mixed,
            LocalProxyPort: 8000,
            UseImmediateRuleReapplyV350: false,
            ActiveCoreEngine: CoreEngineKind.SingBox,
            LocalDnsPort: 53);

        PolicyDocument result = sync.BuildPolicyDocumentFromUi(
            PolicyDocument.CreateEmpty(),
            config,
            Array.Empty<ProxyItem>(),
            input);

        Assert.False(result.EnableLocalDnsProxy);
        Assert.False(result.EnableDoh);
        Assert.NotEqual("89.36.160.155", result.BootstrapDnsServer);
        Assert.True(IPAddress.TryParse(result.BootstrapDnsServer, out _));
    }

    private static void TryDeleteDir(string path)
    {
        if (!Directory.Exists(path)) return;
        try { Directory.Delete(path, true); }
        catch (Exception ex) { System.Diagnostics.Trace.WriteLine($"[Ticket17DiagnosticReproTests] Cleanup skipped for '{path}': {ex.Message}"); }
    }
}
