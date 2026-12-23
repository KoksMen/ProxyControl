using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using ProxyControl.Contracts;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Services;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

[Collection("UiLocalization")]
public sealed class Ticket14aTrafficDirectionVisibilityTests
{
    [Fact]
    public void BlockedConnectionEventDto_And_WfpDirectionHelpers_ResolveAndSerializeInboundAndOutbound()
    {
        var inboundEvent = new BlockedConnectionEventDto
        {
            AppId = @"C:\Apps\server.exe",
            Destination = "198.51.100.10",
            Port = 8080,
            Protocol = "TCP",
            Transport = "WFP",
            Direction = "Inbound",
            ReasonCode = "DefaultDeny",
            Explanation = "WFP ClassifyDrop (Inbound) filterId=42"
        };

        string json = JsonSerializer.Serialize(inboundEvent, IpcFraming.JsonOptions);
        BlockedConnectionEventDto? roundTripped = JsonSerializer.Deserialize<BlockedConnectionEventDto>(json, IpcFraming.JsonOptions);
        Assert.NotNull(roundTripped);
        Assert.Equal("Inbound", roundTripped!.Direction);

        // Explicit FWPM_DIRECTION values from pylorak.Windows.WFP.Interop.FwpmDirection
        Assert.Equal("Inbound", WfpPathAndEndpointHelper.ResolveWfpDirection(0x00003900u, WfpLayerKind.AleAuthConnectV4));
        Assert.Equal("Outbound", WfpPathAndEndpointHelper.ResolveWfpDirection(0x00003901u, WfpLayerKind.AleAuthRecvAcceptV4));

        // Fallback to layer when direction is missing or Forward (0x00003902)
        Assert.Equal("Inbound", WfpPathAndEndpointHelper.ResolveWfpDirection(null, WfpLayerKind.AleAuthRecvAcceptV4));
        Assert.Equal("Inbound", WfpPathAndEndpointHelper.ResolveWfpDirection(null, WfpLayerKind.AleAuthRecvAcceptV6));
        Assert.Equal("Inbound", WfpPathAndEndpointHelper.ResolveWfpDirection(0x00003902u, WfpLayerKind.BlockOverlayInboundV4));
        Assert.Equal("Inbound", WfpPathAndEndpointHelper.ResolveWfpDirection(null, WfpLayerKind.BlockOverlayInboundV6));
        Assert.Equal("Outbound", WfpPathAndEndpointHelper.ResolveWfpDirection(null, WfpLayerKind.AleAuthConnectV4));
        Assert.Equal("Outbound", WfpPathAndEndpointHelper.ResolveWfpDirection(null, WfpLayerKind.AleAuthConnectV6));
        Assert.Equal("Outbound", WfpPathAndEndpointHelper.ResolveWfpDirection(0x00003902u, WfpLayerKind.BlockOverlayV4));
        Assert.Equal("Outbound", WfpPathAndEndpointHelper.ResolveWfpDirection(null, fallbackLayer: null));

        // AppendDirectionToReason must not skip when a rule ID/name happens to contain "inbound"/"both" substrings
        Assert.Equal("ImmediateBlock:inbound-test (Outbound)", WfpPathAndEndpointHelper.AppendDirectionToReason("ImmediateBlock:inbound-test", TrafficDirection.Outbound));
        Assert.Equal("Rule both-hosts (Inbound)", WfpPathAndEndpointHelper.AppendDirectionToReason("Rule both-hosts", TrafficDirection.Inbound));
        Assert.Equal("User rule r1 (Block, Inbound)", WfpPathAndEndpointHelper.AppendDirectionToReason("User rule r1 (Block, Inbound)", TrafficDirection.Inbound));
    }

    [Fact]
    public void CompileFirewallPlan_And_WfpFilterPlanCompiler_IncludeRuleDirectionInDiagnosticReason()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            Groups = new[] { new PolicyGroup("grp-srv", "Servers") },
            Apps = new[]
            {
                new AppPolicyEntry(
                    @"C:\Apps\srv.exe",
                    "srv.exe",
                    new[] { "grp-srv" },
                    DefaultRoute: new RouteDecision(RouteAction.Direct),
                    DefaultRouteDirection: TrafficDirection.Inbound)
            },
            FirewallRules = new[]
            {
                new PolicyRule("app-default-C:\\Apps\\srv.exe", RuleScopeKind.App, @"C:\Apps\srv.exe", DestinationMatchKind.ExactIp, "198.51.100.4", new RouteDecision(RouteAction.Direct), Direction: TrafficDirection.Inbound, Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("r-in", RuleScopeKind.App, @"C:\Apps\srv.exe", DestinationMatchKind.ExactIp, "198.51.100.5", new RouteDecision(RouteAction.Block), Direction: TrafficDirection.Inbound, Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("r-out", RuleScopeKind.App, @"C:\Apps\srv.exe", DestinationMatchKind.ExactIp, "198.51.100.6", new RouteDecision(RouteAction.Direct), Direction: TrafficDirection.Outbound, Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("r-both", RuleScopeKind.Global, null, DestinationMatchKind.ExactIp, "198.51.100.7", new RouteDecision(RouteAction.Block), Direction: TrafficDirection.Both, Origin: PolicyRuleOrigin.Firewall)
            },
            BlockOverlays = new[]
            {
                new BlockOverlayEntry("ov-in", RuleScopeKind.App, @"C:\Apps\srv.exe", DestinationMatchKind.ExactIp, "198.51.100.8", DateTimeOffset.UtcNow, "ImmediateBlock:ov-in", Direction: TrafficDirection.Inbound)
            }
        };

        FirewallPlanDto plan = PolicyCoordinator.CompileFirewallPlan(policy, simulateFailure: false, activeCoreExePath: @"C:\Cores\sing-box.exe");

        FirewallRuleEntryDto rIn = Assert.Single(plan.Rules, r => r.RuleId == "r-in");
        Assert.Contains("Inbound", rIn.Reason, StringComparison.Ordinal);

        FirewallRuleEntryDto rOut = Assert.Single(plan.Rules, r => r.RuleId == "r-out");
        Assert.Contains("Outbound", rOut.Reason, StringComparison.Ordinal);

        FirewallRuleEntryDto rBoth = Assert.Single(plan.Rules, r => r.RuleId == "r-both");
        Assert.Contains("Both", rBoth.Reason, StringComparison.Ordinal);

        FirewallRuleEntryDto appDefault = Assert.Single(plan.Rules, r => r.RuleId == @"app-default-C:\Apps\srv.exe");
        Assert.Contains("Inbound", appDefault.Reason, StringComparison.Ordinal);

        FirewallRuleEntryDto ovIn = Assert.Single(plan.BlockOverlayRules, r => r.RuleId == "ov-in");
        Assert.Contains("Inbound", ovIn.Reason, StringComparison.Ordinal);

        // Also verify WfpFilterPlanCompiler includes direction when given a direct FirewallRuleEntryDto without direction in Reason
        var directPlan = new FirewallPlanDto
        {
            Generation = 1,
            ProtectionMode = FirewallMode.Normal,
            Rules = new List<FirewallRuleEntryDto>
            {
                new FirewallRuleEntryDto
                {
                    RuleId = "direct-in",
                    Action = FirewallRuleAction.Block,
                    Direction = TrafficDirection.Inbound,
                    ScopeKind = FirewallRuleScopeKind.Global,
                    DestinationPattern = "203.0.113.5",
                    Reason = "CustomBlock"
                }
            },
            BlockOverlayRules = new List<FirewallRuleEntryDto>
            {
                new FirewallRuleEntryDto
                {
                    RuleId = "direct-ov-in",
                    Action = FirewallRuleAction.Block,
                    Direction = TrafficDirection.Inbound,
                    ScopeKind = FirewallRuleScopeKind.Global,
                    DestinationPattern = "203.0.113.6",
                    IsBlockOverlay = true,
                    Reason = string.Empty
                }
            }
        };

        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(directPlan, fileExists: _ => true);
        WfpFilterSpec ruleSpec = Assert.Single(compiled.Filters, f => f.Name.Contains("direct-in", StringComparison.Ordinal));
        Assert.Contains("Inbound", ruleSpec.Reason, StringComparison.Ordinal);

        WfpFilterSpec ovSpec = Assert.Single(compiled.Filters, f => f.Name.Contains("direct-ov-in", StringComparison.Ordinal));
        Assert.Contains("Inbound", ovSpec.Reason, StringComparison.Ordinal);
    }

    private sealed class StubMonitorRuleApplier : IFirewallMonitorRuleApplier
    {
        public Task ApplyRuleAsync(FirewallMonitorRuleRequest request, CancellationToken cancellationToken = default)
            => Task.CompletedTask;
    }

    [Fact]
    public void FirewallMonitorViewModel_FiltersByDirection_AndPreservesDistinctDirectionsWhenDeduplicating()
    {
        var vm = new FirewallMonitorViewModel(new StubMonitorRuleApplier());
        var now = DateTimeOffset.UtcNow;

        Assert.Equal(new[] { "All", "Outbound", "Inbound" }, vm.AvailableDirectionFilters);
        Assert.Equal("All", vm.SelectedDirectionFilter);

        vm.IngestEvent(new FirewallMonitorEvent
        {
            Id = "out-1",
            TimestampUtc = now.AddSeconds(-2),
            ProcessName = "server.exe",
            Destination = "198.51.100.10",
            Port = 8080,
            Transport = MonitorTransport.Wfp,
            Decision = MonitorDecision.BlockedWfp,
            Direction = TrafficDirection.Outbound,
            RuleIdOrReason = "DefaultDeny: WFP ClassifyDrop (Outbound) filterId=1"
        });

        vm.IngestEvent(new FirewallMonitorEvent
        {
            Id = "in-1",
            TimestampUtc = now.AddSeconds(-1),
            ProcessName = "server.exe",
            Destination = "198.51.100.10",
            Port = 8080,
            Transport = MonitorTransport.Wfp,
            Decision = MonitorDecision.BlockedWfp,
            Direction = TrafficDirection.Inbound,
            RuleIdOrReason = "DefaultDeny: WFP ClassifyDrop (Inbound) filterId=2"
        });

        // HideDuplicates = true by default must NOT collapse Inbound into Outbound
        Assert.Equal(2, vm.FilteredEvents.Count);
        Assert.Contains(vm.FilteredEvents, e => e.Direction == TrafficDirection.Outbound);
        Assert.Contains(vm.FilteredEvents, e => e.Direction == TrafficDirection.Inbound);

        vm.SelectedDirectionFilter = "Inbound";
        FirewallMonitorEvent onlyIn = Assert.Single(vm.FilteredEvents);
        Assert.Equal("in-1", onlyIn.Id);
        Assert.Equal(TrafficDirection.Inbound, onlyIn.Direction);

        vm.SelectedDirectionFilter = "Outbound";
        FirewallMonitorEvent onlyOut = Assert.Single(vm.FilteredEvents);
        Assert.Equal("out-1", onlyOut.Id);
        Assert.Equal(TrafficDirection.Outbound, onlyOut.Direction);

        vm.SelectedDirectionFilter = "All";
        Assert.Equal(2, vm.FilteredEvents.Count);
    }

    private sealed class MinimalLifecycleOps : ILifecycleSystemOperations
    {
        public bool IsAdministrator => false;
        public void DisableSafetyNet() { }
        public void RestoreSystemProxy() { }
        public void RestoreSystemDnsIfManagedByProxyControl() { }
        public void FlushSystemDnsCache() { }
        public void StopOrphanedManagedProcesses() { }
        public Task CleanupFirewallServiceAndWfpAsync() => Task.CompletedTask;
        public Task RemoveTunAdaptersAsync() => Task.CompletedTask;
        public bool RestoreHostsBaselineFallback() => false;
        public Task<ExitWfpPromptResult> ShowWfpExitPromptAsync(CancellationToken cancellationToken = default) => Task.FromResult(new ExitWfpPromptResult(ExitWfpChoice.DisableWfpAndExit));
        public Task<bool> ShowWfpCleanupFailurePromptAsync(string sanitizedError, CancellationToken cancellationToken = default) => Task.FromResult(false);
        public void ShutdownApplication() { }
        public bool RestartAsAdmin() => false;
        public Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default)
            => Task.FromResult("Running");
    }

    private sealed class StubBlockedEventsCoordinator : INetworkCoordinator
    {
        private readonly IReadOnlyList<BlockedConnectionEventDto> _events;
        private readonly PolicyDocument _doc;

        public StubBlockedEventsCoordinator(IReadOnlyList<BlockedConnectionEventDto> events, PolicyDocument? doc = null)
        {
            _events = events;
            _doc = doc ?? PolicyDocument.CreateEmpty();
        }

        public PolicySimulateRequestDto? LastSimulateRequest { get; private set; }

        public event Action? PolicyChanged { add { } remove { } }
        public int LocalProxyPort { get; set; } = 8000;
        public int LocalDnsPort => 5353;
        public RuleApplicationMode RuleApplicationMode { get; set; } = RuleApplicationMode.PendingRestart;
        public bool HasActivePolicy => true;
        public FirewallMode ActiveProtectionMode => FirewallMode.Normal;
        public string? GetActiveCoreAuthPassword() => null;

        public Task<IReadOnlyList<BlockedConnectionEventDto>> GetBlockedEventsAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(_events);

        public Task<IReadOnlyList<CoreConnectionLogDto>> GetRecentCoreConnectionLogsAsync(long afterSequence = 0, DateTimeOffset? sinceUtc = null, CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyList<CoreConnectionLogDto>>(Array.Empty<CoreConnectionLogDto>());
        public Task RecordBlockedEventAsync(BlockedConnectionEventDto blockedEvent, CancellationToken cancellationToken = default)
            => Task.CompletedTask;

        public Task<PolicyStateEnvelopeDto> InitializeAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(new PolicyStateEnvelopeDto());

        public Task<PolicyStateEnvelopeDto> GetPolicyStateAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(new PolicyStateEnvelopeDto
            {
                ActivePolicyJson = JsonSerializer.Serialize(_doc, PolicyStore.JsonOptions),
                DraftPolicyJson = JsonSerializer.Serialize(_doc, PolicyStore.JsonOptions)
            });

        public Task<PolicyStateEnvelopeDto> SaveDraftAsync(PolicySaveRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
            => GetPolicyStateAsync(cancellationToken);

        public Task<PolicyApplyResponseDto> ApplyAndRestartAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new PolicyApplyResponseDto { Success = true });

        public Task<PolicyApplyResponseDto> ApplyFirewallOnlyAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new PolicyApplyResponseDto { Success = true });

        public CoordinatorSimulationResultDto EvaluateConnection(PolicySimulateRequestDto request)
        {
            LastSimulateRequest = request;
            var zone = Enum.TryParse<NetworkZone>(request.Zone, true, out var z) ? z : NetworkZone.Internet;
            var dir = Enum.TryParse<TrafficDirection>(request.Direction, true, out var d) ? d : TrafficDirection.Outbound;
            var res = new ProxyControl.Policy.PolicyEvaluator(_doc).Evaluate(
                new ConnectionQuery(request.AppId ?? string.Empty, request.Destination ?? string.Empty, zone, request.ViaLocalProxyEndpoint, dir));
            return new CoordinatorSimulationResultDto
            {
                Action = res.Action.ToString(),
                ReasonCode = res.ReasonCode,
                Explanation = res.Explanation,
                WinningLevel = (int)res.WinningLevel,
                WinningRuleId = res.WinningRuleId
            };
        }

        public string EvaluateDomainAction(string domain) => "Block";
        public Task<CoordinatorActionResultDto> ImportShareUriAsync(ImportUriRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<CoordinatorActionResultDto> ImportSubscriptionAsync(ImportSubscriptionRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<CoordinatorActionResultDto> AddAndFetchSubscriptionUrlAsync(AddSubscriptionUrlRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<CoordinatorActionResultDto> RefreshAllSubscriptionsAsync(string? correlationId = null, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<PolicyStateEnvelopeDto> StopProtectionAsync(ProtectionStopRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<NetworkServiceStatusDto> GetStatusAsync(string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new NetworkServiceStatusDto());
        public int? GetActiveCoreSocksPort() => null;
        public Task<HostsStatusDto?> GetHostsStatusAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> ApproveHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> SetHostsPolicyAsync(SetHostsPolicyRequestDto request, CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RestoreHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> TemporaryUnlockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RelockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public void Dispose() { }
    }

    [Fact]
    public async Task MainViewModel_RefreshWfpBlockedEvents_PreservesDirectionInLogsAndMonitor_AndFiltersLogsByDirection()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-14a-logs-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var now = DateTimeOffset.UtcNow;
            var coordinator = new StubBlockedEventsCoordinator(new[]
            {
                new BlockedConnectionEventDto
                {
                    TimestampUtc = now.AddSeconds(-2),
                    AppId = @"C:\Apps\server.exe",
                    Destination = "198.51.100.10",
                    Port = 8080,
                    Protocol = "TCP",
                    Transport = "WFP",
                    Direction = "Outbound",
                    ReasonCode = "DefaultDeny",
                    Explanation = "WFP ClassifyDrop (Outbound) filterId=10"
                },
                new BlockedConnectionEventDto
                {
                    TimestampUtc = now.AddSeconds(-1),
                    AppId = @"C:\Apps\server.exe",
                    Destination = "198.51.100.10",
                    Port = 8080,
                    Protocol = "TCP",
                    Transport = "WFP",
                    Direction = "Inbound",
                    ReasonCode = "DefaultDeny",
                    Explanation = "WFP ClassifyDrop (Inbound) filterId=11"
                }
            });

            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coordinator, settingsSvc, new MinimalLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                System.Windows.Data.BindingOperations.EnableCollectionSynchronization(vm.Logs, new object());

                await vm.RefreshWfpBlockedEventsAsync();
                vm.FlushPendingBatch();
                vm.FirewallMonitorVm.FlushPendingEvents();

                Assert.Equal(new[] { "All", "Outbound", "Inbound" }, vm.LogDirectionFilters);
                Assert.Equal("All", vm.LogDirectionFilter);

                Assert.Equal(2, vm.Logs.Count);
                Assert.Contains(vm.Logs, l => l.Direction == TrafficDirection.Outbound && l.IsWfpBlocked);
                Assert.Contains(vm.Logs, l => l.Direction == TrafficDirection.Inbound && l.IsWfpBlocked);

                Assert.Equal(2, vm.FirewallMonitorVm.FilteredEvents.Count);
                Assert.Contains(vm.FirewallMonitorVm.FilteredEvents, e => e.Direction == TrafficDirection.Outbound);
                Assert.Contains(vm.FirewallMonitorVm.FilteredEvents, e => e.Direction == TrafficDirection.Inbound);

                vm.LogDirectionFilter = "Inbound";
                var inboundVisible = vm.LogsView.Cast<ConnectionLog>().ToList();
                Assert.Single(inboundVisible);
                Assert.Equal(TrafficDirection.Inbound, inboundVisible[0].Direction);

                vm.LogDirectionFilter = "Outbound";
                var outboundVisible = vm.LogsView.Cast<ConnectionLog>().ToList();
                Assert.Single(outboundVisible);
                Assert.Equal(TrafficDirection.Outbound, outboundVisible[0].Direction);

                vm.ClearLogFiltersCommand.Execute(null);
                Assert.Equal("All", vm.LogDirectionFilter);
                Assert.Equal(2, vm.LogsView.Cast<ConnectionLog>().Count());
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            try
            {
                if (Directory.Exists(tempDir))
                {
                    Directory.Delete(tempDir, recursive: true);
                }
            }
            catch (IOException ex)
            {
                System.Diagnostics.Trace.WriteLine($"Cleanup skipped for '{tempDir}': {ex.Message}");
            }
        }
    }

    [Fact]
    public void RealWfpEnforcer_OnWfpNetEvent_WiresDirectionAndLayerFallback()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !File.Exists(Path.Combine(dir.FullName, "ProxyControl.Next.sln")))
        {
            dir = dir.Parent;
        }
        Assert.NotNull(dir);

        string source = File.ReadAllText(Path.Combine(dir!.FullName, "src", "ProxyControl.Firewall.Service", "RealWfpEnforcer.cs"));
        Assert.Contains("WfpPathAndEndpointHelper.ResolveWfpDirection", source, StringComparison.Ordinal);
        Assert.Contains("out WfpLayerKind? fallbackLayer", source, StringComparison.Ordinal);
        Assert.Contains("Direction = direction", source, StringComparison.Ordinal);
    }

    [Fact]
    public void RulesNextViewModel_SimulatorDirection_PropagatesToPolicyEvaluator_ForInboundAndOutbound()
    {
        var originalUiCulture = System.Globalization.CultureInfo.CurrentUICulture;
        var originalCulture = System.Globalization.CultureInfo.CurrentCulture;
        try
        {
            System.Globalization.CultureInfo.CurrentUICulture = new System.Globalization.CultureInfo("en-US");
            System.Globalization.CultureInfo.CurrentCulture = new System.Globalization.CultureInfo("en-US");
            App.LoadLocalizationResources();

            var doc = PolicyDocument.CreateEmpty() with
            {
                Generation = 1,
                ProtectionMode = FirewallProtectionMode.Normal,
                FirewallRules = new[]
                {
                    new PolicyRule(
                        "fw-allow-in-server",
                        RuleScopeKind.App,
                        @"C:\Apps\server.exe",
                        DestinationMatchKind.Any,
                        "*",
                        new RouteDecision(RouteAction.Direct),
                        Direction: TrafficDirection.Inbound,
                        Origin: PolicyRuleOrigin.Firewall)
                },
                ProxyRules = new[]
                {
                    new PolicyRule(
                        "allow-in-server",
                        RuleScopeKind.App,
                        @"C:\Apps\server.exe",
                        DestinationMatchKind.Any,
                        "*",
                        new RouteDecision(RouteAction.Direct),
                        Direction: TrafficDirection.Inbound,
                        Origin: PolicyRuleOrigin.Proxy)
                }
            };

            var coordinator = new StubBlockedEventsCoordinator(Array.Empty<BlockedConnectionEventDto>(), doc);
            using var vm = new RulesNextViewModel(coordinator)
            {
                SimulatorAppId = @"C:\Apps\server.exe",
                SimulatorDestination = "198.51.100.10",
                SimulatorZone = "Internet",
                SimulatorViaLocalProxyEndpoint = false
            };

            Assert.Equal(new[] { "Outbound", "Inbound" }, vm.AvailableSimulatorDirections);
            Assert.Equal("Outbound", vm.SimulatorDirection);

            vm.RunSimulation();
            Assert.NotNull(coordinator.LastSimulateRequest);
            Assert.Equal("Outbound", coordinator.LastSimulateRequest!.Direction);
            Assert.NotNull(vm.SimulationResult);
            Assert.Equal("Block", vm.SimulationResult!.Action);
            Assert.Equal("DefaultDeny", vm.SimulationResult.ReasonCode);
            Assert.Contains("Outbound", vm.SimulationDirectionText, StringComparison.Ordinal);

            vm.SimulatorDirection = "Inbound";
            vm.RunSimulation();
            Assert.Equal("Inbound", coordinator.LastSimulateRequest!.Direction);
            Assert.Equal("Direct", vm.SimulationResult!.Action);
            Assert.Equal("allow-in-server", vm.SimulationResult.WinningRuleId);
            Assert.Contains("Inbound", vm.SimulationDirectionText, StringComparison.Ordinal);

            // Verify Russian localization updates SimulationDirectionText dynamically
            System.Globalization.CultureInfo.CurrentUICulture = new System.Globalization.CultureInfo("ru-RU");
            System.Globalization.CultureInfo.CurrentCulture = new System.Globalization.CultureInfo("ru-RU");
            App.LoadLocalizationResources();

            Assert.Contains("Направление:", vm.SimulationDirectionText, StringComparison.Ordinal);
            Assert.Contains("Входящий", vm.SimulationDirectionText, StringComparison.Ordinal);
        }
        finally
        {
            System.Globalization.CultureInfo.CurrentUICulture = originalUiCulture;
            System.Globalization.CultureInfo.CurrentCulture = originalCulture;
            App.LoadLocalizationResources();
        }
    }
}
