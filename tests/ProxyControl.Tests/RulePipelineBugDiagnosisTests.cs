using System.Text.Json;
using System.Text.Json.Nodes;
using ProxyControl.Contracts;
using ProxyControl.Cores;
using ProxyControl.Domain;
using ProxyControl.Network.Service;
using ProxyControl.Policy;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

public sealed class RulePipelineBugDiagnosisTests
{
    private sealed class CapturingCoordinator : INetworkCoordinator
    {
        public PolicyDocument CurrentDoc { get; set; } = PolicyDocument.CreateEmpty();
        public List<PolicyDocument> SavedDrafts { get; } = new();
        public int ApplyAndRestartCount { get; private set; }

        public event Action? PolicyChanged;
        public int LocalProxyPort { get; set; } = 8000;
        public int LocalDnsPort => 5353;
        public RuleApplicationMode RuleApplicationMode { get; set; } = RuleApplicationMode.ImmediateV350;
        public bool HasActivePolicy => true;
        public FirewallMode ActiveProtectionMode => FirewallMode.Normal;
        public int? GetActiveCoreSocksPort() => 18080;
        public string? GetActiveCoreAuthPassword() => "test-auth";

        public Task<PolicyStateEnvelopeDto> InitializeAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(BuildEnvelope());

        public Task<PolicyStateEnvelopeDto> GetPolicyStateAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(BuildEnvelope());

        public Task<PolicyStateEnvelopeDto> SaveDraftAsync(PolicySaveRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            var doc = JsonSerializer.Deserialize<PolicyDocument>(request.PolicyJson, IpcFraming.JsonOptions)!;
            CurrentDoc = doc;
            SavedDrafts.Add(doc);
            PolicyChanged?.Invoke();
            return Task.FromResult(BuildEnvelope());
        }

        public Task<PolicyApplyResponseDto> ApplyAndRestartAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            ApplyAndRestartCount++;
            return Task.FromResult(new PolicyApplyResponseDto { Success = true, State = BuildEnvelope() });
        }

        public Task<PolicyApplyResponseDto> ApplyFirewallOnlyAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default) =>
            Task.FromResult(new PolicyApplyResponseDto { Success = true, State = BuildEnvelope() });

        public CoordinatorSimulationResultDto EvaluateConnection(PolicySimulateRequestDto request) => new();
        public string EvaluateDomainAction(string domain) => "Block";

        public Task<CoordinatorActionResultDto> ImportShareUriAsync(ImportUriRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) =>
            Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildEnvelope() });

        public Task<CoordinatorActionResultDto> ImportSubscriptionAsync(ImportSubscriptionRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) =>
            Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildEnvelope() });

        public Task<CoordinatorActionResultDto> AddAndFetchSubscriptionUrlAsync(AddSubscriptionUrlRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) =>
            Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildEnvelope() });

        public Task<CoordinatorActionResultDto> RefreshAllSubscriptionsAsync(string? correlationId = null, CancellationToken cancellationToken = default) =>
            Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildEnvelope() });

        public Task<PolicyStateEnvelopeDto> StopProtectionAsync(ProtectionStopRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) =>
            Task.FromResult(BuildEnvelope());

        public Task<NetworkServiceStatusDto> GetStatusAsync(string? correlationId = null, CancellationToken cancellationToken = default) =>
            Task.FromResult(new NetworkServiceStatusDto());

        public Task<IReadOnlyList<BlockedConnectionEventDto>> GetBlockedEventsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<BlockedConnectionEventDto>>(Array.Empty<BlockedConnectionEventDto>());

        public Task<IReadOnlyList<CoreConnectionLogDto>> GetRecentCoreConnectionLogsAsync(long afterSequence = 0, DateTimeOffset? sinceUtc = null, CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyList<CoreConnectionLogDto>>(Array.Empty<CoreConnectionLogDto>());
        public Task RecordBlockedEventAsync(BlockedConnectionEventDto blockedEvent, CancellationToken cancellationToken = default) =>
            Task.CompletedTask;

        public Task<HostsStatusDto?> GetHostsStatusAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<HostsStatusDto?>(new HostsStatusDto());

        public Task<HostsStatusDto?> ApproveHostsBaselineAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<HostsStatusDto?>(new HostsStatusDto());

        public Task<HostsStatusDto?> SetHostsPolicyAsync(SetHostsPolicyRequestDto request, CancellationToken cancellationToken = default) =>
            Task.FromResult<HostsStatusDto?>(new HostsStatusDto());

        public Task<HostsStatusDto?> RestoreHostsBaselineAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<HostsStatusDto?>(new HostsStatusDto());

        public Task<HostsStatusDto?> TemporaryUnlockHostsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<HostsStatusDto?>(new HostsStatusDto());

        public Task<HostsStatusDto?> RelockHostsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<HostsStatusDto?>(new HostsStatusDto());

        public void Dispose() { }

        private PolicyStateEnvelopeDto BuildEnvelope() => new()
        {
            DraftPolicyJson = JsonSerializer.Serialize(CurrentDoc, IpcFraming.JsonOptions),
            ActivePolicyJson = JsonSerializer.Serialize(CurrentDoc, IpcFraming.JsonOptions)
        };
    }

    [Fact]
    public async Task Bug1_AllowLanOnly_MustSetLanOnlyTrue_AndBlockInternetDestinations()
    {
        var coord = new CapturingCoordinator();
        var applier = new CoordinatorFirewallMonitorRuleApplier(coord);
        var vm = new FirewallMonitorViewModel(applier);

        var evt = new FirewallMonitorEvent
        {
            ProcessName = "curl.exe",
            ProcessPath = @"C:\Windows\System32\curl.exe",
            Destination = "192.168.1.50",
            Transport = MonitorTransport.Wfp,
            Decision = MonitorDecision.BlockedDefaultDeny
        };

        await vm.ApplyOneClickActionAsync(evt, OneClickRuleActionKind.AllowLanOnly);

        PolicyRule rule = Assert.Single(coord.CurrentDoc.FirewallRules!);
        Assert.True(rule.Decision.LanOnly, "AllowLanOnly must set Decision.LanOnly = true.");
        Assert.Equal(DestinationMatchKind.Any, rule.MatchKind);

        var evaluator = new PolicyEvaluator(coord.CurrentDoc);
        var internetEval = evaluator.Evaluate(new ConnectionQuery(@"C:\Windows\System32\curl.exe", "1.1.1.1", NetworkZone.Internet));
        Assert.Equal(RouteAction.Block, internetEval.Action);
    }

    [Fact]
    public async Task Bug2_AllowAppProxy_MustSetMatchKindAny_NotExactDomainWildcard()
    {
        var profile = new ProxyProfile("p1", "TestProxy", ProfileProtocol.VLess, "203.0.113.10", 443);
        var coord = new CapturingCoordinator
        {
            CurrentDoc = PolicyDocument.CreateEmpty() with
            {
                Profiles = new[] { profile },
                DefaultProxyProfileId = "p1"
            }
        };
        var applier = new CoordinatorFirewallMonitorRuleApplier(coord);
        var vm = new FirewallMonitorViewModel(applier);

        var evt = new FirewallMonitorEvent
        {
            ProcessName = "curl.exe",
            ProcessPath = @"C:\Windows\System32\curl.exe",
            Destination = "93.184.216.34",
            Transport = MonitorTransport.Wfp,
            Decision = MonitorDecision.BlockedDefaultDeny
        };

        await vm.ApplyOneClickActionAsync(evt, OneClickRuleActionKind.AllowAppProxy);

        PolicyRule fwRule = Assert.Single(coord.CurrentDoc.FirewallRules!);
        Assert.Equal(DestinationMatchKind.Any, fwRule.MatchKind);
        Assert.Equal("*", fwRule.DestinationPattern);
        Assert.Equal(RouteAction.Direct, fwRule.Decision.Action);

        PolicyRule proxyRule = Assert.Single(coord.CurrentDoc.ProxyRules!);
        Assert.Equal(DestinationMatchKind.Any, proxyRule.MatchKind);
        Assert.Equal("*", proxyRule.DestinationPattern);
        Assert.Equal(RouteAction.Proxy, proxyRule.Decision.Action);

        var evaluator = new PolicyEvaluator(coord.CurrentDoc);
        var eval = evaluator.Evaluate(new ConnectionQuery(@"C:\Windows\System32\curl.exe", "example.com", NetworkZone.Internet));
        Assert.Equal(RouteAction.Proxy, eval.Action);
    }

    [Fact]
    public async Task Bug3_AllowDomainDirect_WithIpDestination_MustUseExactIp_AndCompileWfpFilter()
    {
        var coord = new CapturingCoordinator();
        var applier = new CoordinatorFirewallMonitorRuleApplier(coord);
        var vm = new FirewallMonitorViewModel(applier);

        var evt = new FirewallMonitorEvent
        {
            ProcessName = "curl.exe",
            ProcessPath = @"C:\Windows\System32\curl.exe",
            Destination = "93.184.216.34",
            Transport = MonitorTransport.Wfp,
            Decision = MonitorDecision.BlockedDefaultDeny
        };

        await vm.ApplyOneClickActionAsync(evt, OneClickRuleActionKind.AllowDomainDirect);

        PolicyRule rule = Assert.Single(coord.CurrentDoc.FirewallRules!);
        Assert.Equal(DestinationMatchKind.ExactIp, rule.MatchKind);
        Assert.Single(coord.CurrentDoc.ProxyRules!);

        FirewallPlanDto plan = PolicyCoordinator.CompileFirewallPlan(
            coord.CurrentDoc,
            simulateFailure: false,
            activeCoreExePath: @"C:\app\cores\sing-box.exe");
        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);

        Assert.Contains(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && f.RemoteAddress == "93.184.216.34");
    }

    [Fact]
    public void Bug4_CompileFirewallPlan_DomainProfileHost_MustNotFailCoreBootstrapValidation()
    {
        var profile = new ProxyProfile(
            ProfileId: "p-domain",
            Name: "DomainVless",
            Protocol: ProfileProtocol.VLess,
            Host: "localhost",
            Port: 443,
            Password: "11111111-1111-1111-1111-111111111111",
            Encryption: "none");

        var policy = new PolicyDocument(
            SchemaVersion: 1,
            Generation: 1,
            PolicyId: "pol-domain",
            ProtectionMode: FirewallProtectionMode.Normal,
            GlobalTransportMode: TransportMode.Mixed,
            GlobalDefaultRoute: new RouteDecision(RouteAction.Proxy, "p-domain"),
            Profiles: new[] { profile },
            Groups: Array.Empty<PolicyGroup>(),
            Apps: Array.Empty<AppPolicyEntry>(),
            Rules: Array.Empty<PolicyRule>(),
            BlockOverlays: Array.Empty<BlockOverlayEntry>());

        FirewallPlanDto plan = PolicyCoordinator.CompileFirewallPlan(
            policy,
            simulateFailure: false,
            activeCoreExePath: @"C:\app\cores\sing-box.exe");
        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);

        Assert.Equal(0, compiled.RejectedCoreRuleCount);
        Assert.Contains(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && string.Equals(f.AppPath, @"C:\app\cores\sing-box.exe", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Bug5_CompileFirewallPlan_MustEmitDiagnosticOrResolve_WhenAppRulePathInvalidOrDomainUnresolvable()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Normal,
            Rules = new[]
            {
                new PolicyRule("r-nonrooted", RuleScopeKind.App, "Telegram.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct)),
                new PolicyRule("r-domain-direct", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Direct))
            }
        };

        FirewallPlanDto plan = PolicyCoordinator.CompileFirewallPlan(
            policy,
            simulateFailure: false,
            activeCoreExePath: @"C:\app\cores\sing-box.exe");
        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: p => p.EndsWith("sing-box.exe", StringComparison.OrdinalIgnoreCase));

        Assert.NotEmpty(compiled.Diagnostics);
    }

    [Fact]
    public void Bug6_SingBox_WithAllowAppProxyWithoutProfileId_MustUseFirstValidProxyOutbound()
    {
        var profile = new ProxyProfile(
            ProfileId: "p1",
            Name: "TestVless",
            Protocol: ProfileProtocol.VLess,
            Host: "203.0.113.10",
            Port: 443,
            Password: "11111111-1111-1111-1111-111111111111",
            Encryption: "none");

        var rule = new PolicyRule(
            "monitor-app-proxy",
            RuleScopeKind.App,
            @"C:\Windows\System32\curl.exe",
            DestinationMatchKind.Any,
            "*",
            new RouteDecision(RouteAction.Proxy, null));

        var policy = new PolicyDocument(
            SchemaVersion: 1,
            Generation: 1,
            PolicyId: "pol-sb",
            ProtectionMode: FirewallProtectionMode.Normal,
            GlobalTransportMode: TransportMode.Mixed,
            GlobalDefaultRoute: new RouteDecision(RouteAction.Proxy, "p1"),
            Profiles: new[] { profile },
            Groups: Array.Empty<PolicyGroup>(),
            Apps: Array.Empty<AppPolicyEntry>(),
            Rules: new[] { rule },
            BlockOverlays: Array.Empty<BlockOverlayEntry>());

        string json = SingBoxConfigGenerator.GenerateTransportConfig(
            profile,
            new SingBoxRuntimeOptions(TransportMode: TransportMode.Mixed),
            policy);

        JsonNode? root = JsonNode.Parse(json);
        JsonArray? outbounds = root?["outbounds"]?.AsArray();
        JsonArray? rules = root?["route"]?["rules"]?.AsArray();
        Assert.NotNull(outbounds);
        Assert.NotNull(rules);

        var outboundTags = outbounds!.Select(o => o?["tag"]?.GetValue<string>()).Where(t => t != null).ToHashSet();
        JsonNode? appRule = rules!.FirstOrDefault(r => r?["process_path"] != null);
        Assert.NotNull(appRule);
        string? targetOutbound = appRule!["outbound"]?.GetValue<string>();
        Assert.NotNull(targetOutbound);
        Assert.Contains(targetOutbound, outboundTags);
        Assert.Null(appRule["domain"]);
    }

    [Fact]
    public void Bug7_SingBox_SpecificAppBlockAddedAfterBroadAppAllow_MustComeFirst()
    {
        var profile = new ProxyProfile(
            ProfileId: "p1",
            Name: "TestVless",
            Protocol: ProfileProtocol.VLess,
            Host: "203.0.113.10",
            Port: 443,
            Password: "11111111-1111-1111-1111-111111111111",
            Encryption: "none");

        var broadRule = new PolicyRule(
            "r-broad",
            RuleScopeKind.App,
            @"C:\Windows\System32\curl.exe",
            DestinationMatchKind.Any,
            "*",
            new RouteDecision(RouteAction.Proxy, "p1"));

        var specificBlock = new PolicyRule(
            "r-specific-block",
            RuleScopeKind.App,
            @"C:\Windows\System32\curl.exe",
            DestinationMatchKind.ExactDomain,
            "evil.example.com",
            new RouteDecision(RouteAction.Block));

        var policy = new PolicyDocument(
            SchemaVersion: 1,
            Generation: 1,
            PolicyId: "pol-order",
            ProtectionMode: FirewallProtectionMode.Normal,
            GlobalTransportMode: TransportMode.Mixed,
            GlobalDefaultRoute: new RouteDecision(RouteAction.Proxy, "p1"),
            Profiles: new[] { profile },
            Groups: Array.Empty<PolicyGroup>(),
            Apps: Array.Empty<AppPolicyEntry>(),
            Rules: Array.Empty<PolicyRule>(),
            FirewallRules: new[]
            {
                new PolicyRule("fw-curl", RuleScopeKind.App, @"C:\Windows\System32\curl.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules: new[] { broadRule with { Origin = PolicyRuleOrigin.Proxy }, specificBlock with { Origin = PolicyRuleOrigin.Proxy } },
            BlockOverlays: Array.Empty<BlockOverlayEntry>());

        string json = SingBoxConfigGenerator.GenerateTransportConfig(
            profile,
            new SingBoxRuntimeOptions(TransportMode: TransportMode.Mixed),
            policy);

        JsonNode? root = JsonNode.Parse(json);
        var rules = root!["route"]!["rules"]!.AsArray()
            .Where(r => r?["process_path"] != null && r["process_path"]![0]?.GetValue<string>() == @"C:\Windows\System32\curl.exe")
            .ToList();

        Assert.Equal(2, rules.Count);
        Assert.Equal("block", rules[0]!["outbound"]?.GetValue<string>());
        Assert.Equal("proxy", rules[1]!["outbound"]?.GetValue<string>());
    }

    [Fact]
    public void Bug8_CompileFirewallPlan_IncludesCoreMixedLoopbackForProxyControl_AndTcpDns()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Normal,
            EnabledSystemExceptions = new[] { FirewallSystemException.Dns }
        };

        FirewallPlanDto plan = PolicyCoordinator.CompileFirewallPlan(
            policy,
            simulateFailure: false,
            activeCoreExePath: @"C:\app\cores\sing-box.exe",
            coreInternalMixedPort: 18080,
            proxyControlExePath: @"C:\app\ProxyControl.exe");

        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);

        Assert.Contains(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && f.AppPath == @"C:\app\ProxyControl.exe"
            && f.RemoteAddress == "127.0.0.1"
            && f.RemotePort == 18080);

        Assert.Contains(compiled.Filters, f =>
            f.Reason == "SystemExceptionDns"
            && f.Protocol == WfpIpProtocol.Tcp
            && f.RemotePort == 53);
    }
}
