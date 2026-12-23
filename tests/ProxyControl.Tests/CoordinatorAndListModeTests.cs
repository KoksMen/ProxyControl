using System.Text.Json;
using ProxyControl.Contracts;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Policy;
using ProxyControl.Services;
using Xunit;

namespace ProxyControl.Tests;

public sealed class CoordinatorAndListModeTests
{
    private static ProxyProfile HealthyProxy(string id = "proxy-main") =>
        new(id, "Main Proxy", ProfileProtocol.Socks5, "127.0.0.1", 1080, IsEnabled: true, HealthPolicy: ProxyHealthPolicy.AutoProtect, IsHealthy: true);

    private static ProxyProfile UnhealthyProxy(string id = "proxy-main") =>
        new(id, "Main Proxy", ProfileProtocol.Socks5, "127.0.0.1", 1080, IsEnabled: true, HealthPolicy: ProxyHealthPolicy.AutoProtect, IsHealthy: false);

    [Fact]
    public void BlackListOverDefaultDeny_BlocksUnknown_ProxiesAllowed_AndFailsClosedOnProxyFailure()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            ListMode = PolicyListMode.BlackList,
            DefaultProxyProfileId = "proxy-main",
            Profiles = new[] { HealthyProxy() },
            Apps = new[] { new AppPolicyEntry("chrome.exe", "Chrome", Array.Empty<string>(), DefaultRoute: null) },
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-chrome", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("r-app-direct", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "corp.local", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy)
            }
        };

        var eval = new PolicyEvaluator(policy);

        // Unknown app -> Block (Default Deny)
        PolicyEvaluationResult unknown = eval.Evaluate(new ConnectionQuery("unknown.exe", "example.com"));
        Assert.Equal(RouteAction.Block, unknown.Action);
        Assert.Equal(PriorityLevel.DefaultDeny, unknown.WinningLevel);

        // Allowed app -> Proxy(proxy-main) by BlackList default
        PolicyEvaluationResult allowed = eval.Evaluate(new ConnectionQuery("chrome.exe", "example.com"));
        Assert.Equal(RouteAction.Proxy, allowed.Action);
        Assert.Equal("proxy-main", allowed.ProfileId);
        Assert.Equal("BlackListModeDefaultProxy", allowed.ReasonCode);

        // Allowed app hitting explicit Direct exception -> Direct
        PolicyEvaluationResult directExc = eval.Evaluate(new ConnectionQuery("chrome.exe", "corp.local"));
        Assert.Equal(RouteAction.Direct, directExc.Action);

        // Proxy failure (unhealthy under AutoProtect) -> Block fail-closed, NEVER Direct!
        var downPolicy = policy with { Profiles = new[] { UnhealthyProxy() } };
        PolicyEvaluationResult failedProxy = new PolicyEvaluator(downPolicy).Evaluate(new ConnectionQuery("chrome.exe", "example.com"));
        Assert.Equal(RouteAction.Block, failedProxy.Action);
        Assert.Equal("ProxyUnavailableAutoProtect", failedProxy.ReasonCode);

        // Missing proxy profile -> Block fail-closed, NEVER Direct!
        var missingProxyPolicy = policy with { Profiles = Array.Empty<ProxyProfile>() };
        PolicyEvaluationResult missingProxy = new PolicyEvaluator(missingProxyPolicy).Evaluate(new ConnectionQuery("chrome.exe", "example.com"));
        Assert.Equal(RouteAction.Block, missingProxy.Action);
        Assert.Equal("MissingOrDisabledProxyProfile", missingProxy.ReasonCode);
    }

    [Fact]
    public void WhiteListOverDefaultDeny_BlocksUnknown_DirectsAllowed_AndProxiesOnlyExplicitProxyRules()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            ListMode = PolicyListMode.WhiteList,
            DefaultProxyProfileId = "proxy-main",
            Profiles = new[] { HealthyProxy() },
            Apps = new[] { new AppPolicyEntry("firefox.exe", "Firefox", Array.Empty<string>(), DefaultRoute: null) },
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-firefox", RuleScopeKind.App, "firefox.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("r-proxy-site", RuleScopeKind.App, "firefox.exe", DestinationMatchKind.ExactDomain, "blocked-by-isp.test", new RouteDecision(RouteAction.Proxy, "proxy-main"), Origin: PolicyRuleOrigin.Proxy)
            }
        };

        var eval = new PolicyEvaluator(policy);

        // Unknown app -> still Block (Default Deny)
        PolicyEvaluationResult unknown = eval.Evaluate(new ConnectionQuery("unknown.exe", "example.com"));
        Assert.Equal(RouteAction.Block, unknown.Action);
        Assert.Equal(PriorityLevel.DefaultDeny, unknown.WinningLevel);

        // Allowed app -> Direct by WhiteList default
        PolicyEvaluationResult allowed = eval.Evaluate(new ConnectionQuery("firefox.exe", "example.com"));
        Assert.Equal(RouteAction.Direct, allowed.Action);
        Assert.Equal("WhiteListModeDefaultDirect", allowed.ReasonCode);

        // Allowed app hitting explicit Proxy rule -> Proxy(proxy-main)
        PolicyEvaluationResult explicitProxy = eval.Evaluate(new ConnectionQuery("firefox.exe", "blocked-by-isp.test"));
        Assert.Equal(RouteAction.Proxy, explicitProxy.Action);
        Assert.Equal("proxy-main", explicitProxy.ProfileId);

        // Explicit Proxy rule when proxy is unhealthy -> Block fail-closed
        var downPolicy = policy with { Profiles = new[] { UnhealthyProxy() } };
        PolicyEvaluationResult failedExplicitProxy = new PolicyEvaluator(downPolicy).Evaluate(new ConnectionQuery("firefox.exe", "blocked-by-isp.test"));
        Assert.Equal(RouteAction.Block, failedExplicitProxy.Action);
        Assert.Equal("ProxyUnavailableAutoProtect", failedExplicitProxy.ReasonCode);
    }

    [Theory]
    [InlineData(PolicyListMode.BlackList, "unknown.exe", "example.com", true, RouteAction.Block)]
    [InlineData(PolicyListMode.BlackList, "allowed.exe", "example.com", true, RouteAction.Proxy)]
    [InlineData(PolicyListMode.BlackList, "allowed.exe", "example.com", false, RouteAction.Block)]
    [InlineData(PolicyListMode.WhiteList, "unknown.exe", "example.com", true, RouteAction.Block)]
    [InlineData(PolicyListMode.WhiteList, "allowed.exe", "example.com", true, RouteAction.Direct)]
    [InlineData(PolicyListMode.WhiteList, "allowed.exe", "proxy-only.test", true, RouteAction.Proxy)]
    [InlineData(PolicyListMode.WhiteList, "allowed.exe", "proxy-only.test", false, RouteAction.Block)]
    public void Differential_NextListModesOverDefaultDeny_Vs_V350Expectations(
        PolicyListMode listMode,
        string appId,
        string host,
        bool proxyHealthy,
        RouteAction expectedNextAction)
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            ListMode = listMode,
            DefaultProxyProfileId = "proxy-main",
            Profiles = new[] { proxyHealthy ? HealthyProxy() : UnhealthyProxy() },
            Apps = new[] { new AppPolicyEntry("allowed.exe", "Allowed", Array.Empty<string>(), DefaultRoute: null) },
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-allowed", RuleScopeKind.App, "allowed.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("r-proxy-only", RuleScopeKind.App, "allowed.exe", DestinationMatchKind.ExactDomain, "proxy-only.test", new RouteDecision(RouteAction.Proxy, "proxy-main"), Origin: PolicyRuleOrigin.Proxy)
            }
        };

        PolicyEvaluationResult result = new PolicyEvaluator(policy).Evaluate(new ConnectionQuery(appId, host));
        Assert.Equal(expectedNextAction, result.Action);
    }

    [Fact]
    public void AllowOutgoingMode_BlackListWithoutProxyBlocks_WhileWhiteListAllowsDirect()
    {
        var allowOutgoingBlackList = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.AllowOutgoing,
            ListMode = PolicyListMode.BlackList
        };

        PolicyEvaluationResult blackRes = new PolicyEvaluator(allowOutgoingBlackList).Evaluate(new ConnectionQuery("unknown.exe", "example.com"));
        Assert.Equal(RouteAction.Block, blackRes.Action);
        Assert.Equal("MissingOrDisabledProxyProfile", blackRes.ReasonCode);

        var allowOutgoingWhiteList = allowOutgoingBlackList with { ListMode = PolicyListMode.WhiteList };
        PolicyEvaluationResult whiteRes = new PolicyEvaluator(allowOutgoingWhiteList).Evaluate(new ConnectionQuery("unknown.exe", "example.com"));
        Assert.Equal(RouteAction.Direct, whiteRes.Action);
        Assert.Equal("WhiteListModeDefaultDirect", whiteRes.ReasonCode);
    }

    [Fact]
    public async Task INetworkCoordinator_PendingRestartVsImmediateV350_AndAlwaysImmediateBlockOverlay()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-coord-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string unusedFwPipe = $"ProxyControlNext.UnusedFw.{Guid.NewGuid():N}";

        try
        {
            using INetworkCoordinator coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient(unusedFwPipe, "Test", "4.0.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());

            Assert.Equal(RuleApplicationMode.PendingRestart, coord.RuleApplicationMode);
            Assert.Equal(8000, coord.LocalProxyPort);
            Assert.Equal(53, coord.LocalDnsPort);

            // Seed generation 1 directly with chrome.exe -> example.com Direct
            var gen1 = PolicyDocument.CreateEmpty() with
            {
                Generation = 1,
                Profiles = new[] { HealthyProxy() },
                FirewallRules = new[]
                {
                    new PolicyRule("fw-allow-chrome", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
                },
                ProxyRules = new[]
                {
                    new PolicyRule("r-allow", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy)
                }
            };
            new PolicyStore(tempDir).SaveEffective(gen1);

            using INetworkCoordinator coordPending = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient(unusedFwPipe, "Test", "4.0.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
            PolicyStateEnvelopeDto initState = await coordPending.InitializeAsync();
            Assert.True(initState.AutoRestoredOnStartup);
            Assert.Equal(1, initState.ActiveGeneration);

            // In PendingRestart (default): changing Direct -> Proxy stays PendingRestart, while Block applies immediately via BlockOverlay!
            var proposed = gen1 with
            {
                ProxyRules = new[]
                {
                    new PolicyRule("r-allow", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Proxy, "proxy-main"), Origin: PolicyRuleOrigin.Proxy),
                    new PolicyRule("r-block", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "evil.test", new RouteDecision(RouteAction.Block), Origin: PolicyRuleOrigin.Proxy)
                }
            };

            PolicyStateEnvelopeDto afterDraft = await coordPending.SaveDraftAsync(new PolicySaveRequestDto
            {
                PolicyJson = JsonSerializer.Serialize(proposed, PolicyStore.JsonOptions)
            });

            Assert.True(afterDraft.HasPendingRestart);
            // Direct/Proxy change has NOT taken effect yet
            CoordinatorSimulationResultDto allowSim = coordPending.EvaluateConnection(new PolicySimulateRequestDto { AppId = "chrome.exe", Destination = "example.com" });
            Assert.Equal("Direct", allowSim.Action);
            Assert.True(allowSim.HasPendingRestart);

            // BlockOverlay IS active immediately!
            CoordinatorSimulationResultDto blockSim = coordPending.EvaluateConnection(new PolicySimulateRequestDto { AppId = "chrome.exe", Destination = "evil.test" });
            Assert.Equal("Block", blockSim.Action);
            Assert.True(blockSim.AppliedFromBlockOverlay);

            // Switch to ImmediateV350 mode: saving draft applies Direct/Proxy immediately without waiting for tunnel restart
            coordPending.RuleApplicationMode = RuleApplicationMode.ImmediateV350;
            PolicyStateEnvelopeDto afterImmediate = await coordPending.SaveDraftAsync(new PolicySaveRequestDto
            {
                PolicyJson = JsonSerializer.Serialize(proposed with { RuleApplicationMode = RuleApplicationMode.ImmediateV350 }, PolicyStore.JsonOptions)
            });

            Assert.False(afterImmediate.HasPendingRestart);
            CoordinatorSimulationResultDto immediateAllowSim = coordPending.EvaluateConnection(new PolicySimulateRequestDto { AppId = "chrome.exe", Destination = "example.com" });
            Assert.Equal("Proxy", immediateAllowSim.Action);
            Assert.Equal("proxy-main", immediateAllowSim.ProfileId);

            // Block rule is still enforced immediately in ImmediateV350 mode too
            CoordinatorSimulationResultDto immediateBlockSim = coordPending.EvaluateConnection(new PolicySimulateRequestDto { AppId = "chrome.exe", Destination = "evil.test" });
            Assert.Equal("Block", immediateBlockSim.Action);

            // Switch BACK from ImmediateV350 -> PendingRestart: subsequent Direct/Proxy changes wait for restart again
            var backToPending = proposed with
            {
                RuleApplicationMode = RuleApplicationMode.PendingRestart,
                ProxyRules = new[]
                {
                    new PolicyRule("r-allow", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy)
                }
            };
            PolicyStateEnvelopeDto afterSwitchBack = await coordPending.SaveDraftAsync(new PolicySaveRequestDto
            {
                PolicyJson = JsonSerializer.Serialize(backToPending, PolicyStore.JsonOptions)
            });
            Assert.Equal(RuleApplicationMode.PendingRestart, coordPending.RuleApplicationMode);
            Assert.True(afterSwitchBack.HasPendingRestart);
            // Active generation still routes example.com -> Proxy until ApplyAndRestart
            Assert.Equal("Proxy", coordPending.EvaluateConnection(new PolicySimulateRequestDto { AppId = "chrome.exe", Destination = "example.com" }).Action);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task INetworkCoordinator_AutoRestoresValidPolicy_OnSubsequentStartup()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-restore-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string unusedFwPipe = $"ProxyControlNext.UnusedFw.{Guid.NewGuid():N}";

        try
        {
            var saved = PolicyDocument.CreateEmpty() with
            {
                Generation = 3,
                ListMode = PolicyListMode.WhiteList,
                LocalProxyPort = 8088,
                RuleApplicationMode = RuleApplicationMode.PendingRestart,
                FirewallRules = new[]
                {
                    new PolicyRule("fw-allow-app", RuleScopeKind.App, "app.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
                },
                Apps = new[] { new AppPolicyEntry("app.exe", "App", Array.Empty<string>(), DefaultRoute: null) }
            };
            new PolicyStore(tempDir).SaveEffective(saved);

            using INetworkCoordinator restarted = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient(unusedFwPipe, "Test", "4.0.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());

            int policyChangedCount = 0;
            restarted.PolicyChanged += () => policyChangedCount++;

            PolicyStateEnvelopeDto state = await restarted.InitializeAsync();

            Assert.True(state.AutoRestoredOnStartup);
            Assert.Equal(3, state.ActiveGeneration);
            Assert.Equal(8088, restarted.LocalProxyPort);
            Assert.Equal(8088, state.LocalProxyPort);
            Assert.Equal(1, policyChangedCount);

            CoordinatorSimulationResultDto allowedSim = restarted.EvaluateConnection(new PolicySimulateRequestDto { AppId = "app.exe", Destination = "example.com" });
            Assert.Equal("Direct", allowedSim.Action);
            CoordinatorSimulationResultDto unknownSim = restarted.EvaluateConnection(new PolicySimulateRequestDto { AppId = "unknown.exe", Destination = "example.com" });
            Assert.Equal("Block", unknownSim.Action);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void CompileFirewallPlan_UsesConfigurableLocalProxyPort_Default8000_AndDns53()
    {
        var defaultPolicy = PolicyDocument.CreateEmpty() with { Generation = 1 };
        FirewallPlanDto defaultPlan = PolicyCoordinator.CompileFirewallPlan(defaultPolicy, simulateFailure: false);
        Assert.Contains(defaultPlan.Rules, r => r.RuleId == "loopback-local-proxy" && r.DestinationPattern == "127.0.0.1:8000");
        Assert.Contains(defaultPlan.Rules, r => r.RuleId == "loopback-local-dns" && r.DestinationPattern == "127.0.0.1:53");
        Assert.DoesNotContain(defaultPlan.Rules, r => r.DestinationPattern.Contains("10808") || r.DestinationPattern.Contains("5353"));

        var customPortPolicy = defaultPolicy with { LocalProxyPort = 8123 };
        FirewallPlanDto customPlan = PolicyCoordinator.CompileFirewallPlan(customPortPolicy, simulateFailure: false);
        Assert.Contains(customPlan.Rules, r => r.RuleId == "loopback-local-proxy" && r.DestinationPattern == "127.0.0.1:8123");
    }

    [Fact]
    public void Differential_V350FastRuleIndex_Vs_NextPolicyEvaluator_HighlightsDefaultDenyAndFailClosed()
    {
        // v3.5.0 FastRuleIndex with a single rule for allowed.exe -> corp.local Direct
        var v350Rule = new TrafficRule
        {
            IsEnabled = true,
            Action = RuleAction.Direct,
            TargetApps = new List<string> { "allowed.exe" },
            TargetHosts = new List<string> { "corp.local" }
        };
        var v350Index = new FastRuleIndex(new List<TrafficRule> { v350Rule });

        // Equivalent NEXT PolicyDocument in BlackList mode over Default Deny
        var nextBlackList = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            ListMode = PolicyListMode.BlackList,
            DefaultProxyProfileId = "proxy-main",
            Profiles = new[] { HealthyProxy() },
            Apps = new[] { new AppPolicyEntry("allowed.exe", "Allowed", Array.Empty<string>(), DefaultRoute: null) },
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-allowed", RuleScopeKind.App, "allowed.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("r-direct", RuleScopeKind.App, "allowed.exe", DestinationMatchKind.ExactDomain, "corp.local", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy)
            }
        };
        var nextEval = new PolicyEvaluator(nextBlackList);

        // 1. Parity on explicit rule: both v3.5.0 FastRuleIndex and NEXT PolicyEvaluator match allowed.exe -> corp.local = Direct
        Assert.True(v350Index.Match("allowed.exe", "corp.local", DateTime.Now, out TrafficRule? matched));
        Assert.Equal(RuleAction.Direct, matched!.Action);
        Assert.Equal(RouteAction.Direct, nextEval.Evaluate(new ConnectionQuery("allowed.exe", "corp.local")).Action);

        // 2. Intentional ADR 0007 delta on unknown app: v3.5.0 has no match (would leak to default proxy/direct),
        //    whereas NEXT enforces Default Deny (Block) for unknown apps in both BlackList and WhiteList!
        Assert.False(v350Index.Match("unknown.exe", "example.com", DateTime.Now, out _));
        Assert.Equal(RouteAction.Block, nextEval.Evaluate(new ConnectionQuery("unknown.exe", "example.com")).Action);
        Assert.Equal(RouteAction.Block, new PolicyEvaluator(nextBlackList with { ListMode = PolicyListMode.WhiteList })
            .Evaluate(new ConnectionQuery("unknown.exe", "example.com")).Action);

        // 3. Allowed app unmatched destination: NEXT routes BlackList -> Proxy, WhiteList -> Direct
        Assert.Equal(RouteAction.Proxy, nextEval.Evaluate(new ConnectionQuery("allowed.exe", "example.com")).Action);
        Assert.Equal(RouteAction.Direct, new PolicyEvaluator(nextBlackList with { ListMode = PolicyListMode.WhiteList })
            .Evaluate(new ConnectionQuery("allowed.exe", "example.com")).Action);
    }
}
