using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using ProxyControl.Contracts;
using ProxyControl.Cores;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Policy;
using ProxyControl.Services;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Backlog42043Tests
{
    private static ProxyProfile CreateTestProfile(string id = "p1") => new(
        ProfileId: id,
        Name: "TestNode",
        Protocol: ProfileProtocol.VLess,
        Host: "proxy.example.com",
        Port: 443,
        Password: "11111111-1111-1111-1111-111111111111",
        UseTls: true,
        IsEnabled: true);

    [Fact]
    public void Item2_EnsureMissingFirewallRuleHashes_UpdatesSelfProxyControlHash()
    {
        string? selfPath = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(selfPath) || !File.Exists(selfPath))
        {
            return;
        }

        const string staleHash = "0000000000000000000000000000000000000000000000000000000000000000";
        var policy = PolicyDocument.CreateEmpty() with
        {
            FirewallRules = new[]
            {
                new PolicyRule(
                    EssentialRuleConventions.ProxyControlRuleId,
                    RuleScopeKind.App,
                    selfPath,
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Direct),
                    IsEnabled: true,
                    ExpectedFileHashSha256: staleHash)
            }
        };

        bool changed = UiPolicySynchronizer.EnsureMissingFirewallRuleHashes(policy, out PolicyDocument updated);
        string? actualHash = updated.FirewallRules[0].ExpectedFileHashSha256;

        Assert.True(changed);
        Assert.False(string.IsNullOrWhiteSpace(actualHash));
        Assert.NotEqual(staleHash, actualHash);
    }

    [Fact]
    public void Item3_BuildPolicyDocumentFromUi_DoesNotForceIsPinnedTrue()
    {
        var existingProfile = CreateTestProfile("sub-node-1") with
        {
            SubscriptionId = "sub-1",
            IsPinned = true
        };
        var existingPolicy = PolicyDocument.CreateEmpty() with
        {
            Profiles = new[] { existingProfile }
        };

        var config = new AppConfig();
        var uiProxy = new ProxyItem
        {
            Id = "sub-node-1",
            Name = "TestNode",
            IpAddress = "proxy.example.com",
            Port = 443,
            Type = ProxyType.Http,
            IsEnabled = true,
            SubscriptionId = "sub-1",
            IsPinned = false
        };

        var sync = new UiPolicySynchronizer();
        PolicyDocument built = sync.BuildPolicyDocumentFromUi(
            existingPolicy,
            config,
            new[] { uiProxy },
            new UiPolicySyncInput(FirewallMode.Normal, ProxyRoutingMode.SystemProxy, 8000, false, CoreEngineKind.SingBox, 53));

        ProxyProfile result = Assert.Single(built.Profiles, p => p.ProfileId == "sub-node-1");
        Assert.False(result.IsPinned);
    }

    [Fact]
    public void Item4_WfpFilterPlanCompiler_MissingFileWithExpectedHash_EmitsFailClosedBlockInAllowOutgoing()
    {
        var plan = new FirewallPlanDto
        {
            Generation = 1,
            ProtectionMode = FirewallMode.AllowOutgoing,
            AllowLocalTraffic = false,
            EnabledSystemExceptions = new(),
            DnsAllowedAppPaths = new(),
            Rules = new()
            {
                new FirewallRuleEntryDto
                {
                    RuleId = "fw-hash-missing",
                    Action = FirewallRuleAction.Allow,
                    Direction = TrafficDirection.Outbound,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = @"C:\nonexistent-pcn-test-42043\missing.exe",
                    DestinationPattern = "*",
                    NetworkZone = FirewallNetworkZone.Any,
                    ExpectedFileHashSha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    Reason = "Allow with hash"
                }
            },
            BlockOverlayRules = new()
        };

        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan);
        Assert.Contains(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Block
            && f.Reason.Contains("ExecutableHashMismatch", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(compiled.Diagnostics, d =>
            string.Equals(d.Code, "ExecutableHashMismatch", StringComparison.OrdinalIgnoreCase)
            && string.Equals(d.RuleId, "fw-hash-missing", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Item5_FirewallEvaluator_InheritToChildren_MatchesParentAppRule()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Normal,
            FirewallRules = new[]
            {
                new PolicyRule(
                    "fw-host-allow",
                    RuleScopeKind.App,
                    @"C:\Apps\Host.exe",
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Direct),
                    IsEnabled: true,
                    Direction: TrafficDirection.Both,
                    InheritToChildren: true)
            }
        };

        var evaluator = new FirewallEvaluator(policy);
        FirewallEvaluationResult childResult = evaluator.Evaluate(
            new ConnectionQuery(
                @"C:\Apps\msedgewebview2.exe",
                "example.com",
                NetworkZone.Internet,
                Port: 443,
                ParentAppId: @"C:\Apps\Host.exe"));

        Assert.Equal(FirewallCheckpointDecision.Allow, childResult.Action);
        Assert.Equal("fw-host-allow", childResult.WinningRuleId);
    }

    [Fact]
    public void Item6_XrayConfigGenerator_LanOnlyAny_UsesIpOnDemandDomainStrategy()
    {
        ProxyProfile profile = CreateTestProfile();
        var policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = TransportMode.TunOnly,
            Profiles = new[] { profile },
            FirewallRules = new[]
            {
                new PolicyRule(
                    "fw-lan-only-any",
                    RuleScopeKind.App,
                    @"C:\Apps\chrome.exe",
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Direct, LanOnly: true),
                    IsEnabled: true)
            }
        };

        string json = XrayConfigGenerator.GenerateTransportConfig(
            profile,
            new XrayRuntimeOptions(TransportMode: TransportMode.TunOnly),
            policy);

        string? strategy = JsonNode.Parse(json)!["routing"]!["domainStrategy"]?.GetValue<string>();
        Assert.Equal("IPOnDemand", strategy);
    }
}
