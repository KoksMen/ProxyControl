using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using ProxyControl.Contracts;
using ProxyControl.Cores;
using ProxyControl.Domain;
using ProxyControl.Network.Service;
using ProxyControl.Policy;
using Xunit;

namespace ProxyControl.Tests;

public sealed class WebViewAllowLocalTrafficTests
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
    public void FirewallEvaluator_AllowLocalTraffic_PermitsLoopbackZone()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Normal,
            AllowLocalTraffic = true
        };

        var evaluator = new FirewallEvaluator(policy);
        FirewallEvaluationResult result = evaluator.Evaluate(
            new ConnectionQuery("msedgewebview2.exe", "127.0.0.1", NetworkZone.Loopback, Port: 54321));

        Assert.Equal(FirewallCheckpointDecision.Allow, result.Action);
        Assert.Equal("AllowLocalTraffic", result.ReasonCode);
        Assert.True(result.IsLanOnly);
    }

    [Fact]
    public void ProxyEvaluator_AllowLocalTraffic_RoutesLoopbackAndLanDirectInBlackListMode()
    {
        ProxyProfile profile = CreateTestProfile();
        var policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = TransportMode.ProxyOnly,
            ListMode = PolicyListMode.BlackList,
            AllowLocalTraffic = true,
            DefaultProxyProfileId = profile.ProfileId,
            Profiles = new[] { profile },
            Apps = new[]
            {
                new AppPolicyEntry("msedgewebview2.exe", "WebView2", Array.Empty<string>(), DefaultRoute: new RouteDecision(RouteAction.Proxy, profile.ProfileId))
            }
        };

        var evaluator = new ProxyEvaluator(policy);

        ProxyEvaluationResult loopbackResult = evaluator.Evaluate(
            new ConnectionQuery("msedgewebview2.exe", "127.0.0.1", NetworkZone.Loopback, Port: 54321));
        Assert.Equal(RouteAction.Direct, loopbackResult.Action);
        Assert.Equal("AllowLocalTrafficDirect", loopbackResult.ReasonCode);

        ProxyEvaluationResult lanResult = evaluator.Evaluate(
            new ConnectionQuery("msedgewebview2.exe", "192.168.1.50", NetworkZone.Lan, Port: 8080));
        Assert.Equal(RouteAction.Direct, lanResult.Action);
        Assert.Equal("AllowLocalTrafficDirect", lanResult.ReasonCode);
    }

    [Fact]
    public void SingBoxConfigGenerator_AllowLocalTraffic_PrecedesAppWideProxyRule()
    {
        ProxyProfile profile = CreateTestProfile();
        var policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = TransportMode.Mixed,
            ListMode = PolicyListMode.BlackList,
            AllowLocalTraffic = true,
            DefaultProxyProfileId = profile.ProfileId,
            Profiles = new[] { profile },
            FirewallRules = new[]
            {
                new PolicyRule(
                    "fw-webview",
                    RuleScopeKind.App,
                    @"C:\Program Files (x86)\Microsoft\EdgeWebView\msedgewebview2.exe",
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Direct),
                    IsEnabled: true)
            }
        };

        string json = SingBoxConfigGenerator.GenerateTransportConfig(
            profile,
            new SingBoxRuntimeOptions(TransportMode: TransportMode.Mixed),
            policy);

        JsonArray rules = JsonNode.Parse(json)!["route"]!["rules"]!.AsArray();
        int allowLocalIdx = -1;
        int appProxyIdx = -1;
        for (int i = 0; i < rules.Count; i++)
        {
            JsonNode? r = rules[i];
            if (r == null) continue;
            if (allowLocalIdx < 0 && r["ip_is_private"]?.GetValue<bool>() == true && r["outbound"]?.GetValue<string>() == "direct")
            {
                allowLocalIdx = i;
            }
            if (appProxyIdx < 0 && r["process_path"] != null && r["outbound"]?.GetValue<string>() == "proxy")
            {
                appProxyIdx = i;
            }
        }

        Assert.True(allowLocalIdx >= 0, "Expected ip_is_private -> direct rule.");
        Assert.True(appProxyIdx >= 0, "Expected app-wide proxy fallback rule.");
        Assert.True(allowLocalIdx < appProxyIdx, $"AllowLocalTraffic (index {allowLocalIdx}) must precede app-wide proxy rule (index {appProxyIdx}).");
    }

    [Fact]
    public void XrayConfigGenerator_AllowLocalTraffic_PrecedesAppWideProxyRule()
    {
        ProxyProfile profile = CreateTestProfile();
        var policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = TransportMode.Mixed,
            ListMode = PolicyListMode.BlackList,
            AllowLocalTraffic = true,
            DefaultProxyProfileId = profile.ProfileId,
            Profiles = new[] { profile },
            FirewallRules = new[]
            {
                new PolicyRule(
                    "fw-webview",
                    RuleScopeKind.App,
                    @"C:\Program Files (x86)\Microsoft\EdgeWebView\msedgewebview2.exe",
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Direct),
                    IsEnabled: true)
            }
        };

        string json = XrayConfigGenerator.GenerateTransportConfig(
            profile,
            new XrayRuntimeOptions(TransportMode: TransportMode.Mixed),
            policy);

        JsonArray rules = JsonNode.Parse(json)!["routing"]!["rules"]!.AsArray();
        int allowLocalIdx = -1;
        int appProxyIdx = -1;
        for (int i = 0; i < rules.Count; i++)
        {
            JsonNode? r = rules[i];
            if (r == null) continue;
            if (allowLocalIdx < 0
                && r["outboundTag"]?.GetValue<string>() == "direct"
                && r["ip"] is JsonArray ips
                && ips.Any(x => x?.GetValue<string>() == "127.0.0.0/8"))
            {
                allowLocalIdx = i;
            }
            if (appProxyIdx < 0 && r["process"] != null && r["outboundTag"]?.GetValue<string>() == "proxy")
            {
                appProxyIdx = i;
            }
        }

        Assert.True(allowLocalIdx >= 0, "Expected LAN/loopback -> direct rule.");
        Assert.True(appProxyIdx >= 0, "Expected app-wide proxy fallback rule.");
        Assert.True(allowLocalIdx < appProxyIdx, $"AllowLocalTraffic (index {allowLocalIdx}) must precede app-wide proxy rule (index {appProxyIdx}).");
    }

    [Fact]
    public void FirewallPlanBuilder_PropagatesInheritToChildren_ToLoopbackQuadRules()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = TransportMode.ProxyOnly,
            AllowDirectRulesInProxyOnlyMode = false,
            FirewallRules = new[]
            {
                new PolicyRule(
                    "fw-host-inherit",
                    RuleScopeKind.App,
                    @"C:\Apps\MyWebViewHost.exe",
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Direct),
                    IsEnabled: true,
                    Direction: TrafficDirection.Both,
                    InheritToChildren: true)
            }
        };

        FirewallPlanDto plan = FirewallPlanBuilder.Build(policy);
        List<FirewallRuleEntryDto> loopbackRules = plan.Rules
            .Where(r => r.IsLoopbackProxyRule && string.Equals(r.AppPathOrId, @"C:\Apps\MyWebViewHost.exe", StringComparison.OrdinalIgnoreCase))
            .ToList();

        Assert.Equal(4, loopbackRules.Count);
        Assert.All(loopbackRules, r => Assert.True(r.InheritToChildren));
    }
}
