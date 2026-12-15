using System;
using ProxyControl.Contracts;
using ProxyControl.Domain;
using ProxyControl.Policy;
using Xunit;

namespace ProxyControl.Tests;

public sealed class LanOnlyProxyIntegrationTests
{
    [Fact]
    public void LanOnlyApp_CannotReachInternet_ViaLocalProxyEndpoint()
    {
        var doc = new PolicyDocument(
            SchemaVersion: 1,
            Generation: 1,
            PolicyId: "pol-lanonly",
            ProtectionMode: FirewallProtectionMode.Normal,
            GlobalTransportMode: TransportMode.ProxyOnly,
            GlobalDefaultRoute: new RouteDecision(RouteAction.Proxy, "p1"),
            Profiles: new[]
            {
                new ProxyProfile("p1", "TestProxy", ProfileProtocol.Socks5, "127.0.0.1", 1080)
            },
            Groups: Array.Empty<PolicyGroup>(),
            Apps: new[]
            {
                new AppPolicyEntry(
                    AppId: "lanapp.exe",
                    DisplayName: "LAN App",
                    PoliticalParentGroupIds: Array.Empty<string>(),
                    DefaultRoute: new RouteDecision(RouteAction.Proxy, "p1", LanOnly: true))
            },
            FirewallRules: new[]
            {
                new PolicyRule("fw-lanonly", RuleScopeKind.App, "lanapp.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct, LanOnly: true), Origin: PolicyRuleOrigin.Firewall)
            },
            Rules: Array.Empty<PolicyRule>(),
            BlockOverlays: Array.Empty<BlockOverlayEntry>());

        var evaluator = new PolicyEvaluator(doc);

        // Internet via local proxy endpoint must be blocked for LAN-only app
        var internetResult = evaluator.Evaluate(new ConnectionQuery(
            AppId: "lanapp.exe",
            Destination: "1.1.1.1",
            Zone: NetworkZone.Internet,
            ViaLocalProxyEndpoint: true));

        Assert.Equal(RouteAction.Block, internetResult.Action);
        Assert.True(internetResult.IsLanOnly);

        // LAN destination should not be blocked by LAN-only Internet restriction
        var lanResult = evaluator.Evaluate(new ConnectionQuery(
            AppId: "lanapp.exe",
            Destination: "192.168.1.10",
            Zone: NetworkZone.Lan,
            ViaLocalProxyEndpoint: true));

        Assert.NotEqual("LanOnlyBlocked", lanResult.ReasonCode);
    }
}
