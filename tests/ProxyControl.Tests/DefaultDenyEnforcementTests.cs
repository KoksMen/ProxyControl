using System.Text.Json.Nodes;
using ProxyControl.Contracts;
using ProxyControl.Cores;
using ProxyControl.Domain;
using ProxyControl.Network.Service;
using Xunit;

namespace ProxyControl.Tests;

public sealed class DefaultDenyEnforcementTests
{
    private static ProxyProfile CreateTestProfile(string id = "p1") => new(
        ProfileId: id,
        Name: "TestVless",
        Protocol: ProfileProtocol.VLess,
        Host: "203.0.113.10",
        Port: 443,
        Password: "11111111-1111-1111-1111-111111111111",
        Encryption: "none");

    private static PolicyDocument CreateNormalPolicy(
        IReadOnlyList<PolicyRule>? rules = null,
        IReadOnlyList<AppPolicyEntry>? apps = null) => new(
        SchemaVersion: 1,
        Generation: 1,
        PolicyId: "pol-default-deny",
        ProtectionMode: FirewallProtectionMode.Normal,
        GlobalTransportMode: TransportMode.Mixed,
        GlobalDefaultRoute: new RouteDecision(RouteAction.Proxy, "p1", false),
        Profiles: new[] { CreateTestProfile() },
        Groups: Array.Empty<PolicyGroup>(),
        Apps: apps ?? Array.Empty<AppPolicyEntry>(),
        Rules: rules ?? Array.Empty<PolicyRule>(),
        BlockOverlays: Array.Empty<BlockOverlayEntry>());

    [Theory]
    [InlineData(TransportMode.ProxyOnly)]
    [InlineData(TransportMode.TunOnly)]
    [InlineData(TransportMode.Mixed)]
    public void SingBox_NormalMode_FinalOutboundIsAlwaysBlock(TransportMode mode)
    {
        PolicyDocument policy = CreateNormalPolicy();
        string json = SingBoxConfigGenerator.GenerateTransportConfig(
            CreateTestProfile(),
            new SingBoxRuntimeOptions(TransportMode: mode),
            policy);

        JsonNode? root = JsonNode.Parse(json);
        Assert.Equal("block", root?["route"]?["final"]?.GetValue<string>());
    }

    [Theory]
    [InlineData(TransportMode.ProxyOnly)]
    [InlineData(TransportMode.TunOnly)]
    [InlineData(TransportMode.Mixed)]
    public void Xray_NormalMode_FinalOutboundIsAlwaysBlock(TransportMode mode)
    {
        PolicyDocument policy = CreateNormalPolicy();
        string json = XrayConfigGenerator.GenerateTransportConfig(
            CreateTestProfile(),
            new XrayRuntimeOptions(TransportMode: mode),
            policy);

        JsonNode? root = JsonNode.Parse(json);
        JsonArray? rules = root?["routing"]?["rules"]?.AsArray();
        Assert.NotNull(rules);
        JsonNode? lastRule = rules![rules.Count - 1];
        Assert.Equal("block", lastRule?["outboundTag"]?.GetValue<string>());
    }

    [Fact]
    public void SingBox_And_Xray_BrowserWithThreeAllowedDomains_BlocksEverythingElse()
    {
        var rules = new[]
        {
            new PolicyRule("r1", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "one.example.com", new RouteDecision(RouteAction.Proxy, "p1", false)),
            new PolicyRule("r2", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "two.example.com", new RouteDecision(RouteAction.Proxy, "p1", false)),
            new PolicyRule("r3", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "three.example.com", new RouteDecision(RouteAction.Proxy, "p1", false))
        };
        PolicyDocument policy = CreateNormalPolicy(rules);

        string sbJson = SingBoxConfigGenerator.GenerateTransportConfig(
            CreateTestProfile(),
            new SingBoxRuntimeOptions(TransportMode: TransportMode.Mixed),
            policy);
        JsonNode? sbRoot = JsonNode.Parse(sbJson);
        Assert.Equal("block", sbRoot?["route"]?["final"]?.GetValue<string>());
        JsonArray sbRules = sbRoot!["route"]!["rules"]!.AsArray();
        Assert.Equal(3, sbRules.Count(r => r?["domain"] != null));

        string xrayJson = XrayConfigGenerator.GenerateTransportConfig(
            CreateTestProfile(),
            new XrayRuntimeOptions(TransportMode: TransportMode.Mixed),
            policy);
        JsonNode? xrayRoot = JsonNode.Parse(xrayJson);
        JsonArray xrayRules = xrayRoot!["routing"]!["rules"]!.AsArray();
        Assert.Equal("block", xrayRules[xrayRules.Count - 1]?["outboundTag"]?.GetValue<string>());
        Assert.Equal(3, xrayRules.Count(r => r?["domain"] != null));
    }

    [Fact]
    public void SingBox_And_Xray_LanOnlyInMixedMode_RestrictsToPrivateAddresses()
    {
        var rules = new[]
        {
            new PolicyRule("r-lan", RuleScopeKind.Global, null, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct, null, LanOnly: true))
        };
        PolicyDocument policy = CreateNormalPolicy(rules);

        string sbJson = SingBoxConfigGenerator.GenerateTransportConfig(
            CreateTestProfile(),
            new SingBoxRuntimeOptions(TransportMode: TransportMode.Mixed),
            policy);
        JsonNode? sbRoot = JsonNode.Parse(sbJson);
        Assert.Equal("block", sbRoot?["route"]?["final"]?.GetValue<string>());
        Assert.Contains(sbRoot!["route"]!["rules"]!.AsArray(), r =>
            r?["ip_is_private"]?.GetValue<bool>() == true && r["outbound"]?.GetValue<string>() == "direct");

        string xrayJson = XrayConfigGenerator.GenerateTransportConfig(
            CreateTestProfile(),
            new XrayRuntimeOptions(TransportMode: TransportMode.Mixed),
            policy);
        JsonNode? xrayRoot = JsonNode.Parse(xrayJson);
        JsonArray xrayRules = xrayRoot!["routing"]!["rules"]!.AsArray();
        Assert.Equal("block", xrayRules[xrayRules.Count - 1]?["outboundTag"]?.GetValue<string>());
        Assert.Contains(xrayRules, r =>
            r?["ip"] != null && r["outboundTag"]?.GetValue<string>() == "direct");
    }

    [Fact]
    public void WfpFilterPlanCompiler_NormalMode_AppWithoutRulesIsBlocked_AndGroupRuleNeverWidensToGlobal()
    {
        var apps = new[]
        {
            new AppPolicyEntry(@"C:\Apps\browser.exe", "browser.exe", new[] { "grp-browsers" })
        };
        var rules = new[]
        {
            new PolicyRule("r-grp", RuleScopeKind.Group, "grp-browsers", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct, null, LanOnly: true))
        };
        PolicyDocument policy = CreateNormalPolicy(rules, apps);

        FirewallPlanDto dto = PolicyCoordinator.CompileFirewallPlan(policy, simulateFailure: false, @"C:\Cores\sing-box.exe");
        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(dto, fileExists: _ => true);

        Assert.Contains(compiled.Filters, f => f.Action == FirewallRuleAction.Block && f.Reason == "DefaultDeny");
        Assert.DoesNotContain(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && f.AppPath == null
            && f.RemoteAddress == null
            && f.Reason.Contains("User group rule"));
        Assert.Contains(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && string.Equals(f.AppPath, @"C:\Apps\browser.exe", StringComparison.OrdinalIgnoreCase)
            && f.RemoteAddress == "192.168.0.0");
    }

    [Fact]
    public void PolicyCoordinator_NormalMode_AutoIncludesCoreAndSystemEssentials_WithoutWideningToThirdPartyApps()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-09b-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string proxyControlExe = Path.Combine(tempDir, "ProxyControl.exe");
            string singBoxExe = Path.Combine(tempDir, "sing-box.exe");
            string xrayExe = Path.Combine(tempDir, "xray.exe");
            File.WriteAllText(proxyControlExe, string.Empty);
            File.WriteAllText(singBoxExe, string.Empty);
            File.WriteAllText(xrayExe, string.Empty);

            PolicyDocument policy = CreateNormalPolicy();
            FirewallPlanDto dto = PolicyCoordinator.CompileFirewallPlan(
                policy,
                simulateFailure: false,
                activeCoreExePath: singBoxExe,
                proxyControlExePath: proxyControlExe);

            Assert.Contains(SystemExceptionKind.Dns, dto.EnabledSystemExceptions);
            Assert.Contains(SystemExceptionKind.Dhcp, dto.EnabledSystemExceptions);

            Assert.Contains(dto.Rules, r =>
                r.Action == FirewallRuleAction.Allow
                && r.ScopeKind == FirewallRuleScopeKind.App
                && string.Equals(r.AppPathOrId, proxyControlExe, StringComparison.OrdinalIgnoreCase));
            Assert.Contains(dto.Rules, r =>
                r.Action == FirewallRuleAction.Allow
                && r.ScopeKind == FirewallRuleScopeKind.App
                && string.Equals(r.AppPathOrId, singBoxExe, StringComparison.OrdinalIgnoreCase));
            Assert.Contains(dto.Rules, r =>
                r.Action == FirewallRuleAction.Allow
                && r.ScopeKind == FirewallRuleScopeKind.App
                && string.Equals(r.AppPathOrId, xrayExe, StringComparison.OrdinalIgnoreCase));

            WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(dto, fileExists: _ => true);
            Assert.Contains(compiled.Filters, f => f.Action == FirewallRuleAction.Allow && f.Reason == "SystemExceptionDns");
            Assert.Contains(compiled.Filters, f => f.Action == FirewallRuleAction.Allow && f.Reason == "SystemExceptionDhcp");
            Assert.Contains(compiled.Filters, f => f.Action == FirewallRuleAction.Allow && f.Reason == "SystemExceptionLoopback");
            Assert.DoesNotContain(compiled.Filters, f =>
                f.Action == FirewallRuleAction.Allow
                && string.Equals(f.AppPath, @"C:\Apps\browser.exe", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }
}
