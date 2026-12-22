using System.Text.Json;
using System.Text.Json.Nodes;
using ProxyControl.Contracts;
using ProxyControl.Cores;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Network.Service;
using ProxyControl.Policy;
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
            new PolicyRule("fw-browser", RuleScopeKind.App, @"C:\Apps\browser.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
            new PolicyRule("r1", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "one.example.com", new RouteDecision(RouteAction.Proxy, "p1", false), Origin: PolicyRuleOrigin.Proxy),
            new PolicyRule("r2", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "two.example.com", new RouteDecision(RouteAction.Proxy, "p1", false), Origin: PolicyRuleOrigin.Proxy),
            new PolicyRule("r3", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "three.example.com", new RouteDecision(RouteAction.Proxy, "p1", false), Origin: PolicyRuleOrigin.Proxy)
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
            new PolicyRule("r-lan", RuleScopeKind.Global, null, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct, null, LanOnly: true), Origin: PolicyRuleOrigin.Firewall)
        };
        PolicyDocument policy = CreateNormalPolicy(rules);

        string sbJson = SingBoxConfigGenerator.GenerateTransportConfig(
            CreateTestProfile(),
            new SingBoxRuntimeOptions(TransportMode: TransportMode.Mixed),
            policy);
        JsonNode? sbRoot = JsonNode.Parse(sbJson);
        Assert.Equal("block", sbRoot?["route"]?["final"]?.GetValue<string>());
        JsonArray sbRules = sbRoot!["route"]!["rules"]!.AsArray();
        Assert.Contains(sbRules, r =>
            r?["ip_is_private"]?.GetValue<bool>() == true && r["outbound"]?.GetValue<string>() == "direct");
        Assert.Contains(sbRules, r =>
            r?["ip_is_private"]?.GetValue<bool>() == true
            && r["invert"]?.GetValue<bool>() == true
            && r["outbound"]?.GetValue<string>() == "block");

        string xrayJson = XrayConfigGenerator.GenerateTransportConfig(
            CreateTestProfile(),
            new XrayRuntimeOptions(TransportMode: TransportMode.Mixed),
            policy);
        JsonNode? xrayRoot = JsonNode.Parse(xrayJson);
        JsonArray xrayRules = xrayRoot!["routing"]!["rules"]!.AsArray();
        Assert.Equal("block", xrayRules[xrayRules.Count - 1]?["outboundTag"]?.GetValue<string>());
        JsonNode? xrayLanRule = xrayRules.FirstOrDefault(r =>
            r?["ip"] != null && r["outboundTag"]?.GetValue<string>() == "direct");
        Assert.NotNull(xrayLanRule);
        List<string> xrayLanIps = xrayLanRule!["ip"]!.AsArray().Select(n => n!.GetValue<string>()).ToList();
        Assert.Contains("192.168.0.0/16", xrayLanIps);
        Assert.Contains("::1/128", xrayLanIps);
        Assert.Contains("fc00::/7", xrayLanIps);
        Assert.Contains("fe80::/10", xrayLanIps);
    }

    [Fact]
    public void SingBox_And_Xray_SingleProfile_NormalMode_EnablesAuthAndInboundForwarding()
    {
        PolicyDocument policy = CreateNormalPolicy();
        const string sessionSecret = "session-secret-10b";

        string sbJson = SingBoxConfigGenerator.GenerateTransportConfig(
            CreateTestProfile("p1"),
            new SingBoxRuntimeOptions(TransportMode: TransportMode.ProxyOnly, InternalAuthPassword: sessionSecret),
            policy);
        JsonNode? sbRoot = JsonNode.Parse(sbJson);
        Assert.Equal("block", sbRoot?["route"]?["final"]?.GetValue<string>());
        JsonNode? mixedIn = sbRoot!["inbounds"]!.AsArray().FirstOrDefault(i => i?["tag"]?.GetValue<string>() == "mixed-in");
        Assert.NotNull(mixedIn);
        JsonArray? sbUsers = mixedIn!["users"]?.AsArray();
        Assert.NotNull(sbUsers);
        Assert.Contains(sbUsers!, u => u?["username"]?.GetValue<string>() == "p1" && u["password"]?.GetValue<string>() == sessionSecret);
        Assert.Contains(sbRoot["route"]!["rules"]!.AsArray(), r =>
            r?["outbound"]?.GetValue<string>() == "proxy"
            && r["inbound"]?.AsArray().Any(x => x?.GetValue<string>() == "mixed-in") == true
            && r["auth_user"]?.AsArray().Any(x => x?.GetValue<string>() == "p1") == true);

        string xrayJson = XrayConfigGenerator.GenerateTransportConfig(
            CreateTestProfile("p1"),
            new XrayRuntimeOptions(TransportMode: TransportMode.ProxyOnly, InternalAuthPassword: sessionSecret),
            policy);
        JsonNode? xrayRoot = JsonNode.Parse(xrayJson);
        JsonArray xrayInbounds = xrayRoot!["inbounds"]!.AsArray();
        JsonNode? socksIn = xrayInbounds.FirstOrDefault(i => i?["tag"]?.GetValue<string>() == "socks-in");
        JsonNode? httpIn = xrayInbounds.FirstOrDefault(i => i?["tag"]?.GetValue<string>() == "http-in");
        Assert.NotNull(socksIn);
        Assert.NotNull(httpIn);
        Assert.Equal("password", socksIn!["settings"]!["auth"]?.GetValue<string>());
        Assert.Contains(socksIn["settings"]!["accounts"]!.AsArray(), a => a?["user"]?.GetValue<string>() == "p1" && a["pass"]?.GetValue<string>() == sessionSecret);
        Assert.Contains(httpIn!["settings"]!["accounts"]!.AsArray(), a => a?["user"]?.GetValue<string>() == "p1" && a["pass"]?.GetValue<string>() == sessionSecret);

        JsonArray xrayRules = xrayRoot["routing"]!["rules"]!.AsArray();
        Assert.Contains(xrayRules, r =>
            r?["outboundTag"]?.GetValue<string>() == "proxy"
            && r["inboundTag"]?.AsArray().Any(x => x?.GetValue<string>() == "socks-in") == true
            && r["inboundTag"]?.AsArray().Any(x => x?.GetValue<string>() == "http-in") == true
            && r["user"]?.AsArray().Any(x => x?.GetValue<string>() == "p1") == true);
        Assert.Equal("block", xrayRules[xrayRules.Count - 1]?["outboundTag"]?.GetValue<string>());
    }

    [Fact]
    public void SingBox_And_Xray_BlockAllMode_NeverEmitsAllowOrForwardingRules()
    {
        var rules = new[]
        {
            new PolicyRule("r-direct", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "allowed.example", new RouteDecision(RouteAction.Direct)),
            new PolicyRule("r-proxy", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "proxied.example", new RouteDecision(RouteAction.Proxy, "p1"))
        };
        PolicyDocument blockAllPolicy = CreateNormalPolicy(rules) with
        {
            ProtectionMode = FirewallProtectionMode.BlockAll
        };

        string sbJson = SingBoxConfigGenerator.GenerateTransportConfig(
            CreateTestProfile("p1"),
            new SingBoxRuntimeOptions(TransportMode: TransportMode.Mixed),
            blockAllPolicy);
        JsonNode? sbRoot = JsonNode.Parse(sbJson);
        Assert.Equal("block", sbRoot?["route"]?["final"]?.GetValue<string>());
        JsonArray sbRules = sbRoot!["route"]!["rules"]!.AsArray();
        Assert.DoesNotContain(sbRules, r => r?["domain"] != null);
        Assert.DoesNotContain(sbRules, r => r?["auth_user"] != null);

        string xrayJson = XrayConfigGenerator.GenerateTransportConfig(
            CreateTestProfile("p1"),
            new XrayRuntimeOptions(TransportMode: TransportMode.Mixed),
            blockAllPolicy);
        JsonNode? xrayRoot = JsonNode.Parse(xrayJson);
        JsonArray xrayRules = xrayRoot!["routing"]!["rules"]!.AsArray();
        Assert.Equal("block", xrayRules[xrayRules.Count - 1]?["outboundTag"]?.GetValue<string>());
        Assert.DoesNotContain(xrayRules, r => r?["outboundTag"]?.GetValue<string>() is "direct" or "proxy");
    }

    [Fact]
    public void Xray_LanOnly_AppliesToAllMatchKinds_AndRejectsNonLanExactIp()
    {
        var rules = new[]
        {
            new PolicyRule("r-lan-domain", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "nas.local", new RouteDecision(RouteAction.Direct, LanOnly: true), Origin: PolicyRuleOrigin.Firewall),
            new PolicyRule("r-lan-public-ip", RuleScopeKind.Global, null, DestinationMatchKind.ExactIp, "8.8.8.8", new RouteDecision(RouteAction.Direct, LanOnly: true), Origin: PolicyRuleOrigin.Firewall),
            new PolicyRule("r-lan-supernet-v4", RuleScopeKind.Global, null, DestinationMatchKind.Cidr, "10.0.0.0/1", new RouteDecision(RouteAction.Direct, LanOnly: true), Origin: PolicyRuleOrigin.Firewall),
            new PolicyRule("r-lan-supernet-v6", RuleScopeKind.Global, null, DestinationMatchKind.Cidr, "fc00::/1", new RouteDecision(RouteAction.Direct, LanOnly: true), Origin: PolicyRuleOrigin.Firewall),
            new PolicyRule("r-lan-valid-cidr", RuleScopeKind.Global, null, DestinationMatchKind.Cidr, "10.10.0.0/16", new RouteDecision(RouteAction.Direct, LanOnly: true), Origin: PolicyRuleOrigin.Firewall),
            new PolicyRule("r-lan-private-v6", RuleScopeKind.Global, null, DestinationMatchKind.ExactIp, "fd00::1", new RouteDecision(RouteAction.Direct, LanOnly: true), Origin: PolicyRuleOrigin.Firewall)
        };
        PolicyDocument policy = CreateNormalPolicy(rules);

        string xrayJson = XrayConfigGenerator.GenerateTransportConfig(
            CreateTestProfile("p1"),
            new XrayRuntimeOptions(TransportMode: TransportMode.Mixed),
            policy);
        JsonNode? xrayRoot = JsonNode.Parse(xrayJson);
        Assert.Equal("IPOnDemand", xrayRoot?["routing"]?["domainStrategy"]?.GetValue<string>());
        JsonArray xrayRules = xrayRoot!["routing"]!["rules"]!.AsArray();

        JsonNode? domainRule = xrayRules.FirstOrDefault(r =>
            r?["outboundTag"]?.GetValue<string>() == "direct"
            && r["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "full:nas.local") == true);
        Assert.NotNull(domainRule);
        Assert.NotNull(domainRule!["ip"]);
        Assert.Contains("fc00::/7", domainRule["ip"]!.AsArray().Select(n => n!.GetValue<string>()));

        // Non-LAN public IP and overly broad supernets under LanOnly must NOT get a direct rule
        Assert.DoesNotContain(xrayRules, r =>
            r?["outboundTag"]?.GetValue<string>() == "direct"
            && r["ip"]?.AsArray().Any(ip => ip?.GetValue<string>() is "8.8.8.8/32" or "10.0.0.0/1" or "fc00::/1") == true);

        // Narrow LAN CIDR and private IPv6 ULA under LanOnly are allowed
        Assert.Contains(xrayRules, r =>
            r?["outboundTag"]?.GetValue<string>() == "direct"
            && r["ip"]?.AsArray().Any(ip => ip?.GetValue<string>() == "10.10.0.0/16") == true);
        Assert.Contains(xrayRules, r =>
            r?["outboundTag"]?.GetValue<string>() == "direct"
            && r["ip"]?.AsArray().Any(ip => ip?.GetValue<string>() == "fd00::1/128") == true);
    }

    [Fact]
    public void WfpFilterPlanCompiler_NormalMode_AppWithoutRulesIsBlocked_AndAppOrGroupRuleNeverWidensToGlobal()
    {
        var apps = new[]
        {
            new AppPolicyEntry(@"C:\Apps\browser.exe", "browser.exe", new[] { "grp-browsers" }, DefaultRoute: new RouteDecision(RouteAction.Direct, null, LanOnly: true))
        };
        var rules = new[]
        {
            new PolicyRule("fw-browser-lan", RuleScopeKind.App, @"C:\Apps\browser.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct, null, LanOnly: true), Origin: PolicyRuleOrigin.Firewall),
            new PolicyRule("r-grp", RuleScopeKind.Group, "grp-browsers", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct, null, LanOnly: true), Origin: PolicyRuleOrigin.Firewall)
        };
        PolicyDocument policy = CreateNormalPolicy(rules, apps);

        FirewallPlanDto dto = PolicyCoordinator.CompileFirewallPlan(policy, simulateFailure: false, @"C:\Cores\sing-box.exe");
        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(dto, fileExists: _ => true);

        Assert.Contains(compiled.Filters, f => f.Action == FirewallRuleAction.Block && f.Reason == "DefaultDeny");
        Assert.DoesNotContain(compiled.Filters, f =>
            f.Action == FirewallRuleAction.Allow
            && f.AppPath == null
            && f.RemoteAddress == null
            && !f.Reason.StartsWith("SystemException", StringComparison.Ordinal));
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

            PolicyDocument policy = CreateNormalPolicy() with
            {
                GlobalTransportMode = TransportMode.ProxyOnly
            };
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
            // Active core (sing-box.exe) gets narrow IP upstream rule (no wildcard '*' in ProxyOnly since upstream is an IP)
            Assert.Contains(dto.Rules, r =>
                r.Action == FirewallRuleAction.Allow
                && r.ScopeKind == FirewallRuleScopeKind.App
                && string.Equals(r.AppPathOrId, singBoxExe, StringComparison.OrdinalIgnoreCase)
                && r.DestinationPattern == "203.0.113.10:443");
            Assert.DoesNotContain(dto.Rules, r =>
                r.Action == FirewallRuleAction.Allow
                && string.Equals(r.AppPathOrId, singBoxExe, StringComparison.OrdinalIgnoreCase)
                && r.DestinationPattern == "*");
            // Inactive core (xray.exe) must NEVER receive any WFP allow rules
            Assert.DoesNotContain(dto.Rules, r =>
                r.Action == FirewallRuleAction.Allow
                && string.Equals(r.AppPathOrId, xrayExe, StringComparison.OrdinalIgnoreCase));

            WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(dto, fileExists: _ => true);
            Assert.Contains(compiled.Filters, f => f.Action == FirewallRuleAction.Allow && f.Reason == "SystemExceptionDns");
            Assert.Contains(compiled.Filters, f => f.Action == FirewallRuleAction.Allow && f.Reason == "SystemExceptionDhcp");
            // 15f: Global SystemExceptionLoopback (127.0.0.0/8) is closed; loopback is scoped to ProxyControl/core/allowed apps
            Assert.DoesNotContain(compiled.Filters, f => f.Action == FirewallRuleAction.Allow && f.Reason == "SystemExceptionLoopback");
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

    [Fact]
    public void PolicyCoordinator_NormalMode_DomainUpstream_AllowsOnlyActiveCoreOutbound_AndProtectsCoreLoopbackPort()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-10b-wfp-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string proxyControlExe = Path.Combine(tempDir, "ProxyControl.exe");
            string singBoxExe = Path.Combine(tempDir, "sing-box.exe");
            string xrayExe = Path.Combine(tempDir, "xray.exe");
            File.WriteAllText(proxyControlExe, string.Empty);
            File.WriteAllText(singBoxExe, string.Empty);
            File.WriteAllText(xrayExe, string.Empty);

            var domainProfile = new ProxyProfile(
                ProfileId: "p-domain",
                Name: "DomainVless",
                Protocol: ProfileProtocol.VLess,
                Host: "vpn.example.invalid",
                Port: 443,
                Password: "11111111-1111-1111-1111-111111111111",
                Encryption: "none");

            PolicyDocument policy = CreateNormalPolicy() with
            {
                ActiveCore = CoreEngineKind.Xray,
                Profiles = new[] { domainProfile }
            };

            FirewallPlanDto dto = PolicyCoordinator.CompileFirewallPlan(
                policy,
                simulateFailure: false,
                activeCoreExePath: xrayExe,
                coreInternalMixedPort: 10809,
                proxyControlExePath: proxyControlExe,
                hostResolver: _ => Array.Empty<System.Net.IPAddress>());

            // Active core (xray.exe) gets outbound allow for domain upstream; inactive sing-box.exe gets nothing
            Assert.Contains(dto.Rules, r =>
                r.Action == FirewallRuleAction.Allow
                && string.Equals(r.AppPathOrId, xrayExe, StringComparison.OrdinalIgnoreCase)
                && r.DestinationPattern == "*");
            Assert.DoesNotContain(dto.Rules, r =>
                r.Action == FirewallRuleAction.Allow
                && string.Equals(r.AppPathOrId, singBoxExe, StringComparison.OrdinalIgnoreCase));

            WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(dto, fileExists: _ => true);

            // 15f: Global 127.0.0.0/8 loopback is closed in Normal mode; narrow app-scoped loopback is used instead
            Assert.DoesNotContain(compiled.Filters, f =>
                f.Action == FirewallRuleAction.Allow
                && f.Reason == "SystemExceptionLoopback");

            // Internal core port (10809 & Xray HTTP 10810) is blocked for all other processes at WeightBlockRule > WeightSystemException
            foreach (ushort protectedPort in new ushort[] { 10809, 10810 })
            {
                var blockV4 = compiled.Filters.Where(f =>
                    f.Layer == WfpLayerKind.AleAuthConnectV4
                    && f.Action == FirewallRuleAction.Block
                    && f.AppPath == null
                    && f.RemoteAddress == "127.0.0.1"
                    && f.RemotePort == protectedPort).ToList();
                Assert.Equal(2, blockV4.Count);
                Assert.All(blockV4, f => Assert.True(f.Weight > WfpFilterPlanCompiler.WeightSystemException));

                var blockV6 = compiled.Filters.Where(f =>
                    f.Layer == WfpLayerKind.AleAuthConnectV6
                    && f.Action == FirewallRuleAction.Block
                    && f.AppPath == null
                    && f.RemoteAddress == "::1"
                    && f.RemotePort == protectedPort).ToList();
                Assert.Equal(2, blockV6.Count);
                Assert.All(blockV6, f => Assert.True(f.Weight > WfpFilterPlanCompiler.WeightSystemException));

                // ProxyControl.exe is explicitly allowed to reach the core port at WeightCoreLoopbackAllow > WeightBlockRule
                var allowV4 = compiled.Filters.Where(f =>
                    f.Layer == WfpLayerKind.AleAuthConnectV4
                    && f.Action == FirewallRuleAction.Allow
                    && string.Equals(f.AppPath, proxyControlExe, StringComparison.OrdinalIgnoreCase)
                    && f.RemoteAddress == "127.0.0.1"
                    && f.RemotePort == protectedPort).ToList();
                Assert.Equal(2, allowV4.Count);
                Assert.All(allowV4, f => Assert.True(f.Weight > blockV4[0].Weight));

                var allowV6 = compiled.Filters.Where(f =>
                    f.Layer == WfpLayerKind.AleAuthConnectV6
                    && f.Action == FirewallRuleAction.Allow
                    && string.Equals(f.AppPath, proxyControlExe, StringComparison.OrdinalIgnoreCase)
                    && f.RemoteAddress == "::1"
                    && f.RemotePort == protectedPort).ToList();
                Assert.Equal(2, allowV6.Count);
                Assert.All(allowV6, f => Assert.True(f.Weight > blockV6[0].Weight));
            }
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Theory]
    [InlineData("127.0.0.1", "Loopback")]
    [InlineData("::1", "Loopback")]
    [InlineData("::ffff:127.0.0.1", "Loopback")]
    [InlineData("192.168.1.5", "Lan")]
    [InlineData("fe80::1", "Lan")]
    [InlineData("fc00::1", "Lan")]
    [InlineData("fd12:3456:789a::1", "Lan")]
    [InlineData("::ffff:192.168.1.10", "Lan")]
    [InlineData("fec0::1", "Internet")]
    [InlineData("2606:4700:4700::1111", "Internet")]
    [InlineData("8.8.8.8", "Internet")]
    public void TcpProxyService_ClassifyNetworkZone_DelegatesToWfpLanAddress(string host, string expectedZone)
    {
        Assert.Equal(expectedZone, ProxyControl.Services.TcpProxyService.ClassifyNetworkZone(host));
    }

    [Theory]
    [InlineData(CoreEngineKind.SingBox)]
    [InlineData(CoreEngineKind.Xray)]
    public void PolicyCoordinator_CompileFirewallPlan_NormalMode_AllowsExplicitEssentialCores_WhileKeepingAutoCoreNarrowForIpUpstream(
        CoreEngineKind activeCore)
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12d-essentials-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string proxyControlExe = Path.Combine(tempDir, "ProxyControl.exe");
            string singBoxExe = Path.Combine(tempDir, "sing-box.exe");
            string xrayExe = Path.Combine(tempDir, "xray.exe");
            File.WriteAllText(proxyControlExe, string.Empty);
            File.WriteAllText(singBoxExe, string.Empty);
            File.WriteAllText(xrayExe, string.Empty);

            string activeCoreExe = activeCore == CoreEngineKind.Xray ? xrayExe : singBoxExe;
            string inactiveCoreExe = activeCore == CoreEngineKind.Xray ? singBoxExe : xrayExe;

            // 1. Without explicit essential-* rules, ProxyOnly + IP/CIDR upstream keeps active core narrow (203.0.113.10:443) and does not grant wildcard '*'
            PolicyDocument autoOnlyIpPolicy = CreateNormalPolicy() with
            {
                ActiveCore = activeCore,
                GlobalTransportMode = TransportMode.ProxyOnly
            };
            FirewallPlanDto autoOnlyPlan = PolicyCoordinator.CompileFirewallPlan(
                autoOnlyIpPolicy,
                simulateFailure: false,
                activeCoreExePath: activeCoreExe,
                proxyControlExePath: proxyControlExe);
            WfpCompiledPlan autoOnlyCompiled = WfpFilterPlanCompiler.Compile(autoOnlyPlan, fileExists: _ => true);

            Assert.Contains(autoOnlyCompiled.Filters, f =>
                f.Action == FirewallRuleAction.Allow
                && string.Equals(f.AppPath, activeCoreExe, StringComparison.OrdinalIgnoreCase)
                && f.RemoteAddress == "203.0.113.10"
                && f.RemotePort == 443);
            Assert.DoesNotContain(autoOnlyCompiled.Filters, f =>
                f.Action == FirewallRuleAction.Allow
                && string.Equals(f.AppPath, activeCoreExe, StringComparison.OrdinalIgnoreCase)
                && f.RemoteAddress == null
                && f.RemotePort == null);

            // 2. With Allow Essentials rules (ADR 0008 / 12d), Normal mode must NOT drop ProxyControl, sing-box, or Xray
            var essentialRules = new[]
            {
                new PolicyRule("essential-proxycontrol", RuleScopeKind.App, proxyControlExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct)),
                new PolicyRule("essential-sing-box", RuleScopeKind.App, singBoxExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct)),
                new PolicyRule("essential-xray", RuleScopeKind.App, xrayExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct))
            };

            PolicyDocument essentialsPolicy = CreateNormalPolicy(essentialRules) with
            {
                ActiveCore = activeCore
            };

            FirewallPlanDto essentialsPlan = PolicyCoordinator.CompileFirewallPlan(
                essentialsPolicy,
                simulateFailure: false,
                activeCoreExePath: activeCoreExe,
                proxyControlExePath: proxyControlExe);
            WfpCompiledPlan essentialsCompiled = WfpFilterPlanCompiler.Compile(essentialsPlan, fileExists: _ => true);

            Assert.Contains(essentialsCompiled.Filters, f =>
                f.Action == FirewallRuleAction.Allow
                && string.Equals(f.AppPath, activeCoreExe, StringComparison.OrdinalIgnoreCase)
                && f.RemoteAddress == null
                && f.RemotePort == null);
            Assert.Contains(essentialsCompiled.Filters, f =>
                f.Action == FirewallRuleAction.Allow
                && string.Equals(f.AppPath, inactiveCoreExe, StringComparison.OrdinalIgnoreCase)
                && f.RemoteAddress == null
                && f.RemotePort == null);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task PolicyCoordinator_SwitchingActiveCoreWithoutEssentialRules_UpdatesAutoCoreTarget_AndPreservesExplicitEssentials()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12d-switch-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = $"ProxyControlNext.Test.12d.Switch.{Guid.NewGuid():N}";
        var capturedPlans = new List<FirewallPlanDto>();

        using var fwServer = new NamedPipeIpcServer(
            pipeName,
            (req, _) =>
            {
                if (req.Command == IpcCommands.FirewallApplyPlan && !string.IsNullOrWhiteSpace(req.PayloadJson))
                {
                    FirewallPlanDto? plan = JsonSerializer.Deserialize<FirewallPlanDto>(req.PayloadJson!, IpcFraming.JsonOptions);
                    if (plan != null)
                    {
                        lock (capturedPlans)
                        {
                            capturedPlans.Add(plan);
                        }
                    }

                    return Task.FromResult(IpcResponse.Ok(req.CorrelationId, JsonSerializer.Serialize(new FirewallApplyResultDto
                    {
                        Applied = true,
                        ActiveGeneration = plan?.Generation ?? 0,
                        DryRunMode = true
                    }, IpcFraming.JsonOptions)));
                }

                return Task.FromResult(IpcResponse.Ok(req.CorrelationId));
            });
        fwServer.Start();

        try
        {
            var store = new PolicyStore(tempDir);
            var diagnostics = new InMemoryDiagnosticSink();
            var fwClient = new NamedPipeIpcClient(pipeName, "Test12d", "4.0.0");
            int corePort = FindFreeNonEphemeralPortPair(32800);
            using var coordinator = new PolicyCoordinator(store, fwClient, diagnostics, coreInternalMixedPort: corePort);

            string singBoxExe = Path.Combine(tempDir, "sing-box.exe");
            string xrayExe = Path.Combine(tempDir, "xray.exe");
            File.WriteAllText(singBoxExe, string.Empty);
            File.WriteAllText(xrayExe, string.Empty);

            var domainProfile = new ProxyProfile(
                ProfileId: "p-domain",
                Name: "DomainVless",
                Protocol: ProfileProtocol.VLess,
                Host: "vpn.example.invalid",
                Port: 443,
                Password: "11111111-1111-1111-1111-111111111111",
                Encryption: "none");

            // 1. Without explicit essential-* rules, auto-essential-active-core tracks only ActiveCore
            PolicyDocument singBoxPolicy = CreateNormalPolicy() with
            {
                ActiveCore = CoreEngineKind.SingBox,
                GlobalTransportMode = TransportMode.ProxyOnly,
                DefaultProxyProfileId = "p-domain",
                GlobalDefaultRoute = new RouteDecision(RouteAction.Proxy, "p-domain"),
                Profiles = new[] { domainProfile }
            };

            await coordinator.SaveDraftAsync(singBoxPolicy, "step1-save", CancellationToken.None);
            var (ok1, _, err1, _) = await coordinator.ApplyAndRestartAsync("step1-apply", simulateFirewallFailure: false, CancellationToken.None);
            Assert.True(ok1, err1);

            FirewallPlanDto plan1;
            lock (capturedPlans) { plan1 = capturedPlans.Last(); }
            WfpCompiledPlan compiled1 = WfpFilterPlanCompiler.Compile(plan1, fileExists: _ => true);
            Assert.Contains(compiled1.Filters, f => f.Action == FirewallRuleAction.Allow && f.RemoteAddress == null && f.RemotePort == null && string.Equals(Path.GetFileName(f.AppPath), "sing-box.exe", StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(compiled1.Filters, f => f.Action == FirewallRuleAction.Allow && f.RemoteAddress == null && f.RemotePort == null && string.Equals(Path.GetFileName(f.AppPath), "xray.exe", StringComparison.OrdinalIgnoreCase));

            // 2. Switch ActiveCore to Xray -> auto-essential-active-core moves to xray.exe
            PolicyDocument xrayPolicy = singBoxPolicy with { ActiveCore = CoreEngineKind.Xray };
            await coordinator.SaveDraftAsync(xrayPolicy, "step2-save", CancellationToken.None);
            var (ok2, _, err2, _) = await coordinator.ApplyAndRestartAsync("step2-apply", simulateFirewallFailure: false, CancellationToken.None);
            Assert.True(ok2, err2);

            FirewallPlanDto plan2;
            lock (capturedPlans) { plan2 = capturedPlans.Last(); }
            WfpCompiledPlan compiled2 = WfpFilterPlanCompiler.Compile(plan2, fileExists: _ => true);
            Assert.DoesNotContain(compiled2.Filters, f => f.Action == FirewallRuleAction.Allow && f.RemoteAddress == null && f.RemotePort == null && string.Equals(Path.GetFileName(f.AppPath), "sing-box.exe", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(compiled2.Filters, f => f.Action == FirewallRuleAction.Allow && f.RemoteAddress == null && f.RemotePort == null && string.Equals(Path.GetFileName(f.AppPath), "xray.exe", StringComparison.OrdinalIgnoreCase));

            // 3. When explicit Allow Essentials rules for BOTH cores are present, switching ActiveCore preserves both
            PolicyDocument immediateBothPolicy = CreateNormalPolicy(
                rules: new[]
                {
                    new PolicyRule("essential-xray", RuleScopeKind.App, xrayExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct)),
                    new PolicyRule("essential-sing-box", RuleScopeKind.App, singBoxExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct))
                }) with
            {
                ActiveCore = CoreEngineKind.SingBox,
                GlobalTransportMode = TransportMode.ProxyOnly,
                RuleApplicationMode = RuleApplicationMode.ImmediateV350
            };

            PolicyStateEnvelopeDto state3 = await coordinator.SaveDraftAsync(immediateBothPolicy, "step3-immediate", CancellationToken.None);
            PolicyDocument activeAfterImmediate = JsonSerializer.Deserialize<PolicyDocument>(state3.ActivePolicyJson!, PolicyStore.JsonOptions)!;
            Assert.Contains(activeAfterImmediate.FirewallRules!, r => string.Equals(r.RuleId, "essential-xray", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(activeAfterImmediate.FirewallRules!, r => string.Equals(r.RuleId, "essential-sing-box", StringComparison.OrdinalIgnoreCase));

            FirewallPlanDto plan3;
            lock (capturedPlans) { plan3 = capturedPlans.Last(); }
            WfpCompiledPlan compiled3 = WfpFilterPlanCompiler.Compile(plan3, fileExists: _ => true);
            Assert.Contains(compiled3.Filters, f => f.Action == FirewallRuleAction.Allow && f.RemoteAddress == null && string.Equals(Path.GetFileName(f.AppPath), "xray.exe", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(compiled3.Filters, f => f.Action == FirewallRuleAction.Allow && f.RemoteAddress == null && string.Equals(Path.GetFileName(f.AppPath), "sing-box.exe", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            await fwServer.StopAsync();
            if (Directory.Exists(tempDir))
            {
                try
                {
                    Directory.Delete(tempDir, recursive: true);
                }
                catch (IOException)
                {
                }
                catch (UnauthorizedAccessException)
                {
                }
            }
        }
    }

    private static int FindFreeNonEphemeralPortPair(int startPort)
    {
        for (int port = startPort; port < 48000; port += 2)
        {
            if (CanBindLoopback(port) && CanBindLoopback(port + 1))
            {
                return port;
            }
        }

        return TestPortAllocator.AllocateConsecutiveCoreBasePort();
    }

    private static bool CanBindLoopback(int port)
    {
        try
        {
            using var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, port);
            listener.Start();
            listener.Stop();
            return true;
        }
        catch (System.Net.Sockets.SocketException)
        {
            return false;
        }
    }
}
