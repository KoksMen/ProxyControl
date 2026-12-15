using ProxyControl.Cores;
using ProxyControl.Domain;
using ProxyControl.Network.Service;
using ProxyControl.Policy;
using Xunit;

namespace ProxyControl.Tests;

public sealed class AuditRegressionTests
{
    [Fact]
    public void PolicyEvaluator_Matches_AppWide_DestinationMatchKind_Any_Rules()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-firefox", RuleScopeKind.App, "firefox.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("r-app-any", RuleScopeKind.App, "firefox.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy)
            }
        };

        var eval = new PolicyEvaluator(policy);
        PolicyEvaluationResult res = eval.Evaluate(new ConnectionQuery(@"C:\Program Files\Mozilla Firefox\firefox.exe", "example.org", NetworkZone.Internet));
        Assert.Equal(RouteAction.Direct, res.Action);
        Assert.Equal("r-app-any", res.WinningRuleId);
    }

    [Fact]
    public void PolicyEvaluator_GlobalConflictKey_Matches_Both_Null_And_Empty_ScopeId()
    {
        string kNull = PolicyEvaluator.BuildConflictKey(RuleScopeKind.Global, null, new[] { "r2", "r1" });
        string kEmpty = PolicyEvaluator.BuildConflictKey(RuleScopeKind.Global, "", new[] { "r1", "r2" });
        Assert.Equal(kNull, kEmpty);

        var p1 = new ProxyProfile("p-test", "TestProxy", ProfileProtocol.Socks5, "127.0.0.1", 1080);
        var policy = PolicyDocument.CreateEmpty() with
        {
            Profiles = new[] { p1 },
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-app", RuleScopeKind.App, "app.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("r1", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "dup.test", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r2", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "dup.test", new RouteDecision(RouteAction.Proxy, "p-test"), Origin: PolicyRuleOrigin.Proxy)
            },
            ManualConflictWinners = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [kEmpty] = "r1"
            }
        };

        var eval = new PolicyEvaluator(policy);
        PolicyEvaluationResult res = eval.Evaluate(new ConnectionQuery("app.exe", "dup.test", NetworkZone.Internet));
        Assert.Equal(RouteAction.Direct, res.Action);
        Assert.Equal("r1", res.WinningRuleId);
    }

    [Fact]
    public void DestinationMatcher_Matches_IPv4Mapped_IPv6_Against_IPv4_Rules()
    {
        Assert.True(DestinationMatcher.Matches(DestinationMatchKind.ExactIp, "192.0.2.10", "::ffff:192.0.2.10"));
        Assert.True(DestinationMatcher.Matches(DestinationMatchKind.Cidr, "192.0.2.0/24", "::ffff:192.0.2.99"));
    }

    [Fact]
    public void ShareLinkParser_Preserves_Plus_In_Reality_Pbk_Handles_Sip002_Slash_And_Wrapped_Base64()
    {
        string vlessWithPlus = "vless://00000000-0000-0000-0000-000000000005@example.invalid:443?security=reality&sni=example.invalid&pbk=ABC+DEF+123&sid=01#PlusTest";
        ShareLinkParseResult r1 = ShareLinkParser.Parse(vlessWithPlus);
        Assert.True(r1.Success, r1.Error);
        Assert.Equal("ABC+DEF+123", r1.Profile!.Security!.PublicKey);

        string ssWithSlash = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@example.invalid:8388/?plugin=obfs-local%3Bobfs%3Dhttp#SlashSS";
        ShareLinkParseResult r2 = ShareLinkParser.Parse(ssWithSlash);
        Assert.True(r2.Success, r2.Error);
        Assert.Equal(8388, r2.Profile!.Port);

        string wrappedBase64 = "YWVzLTI1\r\nNi1nY206\ncGFzcw==";
        Assert.Equal("aes-256-gcm:pass", ShareLinkParser.TryBase64Decode(wrappedBase64));
    }

    [Fact]
    public void TrafficHistoryStore_Hydrates_Totals_Across_Restart()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"pcn-trf-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            using (var store1 = new TrafficHistoryStore(dir))
            {
                store1.Record(new CompletedConnectionInfo("app.exe", "example.com", 443, "Direct", null, 1200, 300));
            }

            using (var store2 = new TrafficHistoryStore(dir))
            {
                var snap = store2.GetSnapshot();
                Assert.Equal(1, snap.TotalConnections);
                Assert.Equal(1200, snap.TotalBytesDown);
                Assert.Equal(300, snap.TotalBytesUp);
            }
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void SingBoxConfigGenerator_Defaults_Reality_Utls_And_Handles_LanOnly_And_Empty_Group()
    {
        var realityNoFp = new ProxyProfile(
            "p-real",
            "RealityNoFp",
            ProfileProtocol.VLess,
            "example.invalid",
            443,
            Password: "00000000-0000-0000-0000-000000000001",
            Security: new StreamSecuritySettings(StreamSecurityKind.Reality, ServerName: "example.invalid", PublicKey: "ABC+DEF", ShortId: "01"));

        var policy = PolicyDocument.CreateEmpty() with
        {
            Profiles = new[] { realityNoFp },
            FirewallRules = new[]
            {
                new PolicyRule("r-lan", RuleScopeKind.App, "lanapp.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct, LanOnly: true), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("r-empty-grp", RuleScopeKind.Group, "grp-empty", DestinationMatchKind.ExactDomain, "secret.test", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy)
            }
        };

        string json = SingBoxConfigGenerator.GenerateMultiProfileTransportConfig(new[] { realityNoFp }, new SingBoxRuntimeOptions(TransportMode: TransportMode.ProxyOnly), policy);
        Assert.Contains("\"fingerprint\": \"chrome\"", json);
        Assert.Contains("\"ip_is_private\": true", json);
        Assert.DoesNotContain("secret.test", json); // Empty group rule must NOT become Global!
    }
}
