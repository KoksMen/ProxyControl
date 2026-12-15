using System.Diagnostics;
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
using ProxyControl.Services;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Ticket16cTransportSeparationTests
{
    private static PolicyDocument CreateBasePolicy(
        FirewallProtectionMode protectionMode,
        TransportMode transportMode,
        PolicyListMode listMode = PolicyListMode.WhiteList) => PolicyDocument.CreateEmpty() with
    {
        ProtectionMode = protectionMode,
        GlobalTransportMode = transportMode,
        ListMode = listMode,
        DefaultProxyProfileId = "p1",
        LocalProxyPort = 18080,
        LocalDnsPort = 18053,
        Profiles = new[]
        {
            new ProxyProfile("p1", "Proxy 1", ProfileProtocol.Socks5, "127.0.0.1", 10808, IsEnabled: true)
        }
    };

    [Fact]
    public void FirewallPlanBuilder_NormalMode_ReadsOnlyFirewallRules_IgnoresProxyRulesListModeAndApps()
    {
        string chromeExe = Path.Combine(Path.GetTempPath(), "proxycontrol-16c-chrome.exe");
        string edgeExe = Path.Combine(Path.GetTempPath(), "proxycontrol-16c-edge.exe");
        string firefoxExe = Path.Combine(Path.GetTempPath(), "proxycontrol-16c-firefox.exe");

        PolicyDocument policy = CreateBasePolicy(FirewallProtectionMode.Normal, TransportMode.ProxyOnly, PolicyListMode.BlackList) with
        {
            FirewallRules = new[]
            {
                new PolicyRule(
                    "fw-chrome",
                    RuleScopeKind.App,
                    chromeExe,
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Direct),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule(
                    "proxy-edge",
                    RuleScopeKind.App,
                    edgeExe,
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Proxy, "p1"),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Proxy)
            },
            Apps = new[]
            {
                new AppPolicyEntry(firefoxExe, "Firefox", Array.Empty<string>(), DefaultRoute: new RouteDecision(RouteAction.Proxy, "p1"))
            }
        };

        FirewallPlanDto plan = FirewallPlanBuilder.Build(policy);

        // chrome.exe has FirewallRules Allow * -> in ProxyOnly + Normal gets narrow loopback ONLY (NO wildcard internet allow!)
        Assert.Contains(plan.Rules, r =>
            r.IsLoopbackProxyRule
            && r.Action == FirewallRuleAction.Allow
            && string.Equals(r.AppPathOrId, chromeExe, StringComparison.OrdinalIgnoreCase)
            && string.Equals(r.DestinationPattern, "127.0.0.1:18080", StringComparison.Ordinal));
        Assert.DoesNotContain(plan.Rules, r =>
            !r.IsLoopbackProxyRule
            && r.Action == FirewallRuleAction.Allow
            && string.Equals(r.AppPathOrId, chromeExe, StringComparison.OrdinalIgnoreCase)
            && string.Equals(r.DestinationPattern, "*", StringComparison.Ordinal));

        // edge.exe (only ProxyRules) and firefox.exe (only Apps) have NO FirewallRules -> must get NO WFP allow or loopback
        Assert.DoesNotContain(plan.Rules, r =>
            string.Equals(r.AppPathOrId, edgeExe, StringComparison.OrdinalIgnoreCase)
            && r.Action == FirewallRuleAction.Allow);
        Assert.DoesNotContain(plan.Rules, r =>
            string.Equals(r.AppPathOrId, firefoxExe, StringComparison.OrdinalIgnoreCase)
            && r.Action == FirewallRuleAction.Allow);

        // ListMode BlackList vs WhiteList must produce identical WFP plans when FirewallRules are identical
        PolicyDocument whiteListPolicy = policy with { ListMode = PolicyListMode.WhiteList };
        FirewallPlanDto whiteListPlan = FirewallPlanBuilder.Build(whiteListPolicy);
        Assert.Equal(
            plan.Rules.Select(r => (r.RuleId, r.Action, r.AppPathOrId, r.DestinationPattern, r.NetworkZone)),
            whiteListPlan.Rules.Select(r => (r.RuleId, r.Action, r.AppPathOrId, r.DestinationPattern, r.NetworkZone)));
    }

    [Fact]
    public void FirewallPlanBuilder_ProxyOnlyNormal_OpensOnlyNarrowLoopback_AndDisabledClearsAllFilters()
    {
        string wildcardApp = Path.Combine(Path.GetTempPath(), "proxycontrol-16c-wild.exe");
        string domainApp = Path.Combine(Path.GetTempPath(), "proxycontrol-16c-domain.exe");

        PolicyDocument proxyOnly = CreateBasePolicy(FirewallProtectionMode.Normal, TransportMode.ProxyOnly) with
        {
            FirewallRules = new[]
            {
                new PolicyRule(
                    "fw-wild",
                    RuleScopeKind.App,
                    wildcardApp,
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Direct),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule(
                    "fw-domain",
                    RuleScopeKind.App,
                    domainApp,
                    DestinationMatchKind.ExactDomain,
                    "google.com",
                    new RouteDecision(RouteAction.Direct),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Firewall)
            }
        };

        FirewallPlanDto proxyOnlyPlan = FirewallPlanBuilder.Build(proxyOnly);
        foreach (string app in new[] { wildcardApp, domainApp })
        {
            Assert.Contains(proxyOnlyPlan.Rules, r =>
                r.IsLoopbackProxyRule && r.Action == FirewallRuleAction.Allow
                && string.Equals(r.AppPathOrId, app, StringComparison.OrdinalIgnoreCase)
                && string.Equals(r.DestinationPattern, "127.0.0.1:18080", StringComparison.Ordinal));
            Assert.Contains(proxyOnlyPlan.Rules, r =>
                r.IsLoopbackProxyRule && r.Action == FirewallRuleAction.Allow
                && string.Equals(r.AppPathOrId, app, StringComparison.OrdinalIgnoreCase)
                && string.Equals(r.DestinationPattern, "[::1]:18080", StringComparison.Ordinal));
            Assert.Contains(proxyOnlyPlan.Rules, r =>
                r.IsLoopbackProxyRule && r.Action == FirewallRuleAction.Allow
                && string.Equals(r.AppPathOrId, app, StringComparison.OrdinalIgnoreCase)
                && string.Equals(r.DestinationPattern, "127.0.0.1:18053", StringComparison.Ordinal));
            Assert.Contains(proxyOnlyPlan.Rules, r =>
                r.IsLoopbackProxyRule && r.Action == FirewallRuleAction.Allow
                && string.Equals(r.AppPathOrId, app, StringComparison.OrdinalIgnoreCase)
                && string.Equals(r.DestinationPattern, "[::1]:18053", StringComparison.Ordinal));
            Assert.DoesNotContain(proxyOnlyPlan.Rules, r =>
                !r.IsLoopbackProxyRule && r.Action == FirewallRuleAction.Allow
                && string.Equals(r.AppPathOrId, app, StringComparison.OrdinalIgnoreCase)
                && (string.Equals(r.DestinationPattern, "*", StringComparison.Ordinal)
                    || string.Equals(r.DestinationPattern, "google.com", StringComparison.Ordinal)));
        }

        // Same wildcard rule in TunOnly opens wildcard Allow *
        FirewallPlanDto tunPlan = FirewallPlanBuilder.Build(proxyOnly with { GlobalTransportMode = TransportMode.TunOnly });
        Assert.Contains(tunPlan.Rules, r =>
            !r.IsLoopbackProxyRule && r.Action == FirewallRuleAction.Allow
            && string.Equals(r.AppPathOrId, wildcardApp, StringComparison.OrdinalIgnoreCase)
            && string.Equals(r.DestinationPattern, "*", StringComparison.Ordinal));

        // Disabled mode removes all WFP filters
        FirewallPlanDto disabledPlan = FirewallPlanBuilder.Build(proxyOnly with { ProtectionMode = FirewallProtectionMode.Disabled });
        WfpCompiledPlan compiledDisabled = WfpFilterPlanCompiler.Compile(disabledPlan, fileExists: _ => true);
        Assert.Empty(compiledDisabled.Filters);
    }

    [Theory]
    [InlineData(TransportMode.TunOnly, PolicyListMode.WhiteList)]
    [InlineData(TransportMode.Mixed, PolicyListMode.WhiteList)]
    [InlineData(TransportMode.ProxyOnly, PolicyListMode.WhiteList)]
    [InlineData(TransportMode.TunOnly, PolicyListMode.BlackList)]
    [InlineData(TransportMode.Mixed, PolicyListMode.BlackList)]
    [InlineData(TransportMode.ProxyOnly, PolicyListMode.BlackList)]
    public void Cores_NormalMode_WildcardFirewallAllow_AppliesProxyRulesAndListMode_AndBlocksUnpermittedApp(
        TransportMode transportMode,
        PolicyListMode listMode)
    {
        PolicyDocument policy = CreateBasePolicy(FirewallProtectionMode.Normal, transportMode, listMode) with
        {
            FirewallRules = new[]
            {
                new PolicyRule(
                    "fw-chrome",
                    RuleScopeKind.App,
                    "chrome.exe",
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Direct),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule(
                    "proxy-google",
                    RuleScopeKind.Global,
                    null,
                    DestinationMatchKind.ExactDomain,
                    "google.com",
                    new RouteDecision(RouteAction.Proxy, "p1"),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule(
                    "proxy-edge",
                    RuleScopeKind.App,
                    "edge.exe",
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Proxy, "p1"),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Proxy)
            }
        };

        string sbJson = SingBoxConfigGenerator.GenerateMultiProfileTransportConfig(
            policy.Profiles,
            new SingBoxRuntimeOptions(TransportMode: transportMode),
            policy,
            policy.DefaultProxyProfileId);
        string xrJson = XrayConfigGenerator.GenerateMultiProfileTransportConfig(
            policy.Profiles,
            new XrayRuntimeOptions(TransportMode: transportMode),
            policy,
            policy.DefaultProxyProfileId);

        string expectedOtherForChrome = listMode == PolicyListMode.BlackList ? "proxy" : "direct";

        Assert.Equal("proxy", EvaluateSingBoxRoute(sbJson, "tun-in", "chrome.exe", "google.com"));
        Assert.Equal("proxy", EvaluateXrayRoute(xrJson, "tun-in", "chrome.exe", "google.com"));

        Assert.Equal(expectedOtherForChrome, EvaluateSingBoxRoute(sbJson, "tun-in", "chrome.exe", "youtube.com"));
        Assert.Equal(expectedOtherForChrome, EvaluateXrayRoute(xrJson, "tun-in", "chrome.exe", "youtube.com"));

        // edge.exe has NO FirewallRules Allow -> must be blocked even though it has a ProxyRules Allow rule and google.com is Global Proxy
        Assert.Equal("block", EvaluateSingBoxRoute(sbJson, "tun-in", "edge.exe", "google.com"));
        Assert.Equal("block", EvaluateXrayRoute(xrJson, "tun-in", "edge.exe", "google.com"));
        Assert.Equal("block", EvaluateSingBoxRoute(sbJson, "tun-in", "edge.exe", "youtube.com"));
        Assert.Equal("block", EvaluateXrayRoute(xrJson, "tun-in", "edge.exe", "youtube.com"));
    }

    [Fact]
    public void Cores_NormalMode_FirewallBlock_OverridesProxyAllowRules()
    {
        PolicyDocument policy = CreateBasePolicy(FirewallProtectionMode.Normal, TransportMode.TunOnly, PolicyListMode.WhiteList) with
        {
            FirewallRules = new[]
            {
                new PolicyRule(
                    "fw-chrome-allow",
                    RuleScopeKind.App,
                    "chrome.exe",
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Direct),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule(
                    "fw-chrome-block-yt",
                    RuleScopeKind.App,
                    "chrome.exe",
                    DestinationMatchKind.ExactDomain,
                    "youtube.com",
                    new RouteDecision(RouteAction.Block),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule(
                    "proxy-chrome-yt",
                    RuleScopeKind.App,
                    "chrome.exe",
                    DestinationMatchKind.ExactDomain,
                    "youtube.com",
                    new RouteDecision(RouteAction.Proxy, "p1"),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Proxy)
            }
        };

        string sbJson = SingBoxConfigGenerator.GenerateMultiProfileTransportConfig(
            policy.Profiles,
            new SingBoxRuntimeOptions(TransportMode: TransportMode.TunOnly),
            policy,
            policy.DefaultProxyProfileId);
        string xrJson = XrayConfigGenerator.GenerateMultiProfileTransportConfig(
            policy.Profiles,
            new XrayRuntimeOptions(TransportMode: TransportMode.TunOnly),
            policy,
            policy.DefaultProxyProfileId);

        Assert.Equal("block", EvaluateSingBoxRoute(sbJson, "tun-in", "chrome.exe", "youtube.com"));
        Assert.Equal("block", EvaluateXrayRoute(xrJson, "tun-in", "chrome.exe", "youtube.com"));
        Assert.Equal("direct", EvaluateSingBoxRoute(sbJson, "tun-in", "chrome.exe", "example.com"));
        Assert.Equal("direct", EvaluateXrayRoute(xrJson, "tun-in", "chrome.exe", "example.com"));
    }

    [Theory]
    [InlineData(PolicyListMode.WhiteList)]
    [InlineData(PolicyListMode.BlackList)]
    public async Task Cores_NormalMode_DomainScopedFirewallAllow_EnforcesKpp1IntersectionAndKpp2Routing_AndPassesCliValidation(
        PolicyListMode listMode)
    {
        PolicyDocument policy = CreateBasePolicy(FirewallProtectionMode.Normal, TransportMode.Mixed, listMode) with
        {
            FirewallRules = new[]
            {
                new PolicyRule(
                    "fw-chrome-google",
                    RuleScopeKind.App,
                    "chrome.exe",
                    DestinationMatchKind.WildcardDomain,
                    "*.google.com",
                    new RouteDecision(RouteAction.Direct),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule(
                    "proxy-chrome-mail-direct",
                    RuleScopeKind.App,
                    "chrome.exe",
                    DestinationMatchKind.ExactDomain,
                    "mail.google.com",
                    new RouteDecision(RouteAction.Direct),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule(
                    "proxy-youtube",
                    RuleScopeKind.Global,
                    null,
                    DestinationMatchKind.ExactDomain,
                    "youtube.com",
                    new RouteDecision(RouteAction.Proxy, "p1"),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Proxy)
            }
        };

        string sbJson = SingBoxConfigGenerator.GenerateMultiProfileTransportConfig(
            policy.Profiles,
            new SingBoxRuntimeOptions(TransportMode: TransportMode.Mixed),
            policy,
            policy.DefaultProxyProfileId);
        string xrJson = XrayConfigGenerator.GenerateMultiProfileTransportConfig(
            policy.Profiles,
            new XrayRuntimeOptions(TransportMode: TransportMode.Mixed),
            policy,
            policy.DefaultProxyProfileId);

        string expectedDocs = listMode == PolicyListMode.BlackList ? "proxy" : "direct";

        Assert.Equal("direct", EvaluateSingBoxRoute(sbJson, "tun-in", "chrome.exe", "mail.google.com"));
        Assert.Equal("direct", EvaluateXrayRoute(xrJson, "tun-in", "chrome.exe", "mail.google.com"));

        Assert.Equal(expectedDocs, EvaluateSingBoxRoute(sbJson, "tun-in", "chrome.exe", "docs.google.com"));
        Assert.Equal(expectedDocs, EvaluateXrayRoute(xrJson, "tun-in", "chrome.exe", "docs.google.com"));

        // youtube.com is NOT permitted by KPP 1 (chrome.exe only allows *.google.com), even though it's in ProxyRules!
        Assert.Equal("block", EvaluateSingBoxRoute(sbJson, "tun-in", "chrome.exe", "youtube.com"));
        Assert.Equal("block", EvaluateXrayRoute(xrJson, "tun-in", "chrome.exe", "youtube.com"));

        var mgr = new CoreProcessManager(new InMemoryDiagnosticSink());
        string? sbExe = EssentialRuleConventions.FindCoreExecutable("sing-box.exe");
        if (!string.IsNullOrWhiteSpace(sbExe) && File.Exists(sbExe))
        {
            CliConfigValidationResult sbRes = await mgr.ValidateConfigViaCliAsync(CoreEngineKind.SingBox, sbExe, sbJson, $"16c-sb-{listMode}");
            Assert.True(sbRes.IsValid, sbRes.SanitizedOutput);
        }

        string? xrayExe = EssentialRuleConventions.FindCoreExecutable("xray.exe");
        if (!string.IsNullOrWhiteSpace(xrayExe) && File.Exists(xrayExe))
        {
            CliConfigValidationResult xrRes = await mgr.ValidateConfigViaCliAsync(CoreEngineKind.Xray, xrayExe, xrJson, $"16c-xr-{listMode}");
            Assert.True(xrRes.IsValid, xrRes.SanitizedOutput);
        }
    }

    [Theory]
    [InlineData(PolicyListMode.WhiteList, "direct")]
    [InlineData(PolicyListMode.BlackList, "proxy")]
    public void Cores_DisabledMode_IgnoresFirewallBlocks_WhileApplyingProxyRulesAndListMode(
        PolicyListMode listMode,
        string expectedDefaultOutbound)
    {
        PolicyDocument policy = CreateBasePolicy(FirewallProtectionMode.Disabled, TransportMode.TunOnly, listMode) with
        {
            FirewallRules = new[]
            {
                new PolicyRule(
                    "fw-chrome-block",
                    RuleScopeKind.App,
                    "chrome.exe",
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Block),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule(
                    "proxy-google",
                    RuleScopeKind.Global,
                    null,
                    DestinationMatchKind.ExactDomain,
                    "google.com",
                    new RouteDecision(RouteAction.Proxy, "p1"),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule(
                    "proxy-ads-block",
                    RuleScopeKind.App,
                    "chrome.exe",
                    DestinationMatchKind.ExactDomain,
                    "ads.example",
                    new RouteDecision(RouteAction.Block),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Proxy)
            }
        };

        string sbJson = SingBoxConfigGenerator.GenerateMultiProfileTransportConfig(
            policy.Profiles,
            new SingBoxRuntimeOptions(TransportMode: TransportMode.TunOnly),
            policy,
            policy.DefaultProxyProfileId);
        string xrJson = XrayConfigGenerator.GenerateMultiProfileTransportConfig(
            policy.Profiles,
            new XrayRuntimeOptions(TransportMode: TransportMode.TunOnly),
            policy,
            policy.DefaultProxyProfileId);

        Assert.Equal("proxy", EvaluateSingBoxRoute(sbJson, "tun-in", "chrome.exe", "google.com"));
        Assert.Equal("proxy", EvaluateXrayRoute(xrJson, "tun-in", "chrome.exe", "google.com"));

        Assert.Equal("block", EvaluateSingBoxRoute(sbJson, "tun-in", "chrome.exe", "ads.example"));
        Assert.Equal("block", EvaluateXrayRoute(xrJson, "tun-in", "chrome.exe", "ads.example"));

        Assert.Equal(expectedDefaultOutbound, EvaluateSingBoxRoute(sbJson, "tun-in", "edge.exe", "example.org"));
        Assert.Equal(expectedDefaultOutbound, EvaluateXrayRoute(xrJson, "tun-in", "edge.exe", "example.org"));
    }

    [Fact]
    public void FirewallPlanBuilder_ProxyOnlyNormal_AppBlockWildcardWithNarrowDomainAllow_PreservesLoopback()
    {
        string appExe = Path.Combine(Path.GetTempPath(), "proxycontrol-16c-override-loopback.exe");
        PolicyDocument policy = CreateBasePolicy(FirewallProtectionMode.Normal, TransportMode.ProxyOnly) with
        {
            FirewallRules = new[]
            {
                new PolicyRule(
                    "fw-app-block-all",
                    RuleScopeKind.App,
                    appExe,
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Block),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule(
                    "fw-app-allow-domain",
                    RuleScopeKind.App,
                    appExe,
                    DestinationMatchKind.ExactDomain,
                    "api.example.com",
                    new RouteDecision(RouteAction.Direct),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Firewall)
            }
        };

        FirewallPlanDto plan = FirewallPlanBuilder.Build(policy);
        Assert.Contains(plan.Rules, r =>
            r.IsLoopbackProxyRule && r.Action == FirewallRuleAction.Allow
            && string.Equals(r.AppPathOrId, appExe, StringComparison.OrdinalIgnoreCase)
            && string.Equals(r.DestinationPattern, "127.0.0.1:18080", StringComparison.Ordinal));
        Assert.DoesNotContain(plan.Rules, r =>
            !r.IsLoopbackProxyRule && r.Action == FirewallRuleAction.Allow
            && string.Equals(r.AppPathOrId, appExe, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Cores_NormalMode_ScopedFirewallAllow_RespectsKpp2BlocksAndBlockOverlays_EvenWhenClamped()
    {
        PolicyDocument policy = CreateBasePolicy(FirewallProtectionMode.Normal, TransportMode.Mixed, PolicyListMode.WhiteList) with
        {
            FirewallRules = new[]
            {
                new PolicyRule(
                    "fw-chrome-allow-google",
                    RuleScopeKind.App,
                    "chrome.exe",
                    DestinationMatchKind.WildcardDomain,
                    "*.google.com",
                    new RouteDecision(RouteAction.Direct),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule(
                    "fw-chrome-block-all",
                    RuleScopeKind.App,
                    "chrome.exe",
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Block),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule(
                    "proxy-global-block-evil",
                    RuleScopeKind.Global,
                    null,
                    DestinationMatchKind.ExactDomain,
                    "evil.google.com",
                    new RouteDecision(RouteAction.Block),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule(
                    "proxy-app-docs",
                    RuleScopeKind.App,
                    "chrome.exe",
                    DestinationMatchKind.ExactDomain,
                    "docs.google.com",
                    new RouteDecision(RouteAction.Proxy, "p1"),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Proxy)
            },
            BlockOverlays = new[]
            {
                new BlockOverlayEntry(
                    "ui-overlay-ads",
                    RuleScopeKind.App,
                    "chrome.exe",
                    DestinationMatchKind.ExactDomain,
                    "ads.google.com",
                    DateTimeOffset.UtcNow.AddHours(1),
                    "ProxyBlockOverlay")
            }
        };

        string sbJson = SingBoxConfigGenerator.GenerateMultiProfileTransportConfig(
            policy.Profiles,
            new SingBoxRuntimeOptions(TransportMode: TransportMode.Mixed),
            policy,
            policy.DefaultProxyProfileId);
        string xrJson = XrayConfigGenerator.GenerateMultiProfileTransportConfig(
            policy.Profiles,
            new XrayRuntimeOptions(TransportMode: TransportMode.Mixed),
            policy,
            policy.DefaultProxyProfileId);

        Assert.Equal("block", EvaluateSingBoxRoute(sbJson, "tun-in", "chrome.exe", "evil.google.com"));
        Assert.Equal("block", EvaluateXrayRoute(xrJson, "tun-in", "chrome.exe", "evil.google.com"));

        Assert.Equal("block", EvaluateSingBoxRoute(sbJson, "tun-in", "chrome.exe", "ads.google.com"));
        Assert.Equal("block", EvaluateXrayRoute(xrJson, "tun-in", "chrome.exe", "ads.google.com"));

        Assert.Equal("proxy", EvaluateSingBoxRoute(sbJson, "tun-in", "chrome.exe", "docs.google.com"));
        Assert.Equal("proxy", EvaluateXrayRoute(xrJson, "tun-in", "chrome.exe", "docs.google.com"));

        Assert.Equal("direct", EvaluateSingBoxRoute(sbJson, "tun-in", "chrome.exe", "mail.google.com"));
        Assert.Equal("direct", EvaluateXrayRoute(xrJson, "tun-in", "chrome.exe", "mail.google.com"));

        Assert.Equal("block", EvaluateSingBoxRoute(sbJson, "tun-in", "chrome.exe", "example.org"));
        Assert.Equal("block", EvaluateXrayRoute(xrJson, "tun-in", "chrome.exe", "example.org"));
    }

    [Fact]
    public void Cores_NormalMode_GlobalScopedFirewallAllow_RespectsPerAppKpp2Rules()
    {
        PolicyDocument policy = CreateBasePolicy(FirewallProtectionMode.Normal, TransportMode.TunOnly, PolicyListMode.WhiteList) with
        {
            FirewallRules = new[]
            {
                new PolicyRule(
                    "fw-global-example",
                    RuleScopeKind.Global,
                    null,
                    DestinationMatchKind.ExactDomain,
                    "example.com",
                    new RouteDecision(RouteAction.Direct),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule(
                    "proxy-chrome-example",
                    RuleScopeKind.App,
                    "chrome.exe",
                    DestinationMatchKind.ExactDomain,
                    "example.com",
                    new RouteDecision(RouteAction.Proxy, "p1"),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Proxy)
            }
        };

        string sbJson = SingBoxConfigGenerator.GenerateMultiProfileTransportConfig(
            policy.Profiles,
            new SingBoxRuntimeOptions(TransportMode: TransportMode.TunOnly),
            policy,
            policy.DefaultProxyProfileId);
        string xrJson = XrayConfigGenerator.GenerateMultiProfileTransportConfig(
            policy.Profiles,
            new XrayRuntimeOptions(TransportMode: TransportMode.TunOnly),
            policy,
            policy.DefaultProxyProfileId);

        Assert.Equal("proxy", EvaluateSingBoxRoute(sbJson, "tun-in", "chrome.exe", "example.com"));
        Assert.Equal("proxy", EvaluateXrayRoute(xrJson, "tun-in", "chrome.exe", "example.com"));

        Assert.Equal("direct", EvaluateSingBoxRoute(sbJson, "tun-in", "edge.exe", "example.com"));
        Assert.Equal("direct", EvaluateXrayRoute(xrJson, "tun-in", "edge.exe", "example.com"));

        Assert.Equal("block", EvaluateSingBoxRoute(sbJson, "tun-in", "chrome.exe", "other.org"));
        Assert.Equal("block", EvaluateXrayRoute(xrJson, "tun-in", "chrome.exe", "other.org"));
    }

    [Fact]
    public void Cores_DisabledMode_BlackListWithoutDefaultProfile_ResolvesToDirect()
    {
        PolicyDocument policy = CreateBasePolicy(FirewallProtectionMode.Disabled, TransportMode.TunOnly, PolicyListMode.BlackList) with
        {
            DefaultProxyProfileId = null
        };

        string sbJson = SingBoxConfigGenerator.GenerateMultiProfileTransportConfig(
            policy.Profiles,
            new SingBoxRuntimeOptions(TransportMode: TransportMode.TunOnly),
            policy,
            defaultProfileId: null);
        string xrJson = XrayConfigGenerator.GenerateMultiProfileTransportConfig(
            policy.Profiles,
            new XrayRuntimeOptions(TransportMode: TransportMode.TunOnly),
            policy,
            defaultProfileId: null);

        Assert.Equal("direct", EvaluateSingBoxRoute(sbJson, "tun-in", "edge.exe", "example.org"));
        Assert.Equal("direct", EvaluateXrayRoute(xrJson, "tun-in", "edge.exe", "example.org"));
    }

    [Fact]
    public async Task TcpProxyService_ProxyOnlyNormal_EnforcesKpp1DomainsAndPermitsDirectWhiteListTraffic()
    {
        PolicyDocument policy = CreateBasePolicy(FirewallProtectionMode.Normal, TransportMode.ProxyOnly, PolicyListMode.WhiteList) with
        {
            FirewallRules = new[]
            {
                new PolicyRule(
                    "fw-chrome",
                    RuleScopeKind.App,
                    "chrome.exe",
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Direct),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule(
                    "fw-domainapp",
                    RuleScopeKind.App,
                    "domainapp.exe",
                    DestinationMatchKind.ExactDomain,
                    "localhost",
                    new RouteDecision(RouteAction.Direct),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule(
                    "proxy-edge",
                    RuleScopeKind.App,
                    "edge.exe",
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Direct),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Proxy)
            }
        };

        await RunWithLiveProxyAsync(policy, async (proxyPort, echoPort) =>
        {
            // 1. chrome.exe (Firewall Allow *) + WhiteList/Direct reaches echo server cleanly -> 200 OK
            string chromeResp = await SendHttpConnectAsync(proxyPort, $"127.0.0.1:{echoPort}", "chrome.exe");
            Assert.Contains("200", chromeResp, StringComparison.Ordinal);

            // 2. domainapp.exe (Firewall Allow ExactDomain "localhost") reaches localhost -> 200 OK, but disallowed host -> 403
            string domainOkResp = await SendHttpConnectAsync(proxyPort, $"localhost:{echoPort}", "domainapp.exe");
            Assert.Contains("200", domainOkResp, StringComparison.Ordinal);

            string domainBlockedResp = await SendHttpConnectAsync(proxyPort, "example.invalid:443", "domainapp.exe");
            Assert.Contains("403", domainBlockedResp, StringComparison.Ordinal);

            // 3. edge.exe has NO FirewallRules -> 403 Forbidden despite ProxyRules Allow
            string edgeResp = await SendHttpConnectAsync(proxyPort, $"127.0.0.1:{echoPort}", "edge.exe");
            Assert.Contains("403", edgeResp, StringComparison.Ordinal);
        });
    }

    [Fact]
    public async Task TcpProxyService_DisabledMode_RoutesByKpp2EvenWhenFirewallBlocksAndPidUnknown()
    {
        PolicyDocument policy = CreateBasePolicy(FirewallProtectionMode.Disabled, TransportMode.ProxyOnly, PolicyListMode.WhiteList) with
        {
            FirewallRules = new[]
            {
                new PolicyRule(
                    "fw-chrome-block",
                    RuleScopeKind.App,
                    "chrome.exe",
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Block),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule(
                    "proxy-ads-block",
                    RuleScopeKind.Global,
                    null,
                    DestinationMatchKind.ExactDomain,
                    "ads.example",
                    new RouteDecision(RouteAction.Block),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Proxy)
            }
        };

        await RunWithLiveProxyAsync(policy, async (proxyPort, echoPort) =>
        {
            // FireWall Block is ignored in Disabled mode, Direct works even with Unknown PID
            string directResp = await SendHttpConnectAsync(proxyPort, $"127.0.0.1:{echoPort}", appHeader: null);
            Assert.Contains("200", directResp, StringComparison.Ordinal);

            // KPP 2 ProxyRules Block is still enforced!
            string adsResp = await SendHttpConnectAsync(proxyPort, "ads.example:443", "chrome.exe");
            Assert.Contains("403", adsResp, StringComparison.Ordinal);
        });
    }

    private static async Task RunWithLiveProxyAsync(PolicyDocument policy, Func<int, int, Task> exerciseAsync)
    {
        using var echoListener = new TcpListener(IPAddress.Loopback, 0);
        echoListener.Start();
        int echoPort = ((IPEndPoint)echoListener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        Task serverLoop = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    using TcpClient serverClient = await echoListener.AcceptTcpClientAsync(cts.Token);
                    using NetworkStream s = serverClient.GetStream();
                    byte[] buf = new byte[512];
                    int read = await s.ReadAsync(buf, cts.Token);
                    if (read > 0)
                    {
                        byte[] resp = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
                        await s.WriteAsync(resp, cts.Token);
                    }
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (SocketException ex)
                {
                    Trace.WriteLine($"[Ticket16cTest] Echo listener stopped: {ex.SocketErrorCode}");
                    break;
                }
            }
        });

        string tempDir = Path.Combine(Path.GetTempPath(), $"pc-16c-proxy-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var store = new PolicyStore(tempDir);
            store.SaveEffective(policy);

            using INetworkCoordinator coordinator = new PolicyCoordinator(
                store,
                new NamedPipeIpcClient($"unused-fw-{Guid.NewGuid():N}", "Test", "4.0.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
            await coordinator.InitializeAsync();

            var monitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
            var proxy = new TcpProxyService(monitor)
            {
                BindAddress = IPAddress.Loopback,
                LocalPort = 0,
                EnableSystemProxyManagement = false,
                AllowHeaderAppOverride = true,
                PidLookupOverride = _ => Task.FromResult(0)
            };
            proxy.AttachCoordinator(coordinator);
            proxy.UpdateConfig(
                new AppConfig { LocalProxyPort = 0, IsSystemProxyEnabled = false, CurrentMode = RuleMode.WhiteList },
                new List<ProxyItem>());

            proxy.Start();
            try
            {
                await exerciseAsync(proxy.ListeningPort, echoPort);
            }
            finally
            {
                proxy.Stop();
            }
        }
        finally
        {
            cts.Cancel();
            echoListener.Stop();
            try
            {
                await serverLoop;
            }
            catch (OperationCanceledException ex)
            {
                Trace.WriteLine($"[Ticket16cTest] Echo loop canceled on teardown: {ex.Message}");
            }

            try
            {
                Directory.Delete(tempDir, true);
            }
            catch (IOException ex)
            {
                Trace.WriteLine($"[Ticket16cTest] Failed to clean temp dir '{tempDir}': {ex.Message}");
            }
        }
    }

    private static async Task<string> SendHttpConnectAsync(int proxyPort, string authority, string? appHeader)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, proxyPort);
        using NetworkStream stream = client.GetStream();
        string headerLine = string.IsNullOrWhiteSpace(appHeader) ? string.Empty : $"X-ProxyControl-App: {appHeader}\r\n";
        string req = $"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n{headerLine}\r\n";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(req));
        await stream.FlushAsync();

        var sb = new StringBuilder();
        byte[] buf = new byte[512];
        int read = await stream.ReadAsync(buf);
        if (read > 0)
        {
            sb.Append(Encoding.ASCII.GetString(buf, 0, read));
        }

        if (sb.ToString().Contains("200", StringComparison.Ordinal))
        {
            await stream.WriteAsync(Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"));
            await stream.FlushAsync();
            int bodyRead = await stream.ReadAsync(buf);
            if (bodyRead > 0)
            {
                sb.Append(Encoding.ASCII.GetString(buf, 0, bodyRead));
            }
        }

        return sb.ToString();
    }

    private static string EvaluateSingBoxRoute(string json, string inboundTag, string? processName, string? domain)
    {
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement route = doc.RootElement.GetProperty("route");
        string finalOutbound = route.GetProperty("final").GetString()!;

        foreach (JsonElement rule in route.GetProperty("rules").EnumerateArray())
        {
            if (rule.TryGetProperty("auth_user", out _)) continue;
            if (rule.TryGetProperty("protocol", out _)) continue;
            if (rule.TryGetProperty("ip_is_private", out _)) continue;
            if (rule.TryGetProperty("inbound", out JsonElement inb) && !ContainsString(inb, inboundTag)) continue;
            if (rule.TryGetProperty("process_name", out JsonElement procs) && !MatchesProcess(procs, processName)) continue;

            if (rule.TryGetProperty("domain", out JsonElement doms))
            {
                if (string.IsNullOrWhiteSpace(domain) || !ContainsString(doms, domain)) continue;
            }
            if (rule.TryGetProperty("domain_suffix", out JsonElement suffixes))
            {
                if (string.IsNullOrWhiteSpace(domain) || !MatchesDomainSuffix(suffixes, domain)) continue;
            }
            if (rule.TryGetProperty("ip_cidr", out _))
            {
                continue;
            }

            if (rule.TryGetProperty("action", out JsonElement act) && string.Equals(act.GetString(), "reject", StringComparison.Ordinal))
            {
                return "block";
            }
            if (rule.TryGetProperty("outbound", out JsonElement outb))
            {
                return outb.GetString()!;
            }
        }

        return finalOutbound;
    }

    private static string EvaluateXrayRoute(string json, string inboundTag, string? processName, string? domain)
    {
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement rules = doc.RootElement.GetProperty("routing").GetProperty("rules");

        foreach (JsonElement rule in rules.EnumerateArray())
        {
            if (rule.TryGetProperty("user", out _)) continue;
            if (rule.TryGetProperty("protocol", out _)) continue;
            if (rule.TryGetProperty("inboundTag", out JsonElement inb) && !ContainsString(inb, inboundTag)) continue;
            if (rule.TryGetProperty("process", out JsonElement procs) && !MatchesProcess(procs, processName)) continue;

            if (rule.TryGetProperty("domain", out JsonElement doms))
            {
                if (string.IsNullOrWhiteSpace(domain) || !MatchesXrayDomain(doms, domain)) continue;
            }
            if (rule.TryGetProperty("ip", out _))
            {
                continue;
            }

            if (rule.TryGetProperty("outboundTag", out JsonElement outb))
            {
                return outb.GetString()!;
            }
        }

        return "<unmatched>";
    }

    private static bool ContainsString(JsonElement array, string target) =>
        array.EnumerateArray().Any(e => string.Equals(e.GetString(), target, StringComparison.OrdinalIgnoreCase));

    private static bool MatchesProcess(JsonElement array, string? processName)
    {
        if (string.IsNullOrWhiteSpace(processName)) return false;
        string fileName = Path.GetFileName(processName);
        return array.EnumerateArray().Any(e =>
        {
            string? val = e.GetString();
            if (string.IsNullOrWhiteSpace(val)) return false;
            return string.Equals(val, processName, StringComparison.OrdinalIgnoreCase)
                || string.Equals(Path.GetFileName(val), fileName, StringComparison.OrdinalIgnoreCase);
        });
    }

    private static bool MatchesDomainSuffix(JsonElement array, string domain)
    {
        return array.EnumerateArray().Any(e =>
        {
            string suffix = (e.GetString() ?? string.Empty).TrimStart('.');
            if (string.IsNullOrWhiteSpace(suffix)) return false;
            return string.Equals(domain, suffix, StringComparison.OrdinalIgnoreCase)
                || domain.EndsWith("." + suffix, StringComparison.OrdinalIgnoreCase);
        });
    }

    private static bool MatchesXrayDomain(JsonElement array, string domain)
    {
        return array.EnumerateArray().Any(e =>
        {
            string entry = e.GetString() ?? string.Empty;
            if (entry.StartsWith("full:", StringComparison.OrdinalIgnoreCase))
                return string.Equals(domain, entry["full:".Length..], StringComparison.OrdinalIgnoreCase);
            if (entry.StartsWith("domain:", StringComparison.OrdinalIgnoreCase))
            {
                string suffix = entry["domain:".Length..].TrimStart('.');
                return string.Equals(domain, suffix, StringComparison.OrdinalIgnoreCase)
                    || domain.EndsWith("." + suffix, StringComparison.OrdinalIgnoreCase);
            }
            return string.Equals(domain, entry, StringComparison.OrdinalIgnoreCase);
        });
    }
}
