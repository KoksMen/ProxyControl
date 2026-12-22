using System.Globalization;
using ProxyControl.Contracts;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Network.Service;
using ProxyControl.Policy;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

[Collection("UiLocalization")]
public sealed class Ticket16bTwoCheckpointEvaluatorsTests
{
    private static ProxyProfile HealthyProfile(string id = "p1") => new(
        id,
        "MainProxy",
        ProfileProtocol.VLess,
        "203.0.113.10",
        443,
        IsEnabled: true,
        Password: "00000000-0000-0000-0000-000000000001",
        Security: new StreamSecuritySettings(StreamSecurityKind.Tls, ServerName: "proxy.example.invalid"),
        IsPinned: true);

    [Fact]
    public void FirewallEvaluator_NormalMode_BlocksAppWithoutFirewallRule_EvenWhenProxyRulesAndAppsExist()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            ListMode = PolicyListMode.BlackList,
            DefaultProxyProfileId = "p1",
            Profiles = new[] { HealthyProfile() },
            Apps = new[]
            {
                new AppPolicyEntry("edge.exe", "Edge", Array.Empty<string>(), new RouteDecision(RouteAction.Direct))
            },
            ProxyRules = new[]
            {
                new PolicyRule(
                    "ui-edge-google",
                    RuleScopeKind.App,
                    "edge.exe",
                    DestinationMatchKind.ExactDomain,
                    "google.com",
                    new RouteDecision(RouteAction.Proxy, "p1"),
                    Origin: PolicyRuleOrigin.Proxy)
            },
            FirewallRules = Array.Empty<PolicyRule>()
        };

        var fw = new FirewallEvaluator(policy);
        FirewallEvaluationResult normalRes = fw.Evaluate(new ConnectionQuery("edge.exe", "google.com"));
        Assert.Equal(FirewallCheckpointDecision.Block, normalRes.Action);
        Assert.Equal("DefaultDeny", normalRes.ReasonCode);
        Assert.Null(normalRes.WinningRuleId);
        Assert.False(normalRes.IsLanOnly);

        var blockAllFw = new FirewallEvaluator(policy with { ProtectionMode = FirewallProtectionMode.BlockAll });
        FirewallEvaluationResult blockAllRes = blockAllFw.Evaluate(new ConnectionQuery("edge.exe", "google.com"));
        Assert.Equal(FirewallCheckpointDecision.Block, blockAllRes.Action);
        Assert.Equal("ProtectionModeBlockAll", blockAllRes.ReasonCode);

        var disabledFw = new FirewallEvaluator(policy with { ProtectionMode = FirewallProtectionMode.Disabled });
        FirewallEvaluationResult disabledRes = disabledFw.Evaluate(new ConnectionQuery("edge.exe", "google.com"));
        Assert.Equal(FirewallCheckpointDecision.Allow, disabledRes.Action);
        Assert.Equal("ProtectionModeDisabled", disabledRes.ReasonCode);
    }

    [Fact]
    public void FirewallEvaluator_EvaluatesFirewallRules_Essentials_Overlays_LanOnly_AllowOutgoing_AndSystemExceptions()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 2,
            ProtectionMode = FirewallProtectionMode.Normal,
            ListMode = PolicyListMode.WhiteList,
            Profiles = Array.Empty<ProxyProfile>(),
            EnabledSystemExceptions = new[]
            {
                FirewallSystemException.Dns,
                FirewallSystemException.Dhcp,
                FirewallSystemException.Icmp,
                FirewallSystemException.Ncsi
            },
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-chrome", RuleScopeKind.App, @"C:\Apps\chrome.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-block-chrome-evil", RuleScopeKind.App, @"C:\Apps\chrome.exe", DestinationMatchKind.ExactDomain, "evil.test", new RouteDecision(RouteAction.Block), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("monitor-legacy-proxy", RuleScopeKind.App, @"C:\Tools\curl.exe", DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Proxy, "missing-profile"), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-lan-printer", RuleScopeKind.App, @"C:\Apps\printer.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct, LanOnly: true), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule(EssentialRuleConventions.ProxyControlRuleId, RuleScopeKind.App, @"D:\ProxyControl\ProxyControl.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            BlockOverlays = new[]
            {
                new BlockOverlayEntry("overlay-fw-firefox-bad", RuleScopeKind.App, @"C:\Apps\firefox.exe", DestinationMatchKind.ExactDomain, "bad.test", DateTimeOffset.UtcNow, Origin: PolicyRuleOrigin.Firewall),
                // Proxy overlay must be ignored by КПП 1
                new BlockOverlayEntry("overlay-ui-chrome-ads", RuleScopeKind.App, @"C:\Apps\chrome.exe", DestinationMatchKind.ExactDomain, "ads.test", DateTimeOffset.UtcNow, Origin: PolicyRuleOrigin.Proxy)
            }
        };

        var fw = new FirewallEvaluator(policy);

        // Allow rule + ignores Proxy BlockOverlay
        FirewallEvaluationResult chromeAds = fw.Evaluate(new ConnectionQuery(@"C:\Apps\chrome.exe", "ads.test"));
        Assert.Equal(FirewallCheckpointDecision.Allow, chromeAds.Action);
        Assert.Equal("fw-allow-chrome", chromeAds.WinningRuleId);

        // FireWall Block overrides FireWall Allow
        FirewallEvaluationResult chromeEvil = fw.Evaluate(new ConnectionQuery(@"C:\Apps\chrome.exe", "evil.test"));
        Assert.Equal(FirewallCheckpointDecision.Block, chromeEvil.Action);
        Assert.Equal("fw-block-chrome-evil", chromeEvil.WinningRuleId);

        // FireWall BlockOverlay blocks immediately
        FirewallEvaluationResult firefoxBad = fw.Evaluate(new ConnectionQuery(@"C:\Apps\firefox.exe", "bad.test"));
        Assert.Equal(FirewallCheckpointDecision.Block, firefoxBad.Action);
        Assert.True(firefoxBad.AppliedFromBlockOverlay);
        Assert.Equal("overlay-fw-firefox-bad", firefoxBad.WinningRuleId);

        // Legacy monitor-* with Action=Proxy is treated as Allow even when profile is missing
        FirewallEvaluationResult monitorAllowed = fw.Evaluate(new ConnectionQuery(@"C:\Tools\curl.exe", "example.com"));
        Assert.Equal(FirewallCheckpointDecision.Allow, monitorAllowed.Action);
        Assert.Equal("monitor-legacy-proxy", monitorAllowed.WinningRuleId);

        // Essential rule allows ProxyControl
        FirewallEvaluationResult essential = fw.Evaluate(new ConnectionQuery(@"D:\ProxyControl\ProxyControl.exe", "1.1.1.1"));
        Assert.Equal(FirewallCheckpointDecision.Allow, essential.Action);
        Assert.Equal(EssentialRuleConventions.ProxyControlRuleId, essential.WinningRuleId);

        // LanOnly allows LAN, blocks Internet at КПП 1
        FirewallEvaluationResult printerLan = fw.Evaluate(new ConnectionQuery(@"C:\Apps\printer.exe", "192.168.1.10", NetworkZone.Lan));
        Assert.Equal(FirewallCheckpointDecision.Allow, printerLan.Action);
        Assert.True(printerLan.IsLanOnly);

        FirewallEvaluationResult printerInternet = fw.Evaluate(new ConnectionQuery(@"C:\Apps\printer.exe", "1.1.1.1", NetworkZone.Internet));
        Assert.Equal(FirewallCheckpointDecision.Block, printerInternet.Action);
        Assert.True(printerInternet.IsLanOnly);
        Assert.Equal("LanOnlyInternetBlocked", printerInternet.ReasonCode);

        // System exceptions (narrowly scoped, never wholesale svchost)
        Assert.Equal(FirewallCheckpointDecision.Allow, fw.Evaluate(new ConnectionQuery(@"C:\Windows\System32\PING.EXE", "1.1.1.1", Protocol: "ICMPv4")).Action);
        Assert.Equal(FirewallCheckpointDecision.Allow, fw.Evaluate(new ConnectionQuery(@"C:\Windows\System32\svchost.exe", "255.255.255.255", Port: 67, Protocol: "UDP", ServiceName: "dhcp")).Action);
        Assert.Equal(FirewallCheckpointDecision.Allow, fw.Evaluate(new ConnectionQuery(@"C:\Windows\System32\svchost.exe", "1.1.1.1", Port: 53, Protocol: "UDP", ServiceName: "dnscache")).Action);
        Assert.Equal(FirewallCheckpointDecision.Allow, fw.Evaluate(new ConnectionQuery(@"C:\Windows\System32\svchost.exe", "131.107.255.255", Port: 443, Protocol: "TCP", ServiceName: "nlasvc")).Action);
        Assert.Equal(FirewallCheckpointDecision.Block, fw.Evaluate(new ConnectionQuery(@"C:\Windows\System32\svchost.exe", "example.com", Port: 443, Protocol: "TCP")).Action);

        // AllowOutgoing allows unmatched outbound, denies unmatched inbound
        var allowOutFw = new FirewallEvaluator(policy with { ProtectionMode = FirewallProtectionMode.AllowOutgoing });
        Assert.Equal(FirewallCheckpointDecision.Allow, allowOutFw.Evaluate(new ConnectionQuery("unknown.exe", "example.com", Direction: TrafficDirection.Outbound)).Action);
        Assert.Equal(FirewallCheckpointDecision.Block, allowOutFw.Evaluate(new ConnectionQuery("unknown.exe", "example.com", Direction: TrafficDirection.Inbound)).Action);

        // Specificity and conflict handling inside FirewallEvaluator:
        // App Exact Allow overrides Global Block; App* Block + App* Allow raises AmbiguousSameLevelRules conflict
        var specConflictPolicy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Normal,
            FirewallRules = new[]
            {
                new PolicyRule("fw-global-block", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "allowed.test", new RouteDecision(RouteAction.Block), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-app-exact-allow", RuleScopeKind.App, "app.exe", DestinationMatchKind.ExactDomain, "allowed.test", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-dup-allow", RuleScopeKind.App, "dup.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-dup-block", RuleScopeKind.App, "dup.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Block), Origin: PolicyRuleOrigin.Firewall)
            }
        };
        var specFw = new FirewallEvaluator(specConflictPolicy);
        FirewallEvaluationResult appExactRes = specFw.Evaluate(new ConnectionQuery("app.exe", "allowed.test"));
        Assert.Equal(FirewallCheckpointDecision.Allow, appExactRes.Action);
        Assert.Equal("fw-app-exact-allow", appExactRes.WinningRuleId);

        FirewallEvaluationResult conflictRes = specFw.Evaluate(new ConnectionQuery("dup.exe", "example.com"));
        Assert.Equal(FirewallCheckpointDecision.Block, conflictRes.Action);
        Assert.Equal("AmbiguousSameLevelRules", conflictRes.ReasonCode);
    }

    [Fact]
    public void ProxyEvaluator_EvaluatesProxyRules_Overlays_Apps_AndListMode_IgnoringFirewallRules()
    {
        ProxyProfile profile = HealthyProfile("p1");
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 3,
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = TransportMode.ProxyOnly,
            ListMode = PolicyListMode.WhiteList,
            DefaultProxyProfileId = "p1",
            Profiles = new[] { profile },
            Apps = new[]
            {
                new AppPolicyEntry("firefox.exe", "Firefox", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "p1")),
                new AppPolicyEntry("curl.exe", "Curl", Array.Empty<string>(), DefaultRoute: null)
            },
            FirewallRules = new[]
            {
                // ProxyEvaluator must ignore FireWall rules and FireWall overlays
                new PolicyRule("fw-block-chrome", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Block), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("ui-chrome-exact", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "direct.example", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("ui-chrome-wild", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.WildcardDomain, "*.corp.test", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("ui-global-block", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "ads.test", new RouteDecision(RouteAction.Block), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("ui-global-proxy", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "google.com", new RouteDecision(RouteAction.Proxy, "p1"), Origin: PolicyRuleOrigin.Proxy)
            },
            BlockOverlays = new[]
            {
                new BlockOverlayEntry("overlay-ui-chrome-bad", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "bad.test", DateTimeOffset.UtcNow, Origin: PolicyRuleOrigin.Proxy),
                new BlockOverlayEntry("overlay-fw-chrome-other", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "other.test", DateTimeOffset.UtcNow, Origin: PolicyRuleOrigin.Firewall)
            }
        };

        var whiteProxyEval = new ProxyEvaluator(policy);

        // App-level Proxy rules & overlays
        Assert.Equal(RouteAction.Direct, whiteProxyEval.Evaluate(new ConnectionQuery("chrome.exe", "direct.example")).Action);
        Assert.Equal(RouteAction.Direct, whiteProxyEval.Evaluate(new ConnectionQuery("chrome.exe", "api.corp.test")).Action);
        Assert.Equal(RouteAction.Block, whiteProxyEval.Evaluate(new ConnectionQuery("chrome.exe", "bad.test")).Action);
        Assert.True(whiteProxyEval.Evaluate(new ConnectionQuery("chrome.exe", "bad.test")).AppliedFromBlockOverlay);

        // Ignores FireWall block rule & FireWall overlay
        Assert.Equal(RouteAction.Direct, whiteProxyEval.Evaluate(new ConnectionQuery("chrome.exe", "other.test")).Action);

        // Global Proxy rule & Global Block
        ProxyEvaluationResult googleRes = whiteProxyEval.Evaluate(new ConnectionQuery("chrome.exe", "google.com"));
        Assert.Equal(RouteAction.Proxy, googleRes.Action);
        Assert.Equal("p1", googleRes.ProfileId);
        Assert.Equal("ui-global-proxy", googleRes.WinningRuleId);

        Assert.Equal(RouteAction.Block, whiteProxyEval.Evaluate(new ConnectionQuery("chrome.exe", "ads.test")).Action);

        // WhiteList fallback -> Direct (both when app is absent from Apps and when app has null DefaultRoute)
        ProxyEvaluationResult ytRes = whiteProxyEval.Evaluate(new ConnectionQuery("chrome.exe", "youtube.com"));
        Assert.Equal(RouteAction.Direct, ytRes.Action);
        Assert.Equal("WhiteListModeDefaultDirect", ytRes.ReasonCode);
        Assert.Equal(RouteAction.Direct, whiteProxyEval.Evaluate(new ConnectionQuery("curl.exe", "youtube.com")).Action);

        // App DefaultRoute still beats Global Proxy/Direct, loses to Global Block
        Assert.Equal(RouteAction.Proxy, whiteProxyEval.Evaluate(new ConnectionQuery("firefox.exe", "youtube.com")).Action);
        Assert.Equal(RouteAction.Block, whiteProxyEval.Evaluate(new ConnectionQuery("firefox.exe", "ads.test")).Action);

        // BlackList fallback -> Proxy(p1) (fail-closed if profile is missing/unhealthy)
        var blackProxyEval = new ProxyEvaluator(policy with { ListMode = PolicyListMode.BlackList });
        ProxyEvaluationResult blackYt = blackProxyEval.Evaluate(new ConnectionQuery("chrome.exe", "youtube.com"));
        Assert.Equal(RouteAction.Proxy, blackYt.Action);
        Assert.Equal("p1", blackYt.ProfileId);
        Assert.Equal(RouteAction.Direct, blackProxyEval.Evaluate(new ConnectionQuery("chrome.exe", "direct.example")).Action);

        var unhealthyEval = new ProxyEvaluator(policy with
        {
            ListMode = PolicyListMode.BlackList,
            Profiles = new[] { profile with { IsHealthy = false } }
        });
        ProxyEvaluationResult failClosed = unhealthyEval.Evaluate(new ConnectionQuery("chrome.exe", "youtube.com"));
        Assert.Equal(RouteAction.Block, failClosed.Action);
        Assert.Equal("ProxyUnavailableAutoProtect", failClosed.ReasonCode);

        // Disabled and AllowOutgoing with valid DefaultProxyProfileId in BlackList mode must still route Proxy(p1)
        var disabledBlack = new ProxyEvaluator(policy with
        {
            ProtectionMode = FirewallProtectionMode.Disabled,
            ListMode = PolicyListMode.BlackList
        });
        ProxyEvaluationResult disabledBlackRes = disabledBlack.Evaluate(new ConnectionQuery("chrome.exe", "youtube.com"));
        Assert.Equal(RouteAction.Proxy, disabledBlackRes.Action);
        Assert.Equal("p1", disabledBlackRes.ProfileId);

        var allowOutBlack = new ProxyEvaluator(policy with
        {
            ProtectionMode = FirewallProtectionMode.AllowOutgoing,
            ListMode = PolicyListMode.BlackList
        });
        ProxyEvaluationResult allowOutBlackRes = allowOutBlack.Evaluate(new ConnectionQuery("chrome.exe", "youtube.com"));
        Assert.Equal(RouteAction.Proxy, allowOutBlackRes.Action);
        Assert.Equal("p1", allowOutBlackRes.ProfileId);
    }

    [Fact]
    public void PolicyEvaluator_TwoCheckpointOrchestration_RoutesChromeScenario_AndSkipsCheckpoint2WhenBlockedAtCheckpoint1()
    {
        ProxyProfile profile = HealthyProfile("p1");
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 4,
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = TransportMode.ProxyOnly,
            ListMode = PolicyListMode.WhiteList,
            DefaultProxyProfileId = "p1",
            Profiles = new[] { profile },
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-chrome", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("ui-proxy-google", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "google.com", new RouteDecision(RouteAction.Proxy, "p1"), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("ui-edge-google", RuleScopeKind.App, "edge.exe", DestinationMatchKind.ExactDomain, "google.com", new RouteDecision(RouteAction.Proxy, "p1"), Origin: PolicyRuleOrigin.Proxy)
            }
        };

        var eval = new PolicyEvaluator(policy);

        // 1. chrome.exe + google.com -> КПП 1 Allow -> КПП 2 Proxy(p1)
        PolicyEvaluationResult chromeGoogle = eval.Evaluate(new ConnectionQuery("chrome.exe", "google.com"));
        Assert.Equal(RouteAction.Proxy, chromeGoogle.Action);
        Assert.Equal("p1", chromeGoogle.ProfileId);
        Assert.NotNull(chromeGoogle.Checkpoint1);
        Assert.Equal(FirewallCheckpointDecision.Allow, chromeGoogle.Checkpoint1!.Action);
        Assert.Equal("fw-allow-chrome", chromeGoogle.Checkpoint1.WinningRuleId);
        Assert.NotNull(chromeGoogle.Checkpoint2);
        Assert.Equal(RouteAction.Proxy, chromeGoogle.Checkpoint2!.Action);
        Assert.Equal("ui-proxy-google", chromeGoogle.Checkpoint2.WinningRuleId);

        // 2. chrome.exe + youtube.com -> КПП 1 Allow -> КПП 2 Direct (WhiteList)
        PolicyEvaluationResult chromeYoutube = eval.Evaluate(new ConnectionQuery("chrome.exe", "youtube.com"));
        Assert.Equal(RouteAction.Direct, chromeYoutube.Action);
        Assert.NotNull(chromeYoutube.Checkpoint1);
        Assert.Equal(FirewallCheckpointDecision.Allow, chromeYoutube.Checkpoint1!.Action);
        Assert.Equal("fw-allow-chrome", chromeYoutube.Checkpoint1.WinningRuleId);
        Assert.NotNull(chromeYoutube.Checkpoint2);
        Assert.Equal(RouteAction.Direct, chromeYoutube.Checkpoint2!.Action);
        Assert.Equal("WhiteListModeDefaultDirect", chromeYoutube.Checkpoint2.ReasonCode);

        // 3. edge.exe (no FireWall rule, even with ProxyRule ui-edge-google) -> blocked at КПП 1, КПП 2 not run
        PolicyEvaluationResult edgeGoogle = eval.Evaluate(new ConnectionQuery("edge.exe", "google.com"));
        Assert.Equal(RouteAction.Block, edgeGoogle.Action);
        Assert.Equal("DefaultDeny", edgeGoogle.ReasonCode);
        Assert.NotNull(edgeGoogle.Checkpoint1);
        Assert.Equal(FirewallCheckpointDecision.Block, edgeGoogle.Checkpoint1!.Action);
        Assert.Null(edgeGoogle.Checkpoint2);

        // 4. Disabled mode bypasses КПП 1 while КПП 2 continues enforcing ProxyRules
        var disabledEval = new PolicyEvaluator(policy with { ProtectionMode = FirewallProtectionMode.Disabled });
        PolicyEvaluationResult edgeDisabled = disabledEval.Evaluate(new ConnectionQuery("edge.exe", "google.com"));
        Assert.Equal(RouteAction.Proxy, edgeDisabled.Action);
        Assert.Equal("p1", edgeDisabled.ProfileId);
        Assert.NotNull(edgeDisabled.Checkpoint1);
        Assert.Equal("ProtectionModeDisabled", edgeDisabled.Checkpoint1!.ReasonCode);
        Assert.NotNull(edgeDisabled.Checkpoint2);
        Assert.Equal("ui-edge-google", edgeDisabled.Checkpoint2!.WinningRuleId);
    }

    [Fact]
    public async Task Simulator_ReportsBothCheckpointsAndMatchedRules_InCoordinatorAndViewModel_EnAndRu()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-16b-sim-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        CultureInfo origUi = CultureInfo.CurrentUICulture;
        CultureInfo origCulture = CultureInfo.CurrentCulture;
        try
        {
            ProxyProfile profile = HealthyProfile("p1");
            var policy = PolicyDocument.CreateEmpty() with
            {
                Generation = 1,
                ProtectionMode = FirewallProtectionMode.Normal,
                GlobalTransportMode = TransportMode.ProxyOnly,
                ListMode = PolicyListMode.WhiteList,
                DefaultProxyProfileId = "p1",
                Profiles = new[] { profile },
                FirewallRules = new[]
                {
                    new PolicyRule("fw-allow-chrome", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
                },
                ProxyRules = new[]
                {
                    new PolicyRule("ui-proxy-google", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "google.com", new RouteDecision(RouteAction.Proxy, "p1"), Origin: PolicyRuleOrigin.Proxy)
                }
            };
            new PolicyStore(tempDir).SaveEffective(policy);

            using INetworkCoordinator coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient($"ProxyControlNext.Unused.{Guid.NewGuid():N}", "Test", "4.0.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
            await coord.InitializeAsync();

            CultureInfo.CurrentUICulture = new CultureInfo("en-US");
            CultureInfo.CurrentCulture = new CultureInfo("en-US");
            App.LoadLocalizationResources();

            using var vm = new RulesNextViewModel(coord);

            // 1. chrome.exe + google.com -> КПП 1 Allow (fw-allow-chrome) -> КПП 2 Proxy(p1) (ui-proxy-google)
            vm.SimulatorAppId = "chrome.exe";
            vm.SimulatorDestination = "google.com";
            vm.RunSimulation();

            Assert.NotNull(vm.SimulationResult);
            Assert.Equal("Proxy", vm.SimulationResult!.Action);
            Assert.Equal("Allow", vm.SimulationResult.FirewallAction);
            Assert.Equal("fw-allow-chrome", vm.SimulationResult.FirewallWinningRuleId);
            Assert.True(vm.SimulationResult.ProxyEvaluated);
            Assert.Equal("Proxy", vm.SimulationResult.ProxyAction);
            Assert.Equal("p1", vm.SimulationResult.ProxyProfileId);
            Assert.Equal("ui-proxy-google", vm.SimulationResult.ProxyWinningRuleId);
            Assert.Contains("fw-allow-chrome", vm.SimulationCheckpoint1Text, StringComparison.Ordinal);
            Assert.Contains("ui-proxy-google", vm.SimulationCheckpoint2Text, StringComparison.Ordinal);

            // 2. edge.exe + google.com -> КПП 1 Block (DefaultDeny), КПП 2 Skipped
            vm.SimulatorAppId = "edge.exe";
            vm.SimulatorDestination = "google.com";
            vm.RunSimulation();

            Assert.Equal("Block", vm.SimulationResult!.Action);
            Assert.Equal("Block", vm.SimulationResult.FirewallAction);
            Assert.Equal("DefaultDeny", vm.SimulationResult.FirewallReasonCode);
            Assert.False(vm.SimulationResult.ProxyEvaluated);
            Assert.Equal("Skipped", vm.SimulationResult.ProxyAction);
            Assert.Contains("DefaultDeny", vm.SimulationCheckpoint1Text, StringComparison.Ordinal);
            Assert.Contains("Checkpoint 1", vm.SimulationCheckpoint1Text, StringComparison.Ordinal);
            Assert.Contains("Checkpoint 2", vm.SimulationCheckpoint2Text, StringComparison.Ordinal);

            // 3. Russian localization updates both checkpoint texts dynamically
            CultureInfo.CurrentUICulture = new CultureInfo("ru-RU");
            CultureInfo.CurrentCulture = new CultureInfo("ru-RU");
            App.LoadLocalizationResources();

            Assert.Contains("КПП 1", vm.SimulationCheckpoint1Text, StringComparison.Ordinal);
            Assert.Contains("Заблокировано на КПП 1", vm.SimulationCheckpoint2Text, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            CultureInfo.CurrentUICulture = origUi;
            CultureInfo.CurrentCulture = origCulture;
            App.LoadLocalizationResources();
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }
}
