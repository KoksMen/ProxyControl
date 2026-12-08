using ProxyControl.Domain;
using ProxyControl.Policy;
using Xunit;

namespace ProxyControl.Tests;

public sealed class PolicyEvaluator10aTests
{
    private static ProxyProfile ServerA(
        string id = "server-a",
        bool isEnabled = true,
        string? subscriptionId = null,
        bool isPinned = false) =>
        new(
            id,
            $"Server {id}",
            ProfileProtocol.VLess,
            "example.invalid",
            443,
            IsEnabled: isEnabled,
            SubscriptionId: subscriptionId,
            IsPinned: isPinned);

    [Fact]
    public void R02_GlobalBlockOverlay_LosesToAppExactAndWildcard_ButOverridesAppDefault()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            Profiles = new[] { ServerA() },
            Apps = new[]
            {
                new AppPolicyEntry("chrome.exe", "Chrome", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "server-a"))
            },
            Rules = new[]
            {
                new PolicyRule("r-app-exact", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "allowed.test", new RouteDecision(RouteAction.Direct)),
                new PolicyRule("r-app-wild", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.WildcardDomain, "*.allowed-wild.test", new RouteDecision(RouteAction.Direct))
            },
            BlockOverlays = new[]
            {
                new BlockOverlayEntry("ov-global-exact", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "allowed.test", DateTimeOffset.UtcNow),
                new BlockOverlayEntry("ov-global-wild", RuleScopeKind.Global, null, DestinationMatchKind.WildcardDomain, "*.allowed-wild.test", DateTimeOffset.UtcNow),
                new BlockOverlayEntry("ov-global-ads", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "ads.test", DateTimeOffset.UtcNow)
            }
        };

        var eval = new PolicyEvaluator(policy);

        // Level 2 (App + exact) must beat Global BlockOverlay (Level 4)
        PolicyEvaluationResult exactRes = eval.Evaluate(new ConnectionQuery("chrome.exe", "allowed.test"), hasPendingRestart: true);
        Assert.Equal(RouteAction.Direct, exactRes.Action);
        Assert.Equal(PriorityLevel.AppExactDestination, exactRes.WinningLevel);
        Assert.False(exactRes.AppliedFromBlockOverlay);

        // Level 3 (App + wildcard) must beat Global BlockOverlay (Level 4)
        PolicyEvaluationResult wildRes = eval.Evaluate(new ConnectionQuery("chrome.exe", "sub.allowed-wild.test"), hasPendingRestart: true);
        Assert.Equal(RouteAction.Direct, wildRes.Action);
        Assert.Equal(PriorityLevel.AppWildcardOrCidr, wildRes.WinningLevel);
        Assert.False(wildRes.AppliedFromBlockOverlay);

        // Level 4 (Global BlockOverlay) must still override Level 5 (App default)
        PolicyEvaluationResult adsRes = eval.Evaluate(new ConnectionQuery("chrome.exe", "ads.test"), hasPendingRestart: true);
        Assert.Equal(RouteAction.Block, adsRes.Action);
        Assert.Equal(PriorityLevel.GlobalBlockDestination, adsRes.WinningLevel);
        Assert.True(adsRes.AppliedFromBlockOverlay);
        Assert.Equal("ov-global-ads", adsRes.WinningRuleId);
    }

    [Fact]
    public void R02_AppBlockOverlay_OverridesAppRulesImmediately()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            Profiles = new[] { ServerA() },
            Apps = new[]
            {
                new AppPolicyEntry("chrome.exe", "Chrome", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "server-a"))
            },
            Rules = new[]
            {
                new PolicyRule("r-app-exact", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "bad.test", new RouteDecision(RouteAction.Direct))
            },
            BlockOverlays = new[]
            {
                new BlockOverlayEntry("ov-app-bad", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "bad.test", DateTimeOffset.UtcNow)
            }
        };

        var eval = new PolicyEvaluator(policy);
        PolicyEvaluationResult res = eval.Evaluate(new ConnectionQuery("chrome.exe", "bad.test"), hasPendingRestart: true);
        Assert.Equal(RouteAction.Block, res.Action);
        Assert.True(res.AppliedFromBlockOverlay);
        Assert.Equal("ov-app-bad", res.WinningRuleId);
    }
}
