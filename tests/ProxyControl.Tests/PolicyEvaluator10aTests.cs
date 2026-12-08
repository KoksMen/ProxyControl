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

    [Fact]
    public void R03_GlobalConflict_DoesNotBlockValidAppOrGroupRules_Levels2To7()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            Profiles = new[] { ServerA() },
            Groups = new[]
            {
                new PolicyGroup("grp-dev", "Dev", DefaultRoute: new RouteDecision(RouteAction.Direct))
            },
            Apps = new[]
            {
                new AppPolicyEntry("chrome.exe", "Chrome", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "server-a")),
                new AppPolicyEntry("code.exe", "VS Code", new[] { "grp-dev" }, DefaultRoute: null)
            },
            Rules = new[]
            {
                // Valid Level 2 rule for chrome.exe
                new PolicyRule("r-app-exact", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "corp.local", new RouteDecision(RouteAction.Direct)),
                // Conflicting Global wildcard "*" rules (same scope/match/pattern, different decisions)
                new PolicyRule("r-g1", RuleScopeKind.Global, null, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct)),
                new PolicyRule("r-g2", RuleScopeKind.Global, null, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Proxy, "server-a"))
            }
        };

        var eval = new PolicyEvaluator(policy);
        Assert.True(eval.Validate().HasConflicts);

        // Level 2 (App + exact) must NOT be blocked by global conflict
        PolicyEvaluationResult appExact = eval.Evaluate(new ConnectionQuery("chrome.exe", "corp.local"));
        Assert.Equal(RouteAction.Direct, appExact.Action);
        Assert.Equal(PriorityLevel.AppExactDestination, appExact.WinningLevel);

        // Level 5 (App default) must NOT be blocked by global conflict
        PolicyEvaluationResult appDefault = eval.Evaluate(new ConnectionQuery("chrome.exe", "example.com"));
        Assert.Equal(RouteAction.Proxy, appDefault.Action);
        Assert.Equal(PriorityLevel.AppDefault, appDefault.WinningLevel);

        // Level 7 (Group default) must NOT be blocked by global conflict
        PolicyEvaluationResult grpDefault = eval.Evaluate(new ConnectionQuery("code.exe", "example.com"));
        Assert.Equal(RouteAction.Direct, grpDefault.Action);
        Assert.Equal(PriorityLevel.GroupDefault, grpDefault.WinningLevel);

        // Unknown app falling through to Level 8 IS blocked by the global conflict
        PolicyEvaluationResult globalHit = eval.Evaluate(new ConnectionQuery("other.exe", "example.com"));
        Assert.Equal(RouteAction.Block, globalHit.Action);
        Assert.Equal(PriorityLevel.ConflictBlock, globalHit.WinningLevel);
    }

    [Fact]
    public void R03_DetectConflicts_DeduplicatesDuplicateProfileIds_AndChecksAppAndGroupDefaultRoutes()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            Profiles = new[]
            {
                ServerA("dup-id", isEnabled: true),
                ServerA("dup-id", isEnabled: true),
                ServerA("disabled-id", isEnabled: false)
            },
            Groups = new[]
            {
                new PolicyGroup("grp-missing", "Missing", DefaultRoute: new RouteDecision(RouteAction.Proxy, "no-such-profile")),
                new PolicyGroup("grp-disabled", "Disabled", DefaultRoute: new RouteDecision(RouteAction.Proxy, "disabled-id"))
            },
            Apps = new[]
            {
                new AppPolicyEntry("missing-app.exe", "MissingApp", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "no-such-profile")),
                new AppPolicyEntry("disabled-app.exe", "DisabledApp", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "disabled-id"))
            }
        };

        // Must NOT throw ArgumentException on duplicate ProfileId
        var eval = new PolicyEvaluator(policy);
        PolicyValidationResult validation = eval.Validate();

        Assert.True(validation.HasConflicts);
        Assert.Contains(validation.Conflicts, c => c.ScopeKind == RuleScopeKind.App && c.ScopeId == "missing-app.exe" && c.Code == "MissingProxyProfile");
        Assert.Contains(validation.Conflicts, c => c.ScopeKind == RuleScopeKind.App && c.ScopeId == "disabled-app.exe" && c.Code == "DisabledProxyProfile");
        Assert.Contains(validation.Conflicts, c => c.ScopeKind == RuleScopeKind.Group && c.ScopeId == "grp-missing" && c.Code == "MissingProxyProfile");
        Assert.Contains(validation.Conflicts, c => c.ScopeKind == RuleScopeKind.Group && c.ScopeId == "grp-disabled" && c.Code == "DisabledProxyProfile");
    }
}
