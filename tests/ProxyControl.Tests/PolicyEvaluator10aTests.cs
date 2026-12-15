using System.Text.Json;
using System.Text.Json.Serialization;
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
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-chrome", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            Apps = new[]
            {
                new AppPolicyEntry("chrome.exe", "Chrome", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "server-a"))
            },
            ProxyRules = new[]
            {
                new PolicyRule("r-app-exact", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "allowed.test", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r-app-wild", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.WildcardDomain, "*.allowed-wild.test", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy)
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
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-chrome", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            Apps = new[]
            {
                new AppPolicyEntry("chrome.exe", "Chrome", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "server-a"))
            },
            ProxyRules = new[]
            {
                new PolicyRule("r-app-exact", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "bad.test", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy)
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
    public void R03_GlobalConflict_DoesNotBlockValidAppRules()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            Profiles = new[] { ServerA() },
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-chrome", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-allow-code", RuleScopeKind.App, "code.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-allow-other", RuleScopeKind.App, "other.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            Apps = new[]
            {
                new AppPolicyEntry("chrome.exe", "Chrome", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "server-a")),
                new AppPolicyEntry("code.exe", "VS Code", Array.Empty<string>(), DefaultRoute: new RouteDecision(RouteAction.Direct))
            },
            ProxyRules = new[]
            {
                // Valid Level 2 rule for chrome.exe
                new PolicyRule("r-app-exact", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "corp.local", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy),
                // Conflicting Global wildcard "*" rules (same scope/match/pattern, different decisions)
                new PolicyRule("r-g1", RuleScopeKind.Global, null, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r-g2", RuleScopeKind.Global, null, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Proxy, "server-a"), Origin: PolicyRuleOrigin.Proxy)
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

        PolicyEvaluationResult codeDefault = eval.Evaluate(new ConnectionQuery("code.exe", "example.com"));
        Assert.Equal(RouteAction.Direct, codeDefault.Action);
        Assert.Equal(PriorityLevel.AppDefault, codeDefault.WinningLevel);

        // Unknown app falling through to Level 8 IS blocked by the global conflict
        PolicyEvaluationResult globalHit = eval.Evaluate(new ConnectionQuery("other.exe", "example.com"));
        Assert.Equal(RouteAction.Block, globalHit.Action);
        Assert.Equal(PriorityLevel.ConflictBlock, globalHit.WinningLevel);
    }

    [Fact]
    public void R03_DetectConflicts_DeduplicatesDuplicateProfileIds_AndChecksAppDefaultRoutes()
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
    }

    [Fact]
    public void R06_AppDest_And_Level8GlobalDest_PreferExactOverWildcardOverAny()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            Profiles = new[] { ServerA() },
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-work", RuleScopeKind.App, "work.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-allow-other", RuleScopeKind.App, "other.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                // Level 2/3: App Exact vs App Wildcard on same domain family
                new PolicyRule("r-app-wild", RuleScopeKind.App, "work.exe", DestinationMatchKind.WildcardDomain, "*.example.com", new RouteDecision(RouteAction.Proxy, "server-a"), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r-app-exact", RuleScopeKind.App, "work.exe", DestinationMatchKind.ExactDomain, "api.example.com", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy),
                // Level 8: Global Exact vs Global Wildcard vs Global Any
                new PolicyRule("r-glb-any", RuleScopeKind.Global, null, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Proxy, "server-a"), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r-glb-wild", RuleScopeKind.Global, null, DestinationMatchKind.WildcardDomain, "*.corp.test", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r-glb-exact", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "vpn.corp.test", new RouteDecision(RouteAction.Proxy, "server-a"), Origin: PolicyRuleOrigin.Proxy),
                // Level 8: ExactIp vs Cidr
                new PolicyRule("r-glb-cidr", RuleScopeKind.Global, null, DestinationMatchKind.Cidr, "203.0.113.0/24", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r-glb-ip", RuleScopeKind.Global, null, DestinationMatchKind.ExactIp, "203.0.113.42", new RouteDecision(RouteAction.Proxy, "server-a"), Origin: PolicyRuleOrigin.Proxy)
            }
        };

        var eval = new PolicyEvaluator(policy);

        // App Exact beats App Wildcard without false AmbiguousSameLevelRules conflict
        PolicyEvaluationResult appExact = eval.Evaluate(new ConnectionQuery("work.exe", "api.example.com"));
        Assert.Equal(RouteAction.Direct, appExact.Action);
        Assert.Equal(PriorityLevel.AppExactDestination, appExact.WinningLevel);
        Assert.Equal("r-app-exact", appExact.WinningRuleId);

        PolicyEvaluationResult appWild = eval.Evaluate(new ConnectionQuery("work.exe", "www.example.com"));
        Assert.Equal(RouteAction.Proxy, appWild.Action);
        Assert.Equal(PriorityLevel.AppWildcardOrCidr, appWild.WinningLevel);
        Assert.Equal("r-app-wild", appWild.WinningRuleId);

        // Level 8: Exact > Wildcard > Any
        PolicyEvaluationResult glbExact = eval.Evaluate(new ConnectionQuery("other.exe", "vpn.corp.test"));
        Assert.Equal(RouteAction.Proxy, glbExact.Action);
        Assert.Equal(PriorityLevel.GlobalDirectOrProxyDestination, glbExact.WinningLevel);
        Assert.Equal("r-glb-exact", glbExact.WinningRuleId);

        PolicyEvaluationResult glbWild = eval.Evaluate(new ConnectionQuery("other.exe", "mail.corp.test"));
        Assert.Equal(RouteAction.Direct, glbWild.Action);
        Assert.Equal(PriorityLevel.GlobalDirectOrProxyDestination, glbWild.WinningLevel);
        Assert.Equal("r-glb-wild", glbWild.WinningRuleId);

        PolicyEvaluationResult glbAny = eval.Evaluate(new ConnectionQuery("other.exe", "unrelated.org"));
        Assert.Equal(RouteAction.Proxy, glbAny.Action);
        Assert.Equal(PriorityLevel.GlobalDirectOrProxyDestination, glbAny.WinningLevel);
        Assert.Equal("r-glb-any", glbAny.WinningRuleId);

        // Level 8: ExactIp > Cidr
        PolicyEvaluationResult glbIp = eval.Evaluate(new ConnectionQuery("other.exe", "203.0.113.42"));
        Assert.Equal(RouteAction.Proxy, glbIp.Action);
        Assert.Equal("r-glb-ip", glbIp.WinningRuleId);
    }

    [Theory]
    [InlineData(@"C:\Program Files\Google\Chrome\Application\chrome.exe", @"c:/Program Files/Google/Chrome/Application/../Application/chrome.exe")]
    [InlineData("chrome.exe", "chrome")]
    [InlineData("chrome", @"C:\Program Files\Google\Chrome\Application\chrome.exe")]
    [InlineData("chrome", "chrome.exe")]
    public void R07_AppLookup_MatchesNormalizedRootedPath_AndLegacyBareName(string policyAppId, string queryAppId)
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            Profiles = new[] { ServerA() },
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-policy", RuleScopeKind.App, policyAppId, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            Apps = new[]
            {
                new AppPolicyEntry(policyAppId, "Chrome", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "server-a"))
            }
        };

        var eval = new PolicyEvaluator(policy);
        PolicyEvaluationResult res = eval.Evaluate(new ConnectionQuery(queryAppId, "example.com"));
        Assert.Equal(RouteAction.Proxy, res.Action);
        Assert.Equal(PriorityLevel.AppDefault, res.WinningLevel);
        Assert.Equal("server-a", res.ProfileId);
    }

    [Theory]
    [InlineData(@"C:\Program Files\Google\Chrome\Application\chrome.exe", "chrome")]
    [InlineData(@"C:\Program Files\Google\Chrome\Application\chrome.exe", "chrome.exe")]
    [InlineData(@"C:\Program Files\Google\Chrome\Application\chrome.exe", @"D:\Portable\Chrome\chrome.exe")]
    public void R07_AppLookup_RootedPolicyPath_RejectsDifferentFolderAndBareName(string policyAppId, string queryAppId)
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            Profiles = new[] { ServerA() },
            Apps = new[]
            {
                new AppPolicyEntry(policyAppId, "Chrome", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "server-a"))
            }
        };

        var eval = new PolicyEvaluator(policy);
        PolicyEvaluationResult res = eval.Evaluate(new ConnectionQuery(queryAppId, "example.com"));
        Assert.Equal(RouteAction.Block, res.Action);
        Assert.Equal(PriorityLevel.DefaultDeny, res.WinningLevel);
    }

    [Fact]
    public void P02_ClassifyChanges_DetectsActiveCoreChange_AsPendingRestart()
    {
        var active = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ActiveCore = CoreEngineKind.SingBox
        };
        var proposed = active with
        {
            ActiveCore = CoreEngineKind.Xray
        };

        PolicyChangeClassification diff = PolicyEvaluator.ClassifyChanges(active, proposed);

        Assert.True(diff.RequiresTunnelRestart);
        Assert.Contains(diff.PendingRestartReasons, r => r.Contains("ActiveCore", StringComparison.OrdinalIgnoreCase));
        Assert.Empty(diff.ImmediateBlockChanges);
    }

    [Fact]
    public void S01_UnpinnedSubscriptionProfile_IsConflictBlock_WhilePinnedAndManualProfilesWork()
    {
        var unpinnedSub = ServerA("sub-unpinned", isEnabled: true, subscriptionId: "sub-1", isPinned: false);
        var pinnedSub = ServerA("sub-pinned", isEnabled: true, subscriptionId: "sub-1", isPinned: true);
        var manual = ServerA("manual-1", isEnabled: true, subscriptionId: null, isPinned: false);

        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            Profiles = new[] { unpinnedSub, pinnedSub, manual },
            FirewallRules = new[]
            {
                new PolicyRule("fw-unpinned", RuleScopeKind.App, "app-unpinned.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-pinned", RuleScopeKind.App, "app-pinned.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-manual", RuleScopeKind.App, "app-manual.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-browser", RuleScopeKind.App, "browser.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            Groups = new[]
            {
                new PolicyGroup("grp-unpinned", "UnpinnedGroup", DefaultRoute: new RouteDecision(RouteAction.Proxy, "sub-unpinned"))
            },
            Apps = new[]
            {
                new AppPolicyEntry("app-unpinned.exe", "UnpinnedApp", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "sub-unpinned")),
                new AppPolicyEntry("app-pinned.exe", "PinnedApp", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "sub-pinned")),
                new AppPolicyEntry("app-manual.exe", "ManualApp", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "manual-1"))
            },
            ProxyRules = new[]
            {
                new PolicyRule("r-unpinned", RuleScopeKind.App, "browser.exe", DestinationMatchKind.ExactDomain, "site.test", new RouteDecision(RouteAction.Proxy, "sub-unpinned"), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r-pinned", RuleScopeKind.App, "browser.exe", DestinationMatchKind.ExactDomain, "ok.test", new RouteDecision(RouteAction.Proxy, "sub-pinned"), Origin: PolicyRuleOrigin.Proxy)
            }
        };

        var eval = new PolicyEvaluator(policy);
        PolicyValidationResult validation = eval.Validate();

        Assert.True(validation.HasConflicts);
        Assert.Contains(validation.Conflicts, c => c.Code == "UnpinnedSubscriptionProfile" && c.ConflictingRuleIds.Contains("r-unpinned"));
        Assert.Contains(validation.Conflicts, c => c.Code == "UnpinnedSubscriptionProfile" && c.ScopeKind == RuleScopeKind.App && c.ScopeId == "app-unpinned.exe");

        // Unpinned subscription profile in rule -> Conflict (Block)
        PolicyEvaluationResult ruleBlocked = eval.Evaluate(new ConnectionQuery("browser.exe", "site.test"));
        Assert.Equal(RouteAction.Block, ruleBlocked.Action);
        Assert.Equal(PriorityLevel.ConflictBlock, ruleBlocked.WinningLevel);
        Assert.Equal("UnpinnedSubscriptionProfile", ruleBlocked.ReasonCode);

        // Unpinned subscription profile in App.DefaultRoute -> Conflict (Block)
        PolicyEvaluationResult appBlocked = eval.Evaluate(new ConnectionQuery("app-unpinned.exe", "example.com"));
        Assert.Equal(RouteAction.Block, appBlocked.Action);
        Assert.Equal(PriorityLevel.ConflictBlock, appBlocked.WinningLevel);
        Assert.Equal("UnpinnedSubscriptionProfile", appBlocked.ReasonCode);

        // Pinned subscription profile and manual profile still work normally
        PolicyEvaluationResult pinnedRule = eval.Evaluate(new ConnectionQuery("browser.exe", "ok.test"));
        Assert.Equal(RouteAction.Proxy, pinnedRule.Action);
        Assert.Equal("sub-pinned", pinnedRule.ProfileId);

        PolicyEvaluationResult pinnedApp = eval.Evaluate(new ConnectionQuery("app-pinned.exe", "example.com"));
        Assert.Equal(RouteAction.Proxy, pinnedApp.Action);
        Assert.Equal("sub-pinned", pinnedApp.ProfileId);

        PolicyEvaluationResult manualApp = eval.Evaluate(new ConnectionQuery("app-manual.exe", "example.com"));
        Assert.Equal(RouteAction.Proxy, manualApp.Action);
        Assert.Equal("manual-1", manualApp.ProfileId);
    }

    private sealed class FixedTimeProvider(DateTimeOffset utcNow) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => utcNow;
        public override TimeZoneInfo LocalTimeZone => TimeZoneInfo.Utc;
    }

    [Fact]
    public void R05_PolicyRule_ScheduleAndExpiration_AreEvaluatedDeterministically()
    {
        // 2026-12-08 is a Tuesday
        var tuesdayWorkHours = new DateTimeOffset(2026, 12, 8, 10, 30, 0, TimeSpan.Zero);
        var tuesdayEvening = new DateTimeOffset(2026, 12, 8, 20, 0, 0, TimeSpan.Zero);
        var wednesdayWorkHours = new DateTimeOffset(2026, 12, 9, 10, 30, 0, TimeSpan.Zero);
        var nightActive = new DateTimeOffset(2026, 12, 8, 23, 30, 0, TimeSpan.Zero);
        var nightEarlyMorning = new DateTimeOffset(2026, 12, 9, 2, 0, 0, TimeSpan.Zero);
        var nightInactive = new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero);

        var expiry = new DateTimeOffset(2026, 12, 8, 15, 0, 0, TimeSpan.Zero);

        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ListMode = PolicyListMode.WhiteList,
            Profiles = new[] { ServerA() },
            FirewallRules = new[]
            {
                new PolicyRule(
                    "r-work",
                    RuleScopeKind.App,
                    "chrome.exe",
                    DestinationMatchKind.ExactDomain,
                    "work.test",
                    new RouteDecision(RouteAction.Direct),
                    IsScheduleEnabled: true,
                    ScheduleStart: new TimeSpan(9, 0, 0),
                    ScheduleEnd: new TimeSpan(18, 0, 0),
                    ScheduleDays: new[] { DayOfWeek.Tuesday },
                    Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule(
                    "r-overnight",
                    RuleScopeKind.App,
                    "chrome.exe",
                    DestinationMatchKind.ExactDomain,
                    "night.test",
                    new RouteDecision(RouteAction.Direct),
                    IsScheduleEnabled: true,
                    ScheduleStart: new TimeSpan(22, 0, 0),
                    ScheduleEnd: new TimeSpan(6, 0, 0),
                    Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule(
                    "r-temp",
                    RuleScopeKind.App,
                    "chrome.exe",
                    DestinationMatchKind.ExactDomain,
                    "temp.test",
                    new RouteDecision(RouteAction.Direct),
                    ExpiresAtUtc: expiry,
                    Origin: PolicyRuleOrigin.Firewall)
            }
        };

        var eval = new PolicyEvaluator(policy);

        // Daytime schedule with DayOfWeek filter
        Assert.Equal(RouteAction.Direct, eval.Evaluate(new ConnectionQuery("chrome.exe", "work.test"), now: tuesdayWorkHours).Action);
        Assert.Equal(RouteAction.Block, eval.Evaluate(new ConnectionQuery("chrome.exe", "work.test"), now: tuesdayEvening).Action);
        Assert.Equal(RouteAction.Block, eval.Evaluate(new ConnectionQuery("chrome.exe", "work.test"), now: wednesdayWorkHours).Action);

        // Overnight schedule (22:00 -> 06:00)
        Assert.Equal(RouteAction.Direct, eval.Evaluate(new ConnectionQuery("chrome.exe", "night.test"), now: nightActive).Action);
        Assert.Equal(RouteAction.Direct, eval.Evaluate(new ConnectionQuery("chrome.exe", "night.test"), now: nightEarlyMorning).Action);
        Assert.Equal(RouteAction.Block, eval.Evaluate(new ConnectionQuery("chrome.exe", "night.test"), now: nightInactive).Action);

        // ExpiresAtUtc: active before expiry, ignored at/after expiry
        Assert.Equal(RouteAction.Direct, eval.Evaluate(new ConnectionQuery("chrome.exe", "temp.test"), now: expiry.AddMinutes(-1)).Action);
        Assert.Equal(RouteAction.Block, eval.Evaluate(new ConnectionQuery("chrome.exe", "temp.test"), now: expiry).Action);
        Assert.Equal(RouteAction.Block, eval.Evaluate(new ConnectionQuery("chrome.exe", "temp.test"), now: expiry.AddMinutes(5)).Action);

        // TimeProvider injection works when now is omitted
        var evalWithClock = new PolicyEvaluator(policy, new FixedTimeProvider(tuesdayWorkHours));
        Assert.Equal(RouteAction.Direct, evalWithClock.Evaluate(new ConnectionQuery("chrome.exe", "work.test")).Action);

        var evalAfterClock = new PolicyEvaluator(policy, new FixedTimeProvider(tuesdayEvening));
        Assert.Equal(RouteAction.Block, evalAfterClock.Evaluate(new ConnectionQuery("chrome.exe", "work.test")).Action);
    }

    [Fact]
    public void R05_PolicyRule_JsonBackwardCompatibility_And_ScheduleDaysEqualityInClassifyChanges()
    {
        var jsonOptions = new JsonSerializerOptions
        {
            PropertyNameCaseInsensitive = true,
            Converters = { new JsonStringEnumConverter() }
        };

        // Legacy JSON without any schedule or expiration fields
        const string legacyJson = """
            {
              "RuleId": "r-legacy",
              "ScopeKind": "App",
              "ScopeId": "chrome.exe",
              "MatchKind": "ExactDomain",
              "DestinationPattern": "example.com",
              "Decision": { "Action": "Direct" }
            }
            """;

        PolicyRule? legacyRule = JsonSerializer.Deserialize<PolicyRule>(legacyJson, jsonOptions);
        Assert.NotNull(legacyRule);
        Assert.False(legacyRule!.IsScheduleEnabled);
        Assert.Null(legacyRule.ScheduleStart);
        Assert.Null(legacyRule.ScheduleEnd);
        Assert.Null(legacyRule.ScheduleDays);
        Assert.Null(legacyRule.ExpiresAtUtc);

        // ClassifyChanges must treat identical ScheduleDays lists (different instances) as equal
        var ruleA = new PolicyRule(
            "r-sched",
            RuleScopeKind.App,
            "chrome.exe",
            DestinationMatchKind.ExactDomain,
            "work.test",
            new RouteDecision(RouteAction.Direct),
            IsScheduleEnabled: true,
            ScheduleStart: new TimeSpan(9, 0, 0),
            ScheduleEnd: new TimeSpan(18, 0, 0),
            ScheduleDays: new[] { DayOfWeek.Monday, DayOfWeek.Friday });

        var ruleB = ruleA with { ScheduleDays = new[] { DayOfWeek.Monday, DayOfWeek.Friday } };
        var docA = PolicyDocument.CreateEmpty() with { Rules = new[] { ruleA } };
        var docB = PolicyDocument.CreateEmpty() with { Rules = new[] { ruleB } };

        PolicyChangeClassification diff = PolicyEvaluator.ClassifyChanges(docA, docB);
        Assert.False(diff.RequiresTunnelRestart);
        Assert.Empty(diff.PendingRestartReasons);
    }

    [Fact]
    public void CodeReview_GlobalAnyConflict_DoesNotBlockMoreSpecificGlobalExactRule()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            Profiles = new[] { ServerA() },
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-other", RuleScopeKind.App, "other.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("r-g-exact", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "vpn.corp.test", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r-g-any1", RuleScopeKind.Global, null, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r-g-any2", RuleScopeKind.Global, null, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Proxy, "server-a"), Origin: PolicyRuleOrigin.Proxy)
            }
        };

        var eval = new PolicyEvaluator(policy);

        // Exact Global rule beats conflicting Global Any ("*") rules
        PolicyEvaluationResult exactRes = eval.Evaluate(new ConnectionQuery("other.exe", "vpn.corp.test"));
        Assert.Equal(RouteAction.Direct, exactRes.Action);
        Assert.Equal("r-g-exact", exactRes.WinningRuleId);

        // Unmatched destination hits the Global Any conflict -> ConflictBlock
        PolicyEvaluationResult anyRes = eval.Evaluate(new ConnectionQuery("other.exe", "example.com"));
        Assert.Equal(RouteAction.Block, anyRes.Action);
        Assert.Equal(PriorityLevel.ConflictBlock, anyRes.WinningLevel);
    }

    [Fact]
    public void CodeReview_GlobalBlockVsDirectConflict_ReturnsConflictBlock_AndRespectsManualWinner()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-other", RuleScopeKind.App, "other.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("r-g-block", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "ads.test", new RouteDecision(RouteAction.Block), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r-g-direct", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "ads.test", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy)
            }
        };

        var eval = new PolicyEvaluator(policy);
        PolicyEvaluationResult conflictRes = eval.Evaluate(new ConnectionQuery("other.exe", "ads.test"));
        Assert.Equal(RouteAction.Block, conflictRes.Action);
        Assert.Equal(PriorityLevel.ConflictBlock, conflictRes.WinningLevel);
        Assert.Equal("DuplicateRuleDifferentDecision", conflictRes.ReasonCode);

        // Manual winner selects Direct -> Level 4 skips r-g-block and Level 8 returns Direct
        string key = PolicyEvaluator.BuildConflictKey(RuleScopeKind.Global, null, new[] { "r-g-block", "r-g-direct" });
        var resolved = policy with { ManualConflictWinners = new Dictionary<string, string> { [key] = "r-g-direct" } };
        PolicyEvaluationResult directRes = new PolicyEvaluator(resolved).Evaluate(new ConnectionQuery("other.exe", "ads.test"));
        Assert.Equal(RouteAction.Direct, directRes.Action);
        Assert.Equal("r-g-direct", directRes.WinningRuleId);
    }

    [Fact]
    public void CodeReview_OvernightScheduleWithScheduleDays_ChecksPreviousDayAfterMidnight()
    {
        // 2026-12-08 is Tuesday; overnight window 22:00-06:00 on Tuesday should be active Tue 23:00 and Wed 02:00, NOT Tue 02:00!
        var tuesdayEarlyMorning = new DateTimeOffset(2026, 12, 8, 2, 0, 0, TimeSpan.Zero);
        var tuesdayLateNight = new DateTimeOffset(2026, 12, 8, 23, 0, 0, TimeSpan.Zero);
        var wednesdayEarlyMorning = new DateTimeOffset(2026, 12, 9, 2, 0, 0, TimeSpan.Zero);

        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ListMode = PolicyListMode.WhiteList,
            FirewallRules = new[]
            {
                new PolicyRule(
                    "r-tue-night",
                    RuleScopeKind.App,
                    "chrome.exe",
                    DestinationMatchKind.ExactDomain,
                    "night.test",
                    new RouteDecision(RouteAction.Direct),
                    IsScheduleEnabled: true,
                    ScheduleStart: new TimeSpan(22, 0, 0),
                    ScheduleEnd: new TimeSpan(6, 0, 0),
                    ScheduleDays: new[] { DayOfWeek.Tuesday },
                    Origin: PolicyRuleOrigin.Firewall)
            }
        };

        var eval = new PolicyEvaluator(policy);
        Assert.Equal(RouteAction.Block, eval.Evaluate(new ConnectionQuery("chrome.exe", "night.test"), now: tuesdayEarlyMorning).Action);
        Assert.Equal(RouteAction.Direct, eval.Evaluate(new ConnectionQuery("chrome.exe", "night.test"), now: tuesdayLateNight).Action);
        Assert.Equal(RouteAction.Direct, eval.Evaluate(new ConnectionQuery("chrome.exe", "night.test"), now: wednesdayEarlyMorning).Action);
    }

    [Fact]
    public void CodeReview_LegacyGroupBlockOverlayAndGroupRule_DoNotAffectActiveRouting()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ListMode = PolicyListMode.WhiteList,
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-childapp", RuleScopeKind.App, "childapp.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            Groups = new[]
            {
                new PolicyGroup("grp-parent", "Parent"),
                new PolicyGroup("grp-child", "Child", ParentGroupId: "grp-parent")
            },
            Apps = new[]
            {
                new AppPolicyEntry("childapp.exe", "ChildApp", new[] { "grp-child" }, DefaultRoute: new RouteDecision(RouteAction.Direct))
            },
            Rules = new[]
            {
                new PolicyRule("r-child-allow", RuleScopeKind.Group, "grp-child", DestinationMatchKind.ExactDomain, "allowed.test", new RouteDecision(RouteAction.Direct))
            },
            BlockOverlays = new[]
            {
                new BlockOverlayEntry("ov-parent-block", RuleScopeKind.Group, "grp-parent", DestinationMatchKind.ExactDomain, "allowed.test", DateTimeOffset.UtcNow)
            }
        };

        var eval = new PolicyEvaluator(policy);
        PolicyEvaluationResult res = eval.Evaluate(new ConnectionQuery("childapp.exe", "allowed.test"), hasPendingRestart: true);
        Assert.Equal(RouteAction.Direct, res.Action);
    }
}
