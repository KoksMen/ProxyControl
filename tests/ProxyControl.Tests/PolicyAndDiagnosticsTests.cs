using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Policy;
using Xunit;

namespace ProxyControl.Tests;

public sealed class PolicyAndDiagnosticsTests
{
    private static ProxyProfile ServerA(bool healthy = true, ProxyHealthPolicy healthPolicy = ProxyHealthPolicy.AutoProtect) =>
        new("server-a", "Server A", ProfileProtocol.VLess, "example.invalid", 443, IsEnabled: true, HealthPolicy: healthPolicy, IsHealthy: healthy);

    private static ProxyProfile ServerB() =>
        new("server-b", "Server B", ProfileProtocol.Socks5, "proxy2.invalid", 1080, IsEnabled: true);

    [Fact]
    public void ScenarioA_AppDefaultProxy_WithDirectAndBlockExceptions_And_NoDirectFallbackWhenDown()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            Profiles = new[] { ServerA(healthy: true) },
            Apps = new[] { new AppPolicyEntry("chrome.exe", "Chrome", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "server-a")) },
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-chrome", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("r-direct", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "corp.local", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r-block", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "blocked.test", new RouteDecision(RouteAction.Block), Origin: PolicyRuleOrigin.Proxy)
            }
        };

        var eval = new PolicyEvaluator(policy);
        Assert.Equal(RouteAction.Proxy, eval.Evaluate(new ConnectionQuery("chrome.exe", "example.org")).Action);
        Assert.Equal(RouteAction.Direct, eval.Evaluate(new ConnectionQuery("chrome.exe", "corp.local")).Action);
        Assert.Equal(RouteAction.Block, eval.Evaluate(new ConnectionQuery("chrome.exe", "blocked.test")).Action);

        // When Server A goes down under AutoProtect -> BLOCK, never Direct!
        var downPolicy = policy with { Profiles = new[] { ServerA(healthy: false, ProxyHealthPolicy.AutoProtect) } };
        var downEval = new PolicyEvaluator(downPolicy);
        PolicyEvaluationResult downResult = downEval.Evaluate(new ConnectionQuery("chrome.exe", "example.org"));
        Assert.Equal(RouteAction.Block, downResult.Action);
        Assert.Equal("ProxyUnavailableAutoProtect", downResult.ReasonCode);
        // Independent Direct exception still works
        Assert.Equal(RouteAction.Direct, downEval.Evaluate(new ConnectionQuery("chrome.exe", "corp.local")).Action);

        // Under ForceUse -> keeps attempting Proxy, never Direct!
        var forcePolicy = policy with { Profiles = new[] { ServerA(healthy: false, ProxyHealthPolicy.ForceUse) } };
        PolicyEvaluationResult forceResult = new PolicyEvaluator(forcePolicy).Evaluate(new ConnectionQuery("chrome.exe", "example.org"));
        Assert.Equal(RouteAction.Proxy, forceResult.Action);
        Assert.Equal("server-a", forceResult.ProfileId);
    }

    [Fact]
    public void ScenarioB_SelectedOnly_BlocksUnmatchedByDefaultDeny()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Profiles = new[] { ServerA() },
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-chrome-ex", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-allow-chrome-corp", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "corp.local", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("r1", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Proxy, "server-a"), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r2", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "corp.local", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy)
            }
        };

        var eval = new PolicyEvaluator(policy);
        Assert.Equal(RouteAction.Proxy, eval.Evaluate(new ConnectionQuery("chrome.exe", "example.com")).Action);
        Assert.Equal(RouteAction.Direct, eval.Evaluate(new ConnectionQuery("chrome.exe", "corp.local")).Action);

        PolicyEvaluationResult unmatched = eval.Evaluate(new ConnectionQuery("chrome.exe", "other.example"));
        Assert.Equal(RouteAction.Block, unmatched.Action);
        Assert.Equal(PriorityLevel.DefaultDeny, unmatched.WinningLevel);
    }

    [Fact]
    public void ScenarioD_GlobalBlockOverridesAppDefault_ButLosesToExplicitAppDomain_AndGlobalDirectLosesToAppDefault()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Profiles = new[] { ServerA() },
            Apps = new[] { new AppPolicyEntry("chrome.exe", "Chrome", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "server-a")) },
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-chrome", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("g-block", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "ads.test", new RouteDecision(RouteAction.Block), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("g-block-2", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "allowed-ad.test", new RouteDecision(RouteAction.Block), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("a-exc", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "allowed-ad.test", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("g-direct", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "news.test", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy)
            }
        };

        var eval = new PolicyEvaluator(policy);

        // Global Block > App default
        PolicyEvaluationResult ads = eval.Evaluate(new ConnectionQuery("chrome.exe", "ads.test"));
        Assert.Equal(RouteAction.Block, ads.Action);
        Assert.Equal(PriorityLevel.GlobalBlockDestination, ads.WinningLevel);

        // Explicit App+domain > Global Block
        PolicyEvaluationResult allowedAd = eval.Evaluate(new ConnectionQuery("chrome.exe", "allowed-ad.test"));
        Assert.Equal(RouteAction.Direct, allowedAd.Action);
        Assert.Equal(PriorityLevel.AppExactDestination, allowedAd.WinningLevel);

        // App default > Global Direct (intentional asymmetry!)
        PolicyEvaluationResult news = eval.Evaluate(new ConnectionQuery("chrome.exe", "news.test"));
        Assert.Equal(RouteAction.Proxy, news.Action);
        Assert.Equal(PriorityLevel.AppDefault, news.WinningLevel);
    }

    [Fact]
    public void ScenarioE_And_IncompatibleProxyOnly_NoHiddenFallback()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            GlobalTransportMode = TransportMode.Mixed,
            Profiles = new[] { ServerA() },
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-chrome", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-allow-game", RuleScopeKind.App, "game.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-allow-legacy", RuleScopeKind.App, "legacy.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-allow-other", RuleScopeKind.App, "other.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            Apps = new[]
            {
                new AppPolicyEntry("chrome.exe", "Chrome", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "server-a"), TransportMode.ProxyOnly, SupportsProxyProtocol: true),
                new AppPolicyEntry("game.exe", "Game", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "server-a"), TransportMode.TunOnly, SupportsProxyProtocol: false),
                new AppPolicyEntry("legacy.exe", "Legacy", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "server-a"), TransportMode.ProxyOnly, SupportsProxyProtocol: false)
            }
        };

        var eval = new PolicyEvaluator(policy);
        Assert.Equal(TransportMode.ProxyOnly, eval.Evaluate(new ConnectionQuery("chrome.exe", "example.com")).EffectiveTransport);
        Assert.Equal(TransportMode.TunOnly, eval.Evaluate(new ConnectionQuery("game.exe", "example.com")).EffectiveTransport);
        Assert.Equal(TransportMode.Mixed, eval.Evaluate(new ConnectionQuery("other.exe", "example.com")).EffectiveTransport);

        // Incompatible ProxyOnly app -> BLOCK (no hidden fallback to TUN/Direct)
        PolicyEvaluationResult incompat = eval.Evaluate(new ConnectionQuery("legacy.exe", "example.com"));
        Assert.Equal(RouteAction.Block, incompat.Action);
        Assert.Equal("IncompatibleProxyOnlyApp", incompat.ReasonCode);
    }

    [Fact]
    public void ScenarioF_ConflictBlocksOnlyAffectedScope_AndManualWinnerResolvesIt()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Profiles = new[] { ServerA(), ServerB() },
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-chrome", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("r1", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Proxy, "server-a"), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r2", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Proxy, "server-b"), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r3", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "ok.com", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy)
            }
        };

        var eval = new PolicyEvaluator(policy);
        Assert.True(eval.Validate().HasConflicts);
        Assert.Equal(RouteAction.Block, eval.Evaluate(new ConnectionQuery("chrome.exe", "example.com")).Action);
        Assert.Equal(RouteAction.Direct, eval.Evaluate(new ConnectionQuery("chrome.exe", "ok.com")).Action);

        // Manual winner resolves conflict
        string key = PolicyEvaluator.BuildConflictKey(RuleScopeKind.App, "chrome.exe", new[] { "r1", "r2" });
        var resolved = policy with { ManualConflictWinners = new Dictionary<string, string> { [key] = "r2" } };
        PolicyEvaluationResult win = new PolicyEvaluator(resolved).Evaluate(new ConnectionQuery("chrome.exe", "example.com"));
        Assert.Equal(RouteAction.Proxy, win.Action);
        Assert.Equal("server-b", win.ProfileId);
    }

    [Fact]
    public void LegacyMultiplePoliticalParents_DoesNotCreateConflict_AndRoutesViaAppDefaultOrListMode()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            ListMode = PolicyListMode.WhiteList,
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-dual", RuleScopeKind.App, "dual.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-allow-single", RuleScopeKind.App, "single.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            Groups = new[]
            {
                new PolicyGroup("g1", "Browsers", DefaultRoute: new RouteDecision(RouteAction.Direct)),
                new PolicyGroup("g2", "Work", DefaultRoute: new RouteDecision(RouteAction.Block))
            },
            Apps = new[]
            {
                new AppPolicyEntry("dual.exe", "Dual", new[] { "g1", "g2" }),
                new AppPolicyEntry("single.exe", "Single", new[] { "g1" })
            }
        };

        var eval = new PolicyEvaluator(policy);
        Assert.DoesNotContain(eval.Validate().Conflicts, c => c.Code == "MultiplePoliticalParents");
        Assert.Equal(RouteAction.Direct, eval.Evaluate(new ConnectionQuery("dual.exe", "example.com")).Action);
        Assert.Equal(RouteAction.Direct, eval.Evaluate(new ConnectionQuery("single.exe", "example.com")).Action);
    }

    [Fact]
    public void LanOnly_AllowsLan_AndBlocksInternetEvenViaLocalProxyEndpoint()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-printer", RuleScopeKind.App, "printer.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct, LanOnly: true), Origin: PolicyRuleOrigin.Firewall)
            },
            Apps = new[] { new AppPolicyEntry("printer.exe", "Printer", Array.Empty<string>(), new RouteDecision(RouteAction.Direct, LanOnly: true)) }
        };

        var eval = new PolicyEvaluator(policy);
        Assert.Equal(RouteAction.Direct, eval.Evaluate(new ConnectionQuery("printer.exe", "192.168.1.50", NetworkZone.Lan)).Action);

        PolicyEvaluationResult viaProxy = eval.Evaluate(new ConnectionQuery("printer.exe", "example.com", NetworkZone.Internet, ViaLocalProxyEndpoint: true));
        Assert.Equal(RouteAction.Block, viaProxy.Action);
        Assert.Equal("LanOnlyInternetBlocked", viaProxy.ReasonCode);
    }

    [Fact]
    public void PendingRestart_Vs_ImmediateBlockOverlay_Classification_And_Enforcement()
    {
        var active = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            Profiles = new[] { ServerA() },
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-chrome", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[] { new PolicyRule("r-allow", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy) }
        };

        var proposed = active with
        {
            Generation = 2,
            ProxyRules = new[]
            {
                new PolicyRule("r-allow", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Proxy, "server-a"), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r-block", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "bad.test", new RouteDecision(RouteAction.Block), Origin: PolicyRuleOrigin.Proxy)
            }
        };

        PolicyChangeClassification diff = PolicyEvaluator.ClassifyChanges(active, proposed);
        Assert.True(diff.RequiresTunnelRestart);
        Assert.Single(diff.ImmediateBlockChanges);

        // Apply only BlockOverlay onto active routing generation (Direct/Proxy remains PendingRestart)
        var withOverlay = active with { BlockOverlays = diff.ImmediateBlockChanges };
        var eval = new PolicyEvaluator(withOverlay);

        // Active routing still uses generation 1 (Direct) until tunnel restart
        PolicyEvaluationResult allowRes = eval.Evaluate(new ConnectionQuery("chrome.exe", "example.com"), hasPendingRestart: true);
        Assert.Equal(RouteAction.Direct, allowRes.Action);
        Assert.True(allowRes.HasPendingRestart);

        // Block overlay applies immediately
        PolicyEvaluationResult blockRes = eval.Evaluate(new ConnectionQuery("chrome.exe", "bad.test"), hasPendingRestart: true);
        Assert.Equal(RouteAction.Block, blockRes.Action);
        Assert.True(blockRes.AppliedFromBlockOverlay);
    }

    [Fact]
    public void SecretSanitizer_Redacts_Credentials_ShareUris_Keys_And_JsonFields()
    {
        string raw = """
            vless://11111111-2222-3333-4444-555555555555@example.invalid:443?pbk=SECRET_PBK_KEY&sid=01020304
            trojan://mySuperSecretPass@example.invalid:443?token=abc123
            Proxy-Authorization: Basic dXNlcjpwYXNz
            {"password":"hiddenPassword","publicKey":"pubKey123","subscriptionUrl":"https://sub.invalid/secret"}
            """;

        string clean = SecretSanitizer.Sanitize(raw);

        Assert.DoesNotContain("11111111-2222-3333-4444-555555555555", clean);
        Assert.DoesNotContain("SECRET_PBK_KEY", clean);
        Assert.DoesNotContain("mySuperSecretPass", clean);
        Assert.DoesNotContain("abc123", clean);
        Assert.DoesNotContain("dXNlcjpwYXNz", clean);
        Assert.DoesNotContain("hiddenPassword", clean);
        Assert.DoesNotContain("pubKey123", clean);
        Assert.DoesNotContain("https://sub.invalid/secret", clean);
        Assert.Contains("***REDACTED***", clean);
    }

    [Fact]
    public void SecretSanitizer_MaskSubscriptionUrl_Redacts_Custom3xUiPaths_And_Query()
    {
        string maskedCustom = SecretSanitizer.MaskSubscriptionUrl("https://panel.example.com:2096/custom3xui/my-secret-token?flag=1#frag");
        Assert.Equal("https://panel.example.com:2096/***REDACTED***", maskedCustom);

        string maskedDefaultPort = SecretSanitizer.MaskSubscriptionUrl("https://user:pass@sub.example.com/weird-path/abc123");
        Assert.Equal("https://sub.example.com/***REDACTED***", maskedDefaultPort);
        Assert.DoesNotContain("my-secret-token", maskedCustom);
        Assert.DoesNotContain("abc123", maskedDefaultPort);
        Assert.DoesNotContain("user", maskedDefaultPort);
    }

    [Fact]
    public void SecretSanitizer_Redacts_BareUuids_And_ExpandedRealityJsonAndKeyValueFields()
    {
        string raw = """
            Connected with bare uuid 550e8400-e29b-41d4-a716-446655440000 on node
            {"id":"node-secret-id","spiderX":"/secret-spx","spider_x":"/secret-spx2","url":"https://panel.invalid/custom/tok","pbk":"JSON_PBK","sid":"JSON_SID","spx":"/json-spx"}
            uuid=KV_UUID_SECRET publicKey=KV_PUB_KEY privateKey:KV_PRIV_KEY shortId=KV_SID spx=/kv-spx spiderX=/kv-spider
            """;

        string clean = SecretSanitizer.Sanitize(raw);

        Assert.DoesNotContain("550e8400-e29b-41d4-a716-446655440000", clean);
        Assert.DoesNotContain("node-secret-id", clean);
        Assert.DoesNotContain("/secret-spx", clean);
        Assert.DoesNotContain("/secret-spx2", clean);
        Assert.DoesNotContain("https://panel.invalid/custom/tok", clean);
        Assert.DoesNotContain("JSON_PBK", clean);
        Assert.DoesNotContain("JSON_SID", clean);
        Assert.DoesNotContain("/json-spx", clean);
        Assert.DoesNotContain("KV_UUID_SECRET", clean);
        Assert.DoesNotContain("KV_PUB_KEY", clean);
        Assert.DoesNotContain("KV_PRIV_KEY", clean);
        Assert.DoesNotContain("KV_SID", clean);
        Assert.DoesNotContain("/kv-spx", clean);
        Assert.DoesNotContain("/kv-spider", clean);
    }

    [Fact]
    public async Task AppLoggerService_Sanitizes_Secrets_Before_LogEntries_And_Disk()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-logger-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var logger = new ProxyControl.Services.AppLoggerService(tempDir, emitStartupEntry: false);
            logger.Info("Test", "Failed vless://550e8400-e29b-41d4-a716-446655440000@1.2.3.4:443?pbk=SECRET_PBK_999&sid=ab12 and password=TOP_SECRET_PASS");
            await logger.StopAndFlushAsync();

            Assert.Single(logger.LogEntries);
            string uiMsg = logger.LogEntries[0].Message;
            Assert.DoesNotContain("550e8400-e29b-41d4-a716-446655440000", uiMsg);
            Assert.DoesNotContain("SECRET_PBK_999", uiMsg);
            Assert.DoesNotContain("TOP_SECRET_PASS", uiMsg);
            Assert.Contains("***REDACTED***", uiMsg);

            string logFile = Directory.GetFiles(tempDir, "app_*.log").Single();
            string diskText = await File.ReadAllTextAsync(logFile);
            Assert.DoesNotContain("550e8400-e29b-41d4-a716-446655440000", diskText);
            Assert.DoesNotContain("SECRET_PBK_999", diskText);
            Assert.DoesNotContain("TOP_SECRET_PASS", diskText);
            Assert.Contains("***REDACTED***", diskText);
        }
        finally
        {
            try
            {
                if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public void SecretSanitizer_And_DiagnosticsExport_Redact_JsonSecretArrays_WithoutBreaking_Domains_Or_InternalIds()
    {
        string raw = """
            {
              "PolicyId": "policy-001",
              "CorrelationId": "corr-998877",
              "RuleId": "fw-allow-1",
              "ProfileId": "sub-12345678",
              "ConflictingRuleIds": ["r-alpha", "r-beta"],
              "CheckUrl": "https://www.google.com/generate_204",
              "realitySettings": {
                "serverNames": ["sni.example.com", "cdn.example.org"],
                "fingerprint": "chrome",
                "publicKey": "REALITY_PUB_KEY_XYZ",
                "shortIds": [
                  "01020304",
                  "aecd76b30e2c"
                ],
                "short_ids": ["ff00aa11"],
                "publicKeys": ["PUB_ARR_1", "PUB_ARR_2"],
                "privateKeys": ["PRIV_ARR_1"],
                "passwords": ["pw-arr-1", "pw-arr-2"],
                "tokens": ["tok-arr-1"],
                "secrets": ["sec-arr-1"],
                "apiKeys": ["api-arr-1"],
                "subscriptionUrls": ["https://panel.example.com/custom3xui/arr-secret"]
              }
            }
            """;

        string clean = SecretSanitizer.Sanitize(raw);

        // Secret array values must be masked
        Assert.DoesNotContain("01020304", clean);
        Assert.DoesNotContain("aecd76b30e2c", clean);
        Assert.DoesNotContain("ff00aa11", clean);
        Assert.DoesNotContain("PUB_ARR_1", clean);
        Assert.DoesNotContain("PUB_ARR_2", clean);
        Assert.DoesNotContain("PRIV_ARR_1", clean);
        Assert.DoesNotContain("pw-arr-1", clean);
        Assert.DoesNotContain("pw-arr-2", clean);
        Assert.DoesNotContain("tok-arr-1", clean);
        Assert.DoesNotContain("sec-arr-1", clean);
        Assert.DoesNotContain("api-arr-1", clean);
        Assert.DoesNotContain("arr-secret", clean);
        Assert.DoesNotContain("REALITY_PUB_KEY_XYZ", clean);

        // Normal domains, tokenless paths, and internal policy/correlation IDs must remain intact
        Assert.Contains("sni.example.com", clean);
        Assert.Contains("cdn.example.org", clean);
        Assert.Contains("https://www.google.com/generate_204", clean);
        Assert.Contains("policy-001", clean);
        Assert.Contains("corr-998877", clean);
        Assert.Contains("fw-allow-1", clean);
        Assert.Contains("sub-12345678", clean);
        Assert.Contains("r-alpha", clean);
        Assert.Contains("r-beta", clean);

        // Diagnostics sink and export must also mask shortIds
        var sink = new InMemoryDiagnosticSink();
        sink.Record("Warning", "XrayValidator", "corr-998877", """{"realitySettings":{"shortIds":["deadbeef1234","cafebabe5678"],"serverNames":["example.com"]}}""");
        string exported = sink.ExportSanitizedText("corr-998877");
        Assert.DoesNotContain("deadbeef1234", exported);
        Assert.DoesNotContain("cafebabe5678", exported);
        Assert.Contains("example.com", exported);
        Assert.Contains("corr-998877", exported);

        // Escaped JSON, truncated arrays, braces inside quoted values, and unquoted key=value arrays
        string escapedAndTruncated = """
            {\"password\":\"escSecret\",\"shortIds\":[\"0102esc\",\"abcdesc\"],\"host\":\"keep.example.com\"}
            {"secrets":["pre{braceSecret}","second[bracketSecret]"],"urls":["https://www.google.com/generate_204"],"id":["policy-001"]}
            shortIds=[kv0102, kvabcd]
            "shortIds": ["trunc1", "trunc2
            """;
        string cleanEscaped = SecretSanitizer.Sanitize(escapedAndTruncated);
        Assert.DoesNotContain("escSecret", cleanEscaped);
        Assert.DoesNotContain("0102esc", cleanEscaped);
        Assert.DoesNotContain("abcdesc", cleanEscaped);
        Assert.DoesNotContain("braceSecret", cleanEscaped);
        Assert.DoesNotContain("bracketSecret", cleanEscaped);
        Assert.DoesNotContain("kv0102", cleanEscaped);
        Assert.DoesNotContain("kvabcd", cleanEscaped);
        Assert.DoesNotContain("trunc1", cleanEscaped);
        Assert.DoesNotContain("trunc2", cleanEscaped);
        Assert.Contains("keep.example.com", cleanEscaped);
        Assert.Contains("https://www.google.com/generate_204", cleanEscaped);
        Assert.Contains("policy-001", cleanEscaped);
    }
}
