using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using System.Xml.Linq;
using ProxyControl.Contracts;
using ProxyControl.Cores;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Network.Service;
using ProxyControl.Policy;
using ProxyControl.Services;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Ticket15cFirewallVsProxyAndCleanupTests
{
    private static ProxyProfile CreateTestProfile(string id = "p1") => new(
        id,
        "MainProxy",
        ProfileProtocol.VLess,
        "203.0.113.10",
        443,
        IsEnabled: true,
        Password: "00000000-0000-0000-0000-000000000001",
        Security: new StreamSecuritySettings(StreamSecurityKind.Tls, ServerName: "proxy.example.invalid"),
        IsPinned: true);

    private static string FindRepoRoot()
    {
        string? dir = AppContext.BaseDirectory;
        while (!string.IsNullOrEmpty(dir))
        {
            if (File.Exists(Path.Combine(dir, "ProxyControl.Next.sln")))
            {
                return dir;
            }
            dir = Directory.GetParent(dir)?.FullName;
        }
        throw new DirectoryNotFoundException("Could not locate ProxyControl.Next.sln");
    }

    [Fact]
    public void FirewallBlock_OnApp_CannotBeBypassedByProxyAppDomainRule_AcrossEvaluatorSingBoxXrayAndWfp()
    {
        ProxyProfile profile = CreateTestProfile();
        const string telegramExe = @"C:\Apps\Telegram Desktop\Telegram.exe";

        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = TransportMode.Mixed,
            ListMode = PolicyListMode.WhiteList,
            DefaultProxyProfileId = profile.ProfileId,
            Profiles = new[] { profile },
            Apps = new[]
            {
                new AppPolicyEntry(telegramExe, "Telegram", Array.Empty<string>(), DefaultRoute: new RouteDecision(RouteAction.Direct))
            },
            Rules = new[]
            {
                // FireWall Block for Telegram
                new PolicyRule(
                    "fw-block-telegram",
                    RuleScopeKind.App,
                    telegramExe,
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Block)),
                // Proxy app+domain rule trying to allow api.telegram.org via Proxy
                new PolicyRule(
                    "ui-WhiteList-tg-api",
                    RuleScopeKind.App,
                    telegramExe,
                    DestinationMatchKind.ExactDomain,
                    "api.telegram.org",
                    new RouteDecision(RouteAction.Proxy, profile.ProfileId))
            }
        };

        var evaluator = new PolicyEvaluator(policy);
        PolicyEvaluationResult evalRes = evaluator.Evaluate(new ConnectionQuery(telegramExe, "api.telegram.org"));
        Assert.Equal(RouteAction.Block, evalRes.Action);

        // FireWall overlay on App must likewise override any Proxy domain rule
        var overlayPolicy = policy with
        {
            Rules = new[] { policy.Rules[1] },
            BlockOverlays = new[]
            {
                new BlockOverlayEntry(
                    "overlay-fw-block-telegram",
                    RuleScopeKind.App,
                    telegramExe,
                    DestinationMatchKind.Any,
                    "*",
                    DateTimeOffset.UtcNow,
                    "ImmediateBlock:fw-block-telegram")
            }
        };
        PolicyEvaluationResult overlayEval = new PolicyEvaluator(overlayPolicy).Evaluate(new ConnectionQuery(telegramExe, "api.telegram.org"));
        Assert.Equal(RouteAction.Block, overlayEval.Action);

        // WFP plan emits Block rule with higher weight than Allow rules
        FirewallPlanDto plan = FirewallPlanBuilder.Build(policy);
        WfpCompiledPlan wfp = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);
        Assert.Contains(wfp.Filters, f =>
            f.Action == FirewallRuleAction.Block
            && f.Weight >= WfpFilterPlanCompiler.WeightBlockRule
            && string.Equals(f.AppPath, telegramExe, StringComparison.OrdinalIgnoreCase));

        // SingBox & Xray place FireWall app block BEFORE App+domain proxy rules
        string sbJson = SingBoxConfigGenerator.GenerateTransportConfig(
            profile,
            new SingBoxRuntimeOptions(TransportMode: TransportMode.Mixed),
            policy);
        JsonArray sbRules = JsonNode.Parse(sbJson)!["route"]!["rules"]!.AsArray();
        int sbBlockIdx = sbRules
            .Select((node, idx) => (node, idx))
            .First(x => x.node?["outbound"]?.GetValue<string>() == "block"
                        && x.node["process_path"]?.AsArray().Any(p => string.Equals(p?.GetValue<string>(), telegramExe, StringComparison.OrdinalIgnoreCase)) == true)
            .idx;
        int sbProxyIdx = sbRules
            .Select((node, idx) => (node, idx))
            .Where(x => x.node?["outbound"]?.GetValue<string>() is "proxy"
                        && x.node["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "api.telegram.org") == true)
            .Select(x => (int?)x.idx)
            .FirstOrDefault() ?? int.MaxValue;
        Assert.True(sbBlockIdx < sbProxyIdx, "FireWall app block must precede Proxy App+domain rule in sing-box.");

        string xrayJson = XrayConfigGenerator.GenerateTransportConfig(
            profile,
            new XrayRuntimeOptions(TransportMode: TransportMode.Mixed, LocalSocksPort: 10809, LocalHttpPort: 10810),
            policy);
        JsonArray xrayRules = JsonNode.Parse(xrayJson)!["routing"]!["rules"]!.AsArray();
        int xrayBlockIdx = xrayRules
            .Select((node, idx) => (node, idx))
            .First(x => x.node?["outboundTag"]?.GetValue<string>() == "block"
                        && x.node["process"]?.AsArray().Any(p => (p?.GetValue<string>() ?? string.Empty).EndsWith("/telegram.exe", StringComparison.OrdinalIgnoreCase)) == true)
            .idx;
        int xrayProxyIdx = xrayRules
            .Select((node, idx) => (node, idx))
            .Where(x => x.node?["outboundTag"]?.GetValue<string>() == "proxy"
                        && x.node["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "full:api.telegram.org") == true)
            .Select(x => (int?)x.idx)
            .FirstOrDefault() ?? int.MaxValue;
        Assert.True(xrayBlockIdx < xrayProxyIdx, "FireWall app block must precede Proxy App+domain rule in xray.");
    }

    [Fact]
    public void ProxyAppBlockWildcard_CanBeBypassedByAppDomainRule_ButNotByGlobalDomainRule_AndDoesNotEmitWfpBlock()
    {
        ProxyProfile profile = CreateTestProfile();
        const string telegramExe = @"C:\Apps\Telegram Desktop\Telegram.exe";

        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = TransportMode.Mixed,
            ListMode = PolicyListMode.BlackList,
            DefaultProxyProfileId = profile.ProfileId,
            Profiles = new[] { profile },
            Rules = new[]
            {
                // FireWall explicitly permits Telegram
                new PolicyRule(
                    "fw-allow-telegram",
                    RuleScopeKind.App,
                    telegramExe,
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Direct)),
                // Proxy App + * -> Block (must NOT block App+domain, MUST block global *+domain, and must NOT enter WFP!)
                new PolicyRule(
                    "ui-BlackList-block-tg",
                    RuleScopeKind.App,
                    telegramExe,
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Block)),
                // Personal App + domain -> Proxy (must pierce Proxy App+* Block!)
                new PolicyRule(
                    "ui-BlackList-allow-tg-api",
                    RuleScopeKind.App,
                    telegramExe,
                    DestinationMatchKind.ExactDomain,
                    "api.telegram.org",
                    new RouteDecision(RouteAction.Proxy, profile.ProfileId)),
                // Global * + domain -> Proxy (must NOT pierce Proxy App+* Block!)
                new PolicyRule(
                    "ui-BlackList-global-cdn",
                    RuleScopeKind.Global,
                    null,
                    DestinationMatchKind.ExactDomain,
                    "cdn.example.org",
                    new RouteDecision(RouteAction.Proxy, profile.ProfileId))
            }
        };

        // 1. PolicyEvaluator active rules
        var evaluator = new PolicyEvaluator(policy);
        PolicyEvaluationResult personalDomain = evaluator.Evaluate(new ConnectionQuery(telegramExe, "api.telegram.org"));
        Assert.Equal(RouteAction.Proxy, personalDomain.Action);

        PolicyEvaluationResult globalDomain = evaluator.Evaluate(new ConnectionQuery(telegramExe, "cdn.example.org"));
        Assert.Equal(RouteAction.Block, globalDomain.Action);

        // 2. Even if Proxy App+* Block is currently staged as overlay-ui-* (before restart), App+domain still wins inside Proxy!
        var stagedPolicy = policy with
        {
            Rules = policy.Rules.Where(r => r.RuleId != "ui-BlackList-block-tg").ToArray(),
            BlockOverlays = new[]
            {
                new BlockOverlayEntry(
                    "overlay-ui-BlackList-block-tg",
                    RuleScopeKind.App,
                    telegramExe,
                    DestinationMatchKind.Any,
                    "*",
                    DateTimeOffset.UtcNow,
                    "ImmediateBlock:ui-BlackList-block-tg")
            }
        };
        var stagedEval = new PolicyEvaluator(stagedPolicy);
        Assert.Equal(RouteAction.Proxy, stagedEval.Evaluate(new ConnectionQuery(telegramExe, "api.telegram.org")).Action);
        Assert.Equal(RouteAction.Block, stagedEval.Evaluate(new ConnectionQuery(telegramExe, "cdn.example.org")).Action);

        // 3. WFP plan MUST NOT emit Block rule or BlockOverlay for Proxy ui-* Block rules
        FirewallPlanDto plan = FirewallPlanBuilder.Build(policy);
        Assert.DoesNotContain(plan.Rules, r => r.RuleId == "ui-BlackList-block-tg" && r.Action == FirewallRuleAction.Block);

        FirewallPlanDto stagedPlan = FirewallPlanBuilder.Build(stagedPolicy);
        Assert.DoesNotContain(stagedPlan.BlockOverlayRules, o => o.RuleId == "overlay-ui-BlackList-block-tg");

        WfpCompiledPlan wfp = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);
        Assert.DoesNotContain(wfp.Filters, f =>
            f.Action == FirewallRuleAction.Block
            && string.Equals(f.AppPath, telegramExe, StringComparison.OrdinalIgnoreCase));

        // 4. SingBox & Xray ordering: App+domain (Proxy) < App+* (Block) < Global+*+domain (Proxy)
        string sbJson = SingBoxConfigGenerator.GenerateTransportConfig(
            profile,
            new SingBoxRuntimeOptions(TransportMode: TransportMode.Mixed),
            policy);
        JsonArray sbRules = JsonNode.Parse(sbJson)!["route"]!["rules"]!.AsArray();
        int sbAppDomainProxy = sbRules
            .Select((n, i) => (n, i))
            .First(x => x.n?["outbound"]?.GetValue<string>() == "proxy"
                        && x.n["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "api.telegram.org") == true
                        && x.n["process_path"] != null)
            .i;
        int sbAppWildcardBlock = sbRules
            .Select((n, i) => (n, i))
            .First(x => x.n?["outbound"]?.GetValue<string>() == "block"
                        && x.n["process_path"]?.AsArray().Any(p => string.Equals(p?.GetValue<string>(), telegramExe, StringComparison.OrdinalIgnoreCase)) == true
                        && x.n["domain"] == null)
            .i;
        int sbGlobalDomainProxy = sbRules
            .Select((n, i) => (n, i))
            .First(x => x.n?["outbound"]?.GetValue<string>() == "proxy"
                        && x.n["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "cdn.example.org") == true
                        && x.n["process_path"]?.AsArray().Any(p => string.Equals(p?.GetValue<string>(), telegramExe, StringComparison.OrdinalIgnoreCase)) == true)
            .i;
        Assert.True(sbAppDomainProxy < sbAppWildcardBlock && sbAppWildcardBlock < sbGlobalDomainProxy);
    }

    [Fact]
    public void DisabledMode_RemovesAllWfpFilters_IgnoresFirewallRules_AndKeepsProxyRulesIncludingProxyBlock()
    {
        ProxyProfile profile = CreateTestProfile();
        const string telegramExe = @"C:\Apps\Telegram Desktop\Telegram.exe";
        const string chromeExe = @"C:\Program Files\Google\Chrome\Application\chrome.exe";

        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Disabled,
            GlobalTransportMode = TransportMode.Mixed,
            ListMode = PolicyListMode.WhiteList,
            DefaultProxyProfileId = profile.ProfileId,
            Profiles = new[] { profile },
            Rules = new[]
            {
                // FireWall block must be INACTIVE when ProtectionMode == Disabled
                new PolicyRule(
                    "fw-block-telegram",
                    RuleScopeKind.App,
                    telegramExe,
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Block)),
                // Explicit Proxy Block rule must CONTINUE working in Disabled mode
                new PolicyRule(
                    "ui-WhiteList-block-ads",
                    RuleScopeKind.App,
                    chromeExe,
                    DestinationMatchKind.ExactDomain,
                    "ads.example",
                    new RouteDecision(RouteAction.Block)),
                // Explicit Proxy rule must CONTINUE working in Disabled mode
                new PolicyRule(
                    "ui-WhiteList-proxy-site",
                    RuleScopeKind.App,
                    chromeExe,
                    DestinationMatchKind.ExactDomain,
                    "site.example",
                    new RouteDecision(RouteAction.Proxy, profile.ProfileId))
            },
            BlockOverlays = new[]
            {
                new BlockOverlayEntry(
                    "overlay-fw-block-telegram",
                    RuleScopeKind.App,
                    telegramExe,
                    DestinationMatchKind.Any,
                    "*",
                    DateTimeOffset.UtcNow,
                    "ImmediateBlock:fw-block-telegram")
            }
        };

        FirewallPlanDto plan = FirewallPlanBuilder.Build(policy);
        WfpCompiledPlan wfp = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);
        Assert.Empty(wfp.Filters);

        var evaluator = new PolicyEvaluator(policy);
        Assert.Equal(RouteAction.Direct, evaluator.Evaluate(new ConnectionQuery(telegramExe, "telegram.org")).Action);
        Assert.Equal(RouteAction.Block, evaluator.Evaluate(new ConnectionQuery(chromeExe, "ads.example")).Action);
        Assert.Equal(RouteAction.Proxy, evaluator.Evaluate(new ConnectionQuery(chromeExe, "site.example")).Action);

        string sbJson = SingBoxConfigGenerator.GenerateTransportConfig(
            profile,
            new SingBoxRuntimeOptions(TransportMode: TransportMode.Mixed),
            policy);
        JsonArray sbRules = JsonNode.Parse(sbJson)!["route"]!["rules"]!.AsArray();
        Assert.DoesNotContain(sbRules, r =>
            r?["outbound"]?.GetValue<string>() == "block"
            && r["process_path"]?.AsArray().Any(p => string.Equals(p?.GetValue<string>(), telegramExe, StringComparison.OrdinalIgnoreCase)) == true);
        Assert.Contains(sbRules, r =>
            r?["outbound"]?.GetValue<string>() == "block"
            && r["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "ads.example") == true);
        Assert.Contains(sbRules, r =>
            r?["outbound"]?.GetValue<string>() == "proxy"
            && r["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "site.example") == true);
    }

    [Fact]
    public void FirewallPlanBuilder_NormalMode_CompilesAppsWithoutDefaultRoute_ByListMode()
    {
        ProxyProfile profile = CreateTestProfile();
        const string telegramExe = @"C:\Apps\Telegram.exe";
        const string toolExe = @"C:\Apps\Tool.exe";

        var blackListTunPolicy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = TransportMode.TunOnly,
            ListMode = PolicyListMode.BlackList,
            DefaultProxyProfileId = profile.ProfileId,
            Profiles = new[] { profile },
            FirewallRules = new[]
            {
                new PolicyRule("fw-telegram", RuleScopeKind.App, telegramExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            Apps = new[] { new AppPolicyEntry(toolExe, "Tool", Array.Empty<string>(), DefaultRoute: new RouteDecision(RouteAction.Proxy, profile.ProfileId)) }
        };

        FirewallPlanDto blackListPlan = FirewallPlanBuilder.Build(blackListTunPolicy);
        Assert.Contains(blackListPlan.Rules, r =>
            r.Action == FirewallRuleAction.Allow
            && string.Equals(r.AppPathOrId, telegramExe, StringComparison.OrdinalIgnoreCase)
            && r.DestinationPattern == "*");
        Assert.DoesNotContain(blackListPlan.Rules, r =>
            string.Equals(r.AppPathOrId, toolExe, StringComparison.OrdinalIgnoreCase)
            && r.Action == FirewallRuleAction.Allow);

        // 2. WhiteList produces the exact same WFP plan (16c: WFP ignores ListMode & Apps)
        var whiteListPolicy = blackListTunPolicy with { ListMode = PolicyListMode.WhiteList };
        FirewallPlanDto whiteListPlan = FirewallPlanBuilder.Build(whiteListPolicy);
        Assert.Contains(whiteListPlan.Rules, r =>
            r.Action == FirewallRuleAction.Allow
            && string.Equals(r.AppPathOrId, telegramExe, StringComparison.OrdinalIgnoreCase)
            && r.DestinationPattern == "*");

        // 3. ProxyOnly + Normal -> opens ONLY narrow loopback (no wildcard internet Allow * for telegramExe)
        var blackListProxyOnlyPolicy = blackListTunPolicy with { GlobalTransportMode = TransportMode.ProxyOnly };
        FirewallPlanDto proxyOnlyPlan = FirewallPlanBuilder.Build(blackListProxyOnlyPolicy);
        Assert.DoesNotContain(proxyOnlyPlan.Rules, r =>
            r.Action == FirewallRuleAction.Allow
            && string.Equals(r.AppPathOrId, telegramExe, StringComparison.OrdinalIgnoreCase)
            && r.DestinationPattern == "*");
        Assert.Contains(proxyOnlyPlan.Rules, r =>
            r.Action == FirewallRuleAction.Allow
            && r.IsLoopbackProxyRule
            && string.Equals(r.AppPathOrId, telegramExe, StringComparison.OrdinalIgnoreCase)
            && r.DestinationPattern == "127.0.0.1:8000");
    }

    [Fact]
    public void FirewallPlanBuilder_DoesNotSubstituteAutoAllowAll_WhenEssentialRuleIsManuallyDisabled()
    {
        var domainProfile = new ProxyProfile(
            "p-domain",
            "DomainNode",
            ProfileProtocol.VLess,
            "edge.example.invalid",
            443,
            IsEnabled: true,
            Password: "00000000-0000-0000-0000-000000000001",
            IsPinned: true);

        const string proxyControlExe = @"C:\Apps\ProxyControl\ProxyControl.exe";
        const string singBoxExe = @"C:\Apps\ProxyControl\cores\sing-box.exe";

        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            ActiveCore = CoreEngineKind.SingBox,
            Profiles = new[] { domainProfile },
            Rules = new[]
            {
                new PolicyRule(
                    EssentialRuleConventions.ProxyControlRuleId,
                    RuleScopeKind.App,
                    proxyControlExe,
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Direct),
                    IsEnabled: false),
                new PolicyRule(
                    EssentialRuleConventions.SingBoxRuleId,
                    RuleScopeKind.App,
                    singBoxExe,
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Direct),
                    IsEnabled: false)
            }
        };

        FirewallPlanDto plan = FirewallPlanBuilder.Build(
            policy,
            new FirewallPlanBuildOptions
            {
                ActiveCoreExePath = singBoxExe,
                ProxyControlExePath = proxyControlExe,
                HostResolver = _ => Array.Empty<IPAddress>()
            });

        Assert.DoesNotContain(plan.Rules, r => r.RuleId == "auto-essential-proxycontrol");
        Assert.DoesNotContain(plan.Rules, r => r.RuleId == "auto-essential-active-core");
        Assert.DoesNotContain(plan.Rules, r =>
            r.Action == FirewallRuleAction.Allow
            && r.DestinationPattern == "*"
            && (string.Equals(r.AppPathOrId, proxyControlExe, StringComparison.OrdinalIgnoreCase)
                || string.Equals(r.AppPathOrId, singBoxExe, StringComparison.OrdinalIgnoreCase)));
        Assert.DoesNotContain(proxyControlExe, plan.DnsAllowedAppPaths, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain(singBoxExe, plan.DnsAllowedAppPaths, StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public void OldPolicyWithHierarchicalGroupsAndMultipleParents_LoadsCleanly_AndDoesNotConflictBlock()
    {
        ProxyProfile profile = CreateTestProfile();
        var legacyDoc = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            ListMode = PolicyListMode.WhiteList,
            DefaultProxyProfileId = profile.ProfileId,
            Profiles = new[] { profile },
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-app", RuleScopeKind.App, @"C:\Apps\app.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            Groups = new[]
            {
                new PolicyGroup("g1", "Group1", DefaultRoute: new RouteDecision(RouteAction.Block)),
                new PolicyGroup("g2", "Group2", ParentGroupId: "g1", DefaultRoute: new RouteDecision(RouteAction.Proxy, profile.ProfileId))
            },
            Apps = new[]
            {
                new AppPolicyEntry(@"C:\Apps\app.exe", "App", new[] { "g1", "g2" }, DefaultRoute: new RouteDecision(RouteAction.Direct))
            }
        };

        string json = JsonSerializer.Serialize(legacyDoc, PolicyStore.JsonOptions);
        PolicyDocument? reloaded = JsonSerializer.Deserialize<PolicyDocument>(json, PolicyStore.JsonOptions);
        Assert.NotNull(reloaded);

        var evaluator = new PolicyEvaluator(reloaded!);
        PolicyValidationResult validation = evaluator.Validate();
        Assert.DoesNotContain(validation.Conflicts, c => c.Code == "MultiplePoliticalParents");

        PolicyEvaluationResult res = evaluator.Evaluate(new ConnectionQuery(@"C:\Apps\app.exe", "example.com"));
        Assert.Equal(RouteAction.Direct, res.Action);
    }

    [Fact]
    public void RulesNextView_RemovesPolicyGroupTree_WhilePreservingConflictsAndSimulator()
    {
        string root = FindRepoRoot();
        string xaml = File.ReadAllText(Path.Combine(root, "ProxyControl", "Views", "RulesNextView.xaml"));
        var doc = XDocument.Parse(xaml);
        XNamespace wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";

        Assert.Empty(doc.Descendants(wpf + "TreeView"));
        Assert.Contains("Conflicts", xaml, StringComparison.Ordinal);
        Assert.Contains("Simulator", xaml, StringComparison.Ordinal);
    }

    [Fact]
    public async Task PolicyCoordinator_HasCoreOrTunnelDiff_TracksNonEssentialFirewallRules_InTunAndMixedModes()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-15c-tun-diff-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = $"pcn-fw-15c-{Guid.NewGuid():N}";
        using var fwServer = new NamedPipeIpcServer(pipeName, (req, _) =>
            Task.FromResult(IpcResponse.Ok(req.CorrelationId, JsonSerializer.Serialize(new FirewallApplyResultDto
            {
                Applied = true,
                DryRunMode = true
            }, IpcFraming.JsonOptions))));
        fwServer.Start();

        try
        {
            using var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient(pipeName, "test", "1.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: 19849);

            var initial = PolicyDocument.CreateEmpty() with
            {
                PolicyId = "pol-15c-tun",
                ProtectionMode = FirewallProtectionMode.Normal,
                GlobalTransportMode = TransportMode.TunOnly,
                GlobalDefaultRoute = new RouteDecision(RouteAction.Direct),
                ActiveCore = CoreEngineKind.SingBox
            };

            await coord.SaveDraftAsync(initial, "init", CancellationToken.None);
            var initApply = await coord.ApplyAndRestartAsync("init-apply", simulateFirewallFailure: false, CancellationToken.None);
            Assert.True(initApply.Success, initApply.ErrorMessage);

            // Adding a FireWall Direct rule in TunOnly mode must notify core/tunnel diff after ApplyFirewallOnly
            var withFwRule = initial with
            {
                Rules = new[]
                {
                    new PolicyRule(
                        "monitor-allow-tg",
                        RuleScopeKind.App,
                        @"C:\Apps\Telegram.exe",
                        DestinationMatchKind.Any,
                        "*",
                        new RouteDecision(RouteAction.Direct))
                }
            };

            await coord.SaveDraftAsync(withFwRule, "save-fw", CancellationToken.None);
            var fwOnlyRes = await coord.ApplyFirewallOnlyAsync("fw-only", simulateFirewallFailure: false, CancellationToken.None);
            Assert.True(fwOnlyRes.Success, fwOnlyRes.ErrorMessage);
            Assert.True(fwOnlyRes.State.HasPendingRestart);
        }
        finally
        {
            await fwServer.StopAsync();
            try
            {
                Directory.Delete(tempDir, recursive: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                System.Diagnostics.Debug.WriteLine($"Cleanup skipped for '{tempDir}': {ex.Message}");
            }
        }
    }

    [Fact]
    public async Task UnregisterFirewallServiceCoreAsync_WaitsForStopped_BeforeDeleteAndCleanup()
    {
        var calls = new List<string>();
        int stopPoll = 0;

        int exitCode = await DefaultLifecycleSystemOperations.UnregisterFirewallServiceCoreAsync(
            (fileName, args, _) =>
            {
                calls.Add($"{fileName} {args}");
                if (fileName == "sc.exe" && args.StartsWith("query ", StringComparison.OrdinalIgnoreCase))
                {
                    stopPoll++;
                }
                return Task.FromResult(0);
            },
            () => @"C:\Program Files\ProxyControl\ProxyControl.Firewall.Service.exe",
            _ => true,
            queryServiceState: _ => Task.FromResult(stopPoll++ == 0 ? "STOP_PENDING" : "STOPPED"),
            cancellationToken: CancellationToken.None);

        Assert.Equal(0, exitCode);
        int stopIdx = calls.FindIndex(c => c.StartsWith("sc.exe stop ", StringComparison.OrdinalIgnoreCase));
        int deleteIdx = calls.FindIndex(c => c.StartsWith("sc.exe delete ", StringComparison.OrdinalIgnoreCase));
        int cleanupIdx = calls.FindIndex(c => c.Contains("--cleanup-wfp", StringComparison.OrdinalIgnoreCase));
        Assert.True(stopIdx >= 0 && deleteIdx > stopIdx && cleanupIdx > deleteIdx);
        Assert.True(stopPoll >= 2);
    }

    [Fact]
    public void ManualConflictWinner_OverridesFirewallBlockRule_InEvaluatorSingBoxAndXray()
    {
        ProxyProfile profile = CreateTestProfile();
        const string telegramExe = @"C:\Apps\Telegram Desktop\Telegram.exe";

        var blockRule = new PolicyRule(
            "fw-block-tg",
            RuleScopeKind.App,
            telegramExe,
            DestinationMatchKind.Any,
            "*",
            new RouteDecision(RouteAction.Block),
            Origin: PolicyRuleOrigin.Firewall);
        var allowRule = new PolicyRule(
            "fw-allow-tg",
            RuleScopeKind.App,
            telegramExe,
            DestinationMatchKind.Any,
            "*",
            new RouteDecision(RouteAction.Direct),
            Origin: PolicyRuleOrigin.Firewall);

        string conflictKey = PolicyEvaluator.BuildConflictKey(
            RuleScopeKind.App,
            telegramExe.ToLowerInvariant(),
            new[] { blockRule.RuleId, allowRule.RuleId });

        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 2,
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = TransportMode.Mixed,
            ListMode = PolicyListMode.WhiteList,
            DefaultProxyProfileId = profile.ProfileId,
            Profiles = new[] { profile },
            Rules = new[] { blockRule, allowRule },
            ManualConflictWinners = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [conflictKey] = allowRule.RuleId
            }
        };

        var evaluator = new PolicyEvaluator(policy);
        PolicyEvaluationResult evalRes = evaluator.Evaluate(new ConnectionQuery(telegramExe, "api.telegram.org"));
        Assert.Equal(RouteAction.Direct, evalRes.Action);
        Assert.Equal(allowRule.RuleId, evalRes.Checkpoint1!.WinningRuleId);

        string sbJson = SingBoxConfigGenerator.GenerateTransportConfig(
            profile,
            new SingBoxRuntimeOptions(TransportMode: TransportMode.Mixed),
            policy);
        JsonArray sbRules = JsonNode.Parse(sbJson)!["route"]!["rules"]!.AsArray();
        Assert.DoesNotContain(sbRules, r =>
            r?["outbound"]?.GetValue<string>() == "block"
            && r["process_path"]?.AsArray().Any(p => (p?.GetValue<string>() ?? string.Empty).Contains("Telegram.exe", StringComparison.OrdinalIgnoreCase)) == true);

        string xrayJson = XrayConfigGenerator.GenerateTransportConfig(
            profile,
            new XrayRuntimeOptions(TransportMode: TransportMode.Mixed, LocalSocksPort: 10809, LocalHttpPort: 10810),
            policy);
        JsonArray xrayRules = JsonNode.Parse(xrayJson)!["routing"]!["rules"]!.AsArray();
        Assert.DoesNotContain(xrayRules, r =>
            r?["outboundTag"]?.GetValue<string>() == "block"
            && r["process"]?.AsArray().Any(p => (p?.GetValue<string>() ?? string.Empty).EndsWith("/telegram.exe", StringComparison.OrdinalIgnoreCase)) == true);
    }

    [Fact]
    public async Task CoordinatorFirewallMonitorRuleApplier_AllowAppProxy_ResolvesFallbackProfile_WhenDefaultProfileIdIsNull()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-15c-mon-fallback-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = $"pcn-fw-15c-fb-{Guid.NewGuid():N}";
        using var fwServer = new NamedPipeIpcServer(pipeName, (req, _) =>
            Task.FromResult(IpcResponse.Ok(req.CorrelationId, JsonSerializer.Serialize(new FirewallApplyResultDto
            {
                Applied = true,
                DryRunMode = true
            }, IpcFraming.JsonOptions))));
        fwServer.Start();

        try
        {
            using var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient(pipeName, "test", "1.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: 19851);
            coord.CoreExecutableOverrideForTest = @"C:\fake\sing-box.exe";
            coord.SkipCoreCliValidationForTest = true;
            coord.CoreStartHookForTest = (_, _) => Task.CompletedTask;

            ProxyProfile profile = CreateTestProfile("p1");
            var initial = PolicyDocument.CreateEmpty() with
            {
                PolicyId = "pol-15c-fb",
                ProtectionMode = FirewallProtectionMode.Normal,
                GlobalTransportMode = TransportMode.Mixed,
                GlobalDefaultRoute = new RouteDecision(RouteAction.Proxy, "p1"),
                DefaultProxyProfileId = null,
                Profiles = new[] { profile }
            };

            await coord.SaveDraftAsync(initial, "init", CancellationToken.None);
            await coord.ApplyAndRestartAsync("init-apply", simulateFirewallFailure: false, CancellationToken.None);

            PolicyDocument? savedDoc = null;
            var applier = new CoordinatorFirewallMonitorRuleApplier(coord, doc => savedDoc = doc);
            await applier.ApplyRuleAsync(new FirewallMonitorRuleRequest
            {
                ActionKind = OneClickRuleActionKind.AllowAppProxy,
                ProcessName = "Telegram.exe",
                ProcessPath = @"C:\Apps\Telegram.exe",
                DomainPattern = "*"
            }, CancellationToken.None);

            Assert.NotNull(savedDoc);
            PolicyRule addedFwRule = Assert.Single(savedDoc!.FirewallRules!, r => r.Origin == PolicyRuleOrigin.Firewall);
            PolicyRule addedProxyRule = Assert.Single(savedDoc!.ProxyRules!, r => r.Origin == PolicyRuleOrigin.Proxy);
            Assert.Equal("p1", addedProxyRule.Decision.ProfileId);

            FirewallPlanDto fwPlan = FirewallPlanBuilder.Build(savedDoc);
            FirewallRuleEntryDto? compiledRule = fwPlan.Rules.FirstOrDefault(r => r.RuleId == addedFwRule.RuleId);
            Assert.True(
                compiledRule != null,
                $"Expected compiledRule '{addedFwRule.RuleId}'. Transport={savedDoc.GlobalTransportMode}, Rules=[{string.Join(", ", fwPlan.Rules.Select(r => $"{r.RuleId}:{r.Action}"))}]");
            Assert.Equal(FirewallRuleAction.Allow, compiledRule!.Action);
        }
        finally
        {
            await fwServer.StopAsync();
            try
            {
                Directory.Delete(tempDir, recursive: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                System.Diagnostics.Debug.WriteLine($"Cleanup skipped for '{tempDir}': {ex.Message}");
            }
        }
    }

    [Fact]
    public async Task PolicyCoordinator_ImmediateV350_SetsPendingRestart_WhenFirewallApplyPlanFails()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-15c-imm-fail-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = $"pcn-fw-15c-imm-{Guid.NewGuid():N}";
        using var fwServer = new NamedPipeIpcServer(pipeName, (req, _) =>
            Task.FromResult(IpcResponse.Fail(req.CorrelationId, IpcErrorCode.InternalError, "Simulated WFP apply failure")));
        fwServer.Start();

        try
        {
            using var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient(pipeName, "test", "1.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: 19852);

            var doc = PolicyDocument.CreateEmpty() with
            {
                PolicyId = "pol-15c-imm",
                ProtectionMode = FirewallProtectionMode.Normal,
                GlobalTransportMode = TransportMode.ProxyOnly,
                RuleApplicationMode = RuleApplicationMode.ImmediateV350
            };

            PolicyStateEnvelopeDto state = await coord.SaveDraftAsync(doc, "save-imm", CancellationToken.None);
            Assert.Equal("PendingRestart", state.GenerationStatus);
            Assert.True(state.HasPendingRestart);
            Assert.Contains("Simulated WFP apply failure", state.LastError ?? string.Empty, StringComparison.Ordinal);
        }
        finally
        {
            await fwServer.StopAsync();
            try
            {
                Directory.Delete(tempDir, recursive: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                System.Diagnostics.Debug.WriteLine($"Cleanup skipped for '{tempDir}': {ex.Message}");
            }
        }
    }
}
