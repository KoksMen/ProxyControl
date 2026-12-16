using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using ProxyControl.Contracts;
using ProxyControl.Cores;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Migrations;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Policy;
using ProxyControl.Services;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

public sealed class UnifiedTrafficDirectionTests
{
    [Fact]
    public void WfpCompiler_NormalMode_AllowInbound_OnlyPermitsRecvAcceptLayers_AndBlockOutbound_OnlyBlocksConnectLayers()
    {
        var plan = new FirewallPlanDto
        {
            Generation = 1,
            PolicyId = "dir-test",
            ProtectionMode = FirewallMode.Normal,
            Rules = new List<FirewallRuleEntryDto>
            {
                new FirewallRuleEntryDto
                {
                    RuleId = "allow-in-app",
                    Action = FirewallRuleAction.Allow,
                    Direction = TrafficDirection.Inbound,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = @"C:\Apps\server.exe",
                    DestinationPattern = "*",
                    NetworkZone = FirewallNetworkZone.Any,
                    Reason = "Allow inbound server"
                },
                new FirewallRuleEntryDto
                {
                    RuleId = "block-out-app",
                    Action = FirewallRuleAction.Block,
                    Direction = TrafficDirection.Outbound,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = @"C:\Apps\hybrid.exe",
                    DestinationPattern = "*",
                    NetworkZone = FirewallNetworkZone.Any,
                    Reason = "Block outbound only"
                },
                new FirewallRuleEntryDto
                {
                    RuleId = "allow-both-app",
                    Action = FirewallRuleAction.Allow,
                    Direction = TrafficDirection.Both,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = @"C:\Apps\hybrid.exe",
                    DestinationPattern = "*",
                    NetworkZone = FirewallNetworkZone.Any,
                    Reason = "Allow both baseline"
                }
            }
        };

        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);

        // Allow + Inbound: permits ONLY AleAuthRecvAcceptV4/V6 (never AleAuthConnectV4/V6)
        var serverFilters = compiled.Filters
            .Where(f => string.Equals(f.AppPath, @"C:\Apps\server.exe", StringComparison.OrdinalIgnoreCase))
            .ToList();
        Assert.Equal(2, serverFilters.Count);
        Assert.All(serverFilters, f => Assert.Equal(FirewallRuleAction.Allow, f.Action));
        Assert.Contains(serverFilters, f => f.Layer == WfpLayerKind.AleAuthRecvAcceptV4);
        Assert.Contains(serverFilters, f => f.Layer == WfpLayerKind.AleAuthRecvAcceptV6);
        Assert.DoesNotContain(serverFilters, f => f.Layer is WfpLayerKind.AleAuthConnectV4 or WfpLayerKind.AleAuthConnectV6);

        // Block + Outbound + Allow + Both on hybrid.exe:
        // Allow + Both emits 4 filters (Connect V4/V6 + RecvAccept V4/V6) at WeightAllowRule
        // Block + Outbound emits ONLY 2 filters (Connect V4/V6) at WeightBlockRule (> WeightAllowRule)
        var hybridBlocks = compiled.Filters
            .Where(f => string.Equals(f.AppPath, @"C:\Apps\hybrid.exe", StringComparison.OrdinalIgnoreCase)
                && f.Action == FirewallRuleAction.Block)
            .ToList();
        Assert.Equal(2, hybridBlocks.Count);
        Assert.Contains(hybridBlocks, f => f.Layer == WfpLayerKind.AleAuthConnectV4 && f.Weight == WfpFilterPlanCompiler.WeightBlockRule);
        Assert.Contains(hybridBlocks, f => f.Layer == WfpLayerKind.AleAuthConnectV6 && f.Weight == WfpFilterPlanCompiler.WeightBlockRule);
        Assert.DoesNotContain(hybridBlocks, f => f.Layer is WfpLayerKind.AleAuthRecvAcceptV4 or WfpLayerKind.AleAuthRecvAcceptV6);

        var hybridAllows = compiled.Filters
            .Where(f => string.Equals(f.AppPath, @"C:\Apps\hybrid.exe", StringComparison.OrdinalIgnoreCase)
                && f.Action == FirewallRuleAction.Allow)
            .ToList();
        Assert.Equal(4, hybridAllows.Count);
        Assert.Contains(hybridAllows, f => f.Layer == WfpLayerKind.AleAuthRecvAcceptV4);
        Assert.Contains(hybridAllows, f => f.Layer == WfpLayerKind.AleAuthRecvAcceptV6);
    }

    [Fact]
    public void WfpCompiler_BlockOverlays_RespectOutboundInboundAndBoth_IncludingIPv6()
    {
        var overlays = new List<FirewallRuleEntryDto>
        {
            new FirewallRuleEntryDto
            {
                RuleId = "ov-out",
                Action = FirewallRuleAction.Block,
                Direction = TrafficDirection.Outbound,
                ScopeKind = FirewallRuleScopeKind.App,
                AppPathOrId = @"C:\Apps\a.exe",
                DestinationPattern = "2001:db8::1",
                IsBlockOverlay = true
            },
            new FirewallRuleEntryDto
            {
                RuleId = "ov-in",
                Action = FirewallRuleAction.Block,
                Direction = TrafficDirection.Inbound,
                ScopeKind = FirewallRuleScopeKind.App,
                AppPathOrId = @"C:\Apps\b.exe",
                DestinationPattern = "2001:db8::2",
                IsBlockOverlay = true
            },
            new FirewallRuleEntryDto
            {
                RuleId = "ov-both",
                Action = FirewallRuleAction.Block,
                Direction = TrafficDirection.Both,
                ScopeKind = FirewallRuleScopeKind.Global,
                DestinationPattern = "198.51.100.1",
                IsBlockOverlay = true
            }
        };

        WfpCompiledPlan compiled = WfpFilterPlanCompiler.CompileOverlaysOnly(overlays, fileExists: _ => true);

        var outFilter = Assert.Single(compiled.Filters, f => f.Name.Contains("ov-out", StringComparison.Ordinal));
        Assert.Equal(WfpLayerKind.BlockOverlayV6, outFilter.Layer);
        Assert.Equal(FirewallRuleAction.Block, outFilter.Action);
        Assert.Equal(WfpFilterPlanCompiler.WeightBlockOverlay, outFilter.Weight);

        var inFilter = Assert.Single(compiled.Filters, f => f.Name.Contains("ov-in", StringComparison.Ordinal));
        Assert.Equal(WfpLayerKind.BlockOverlayInboundV6, inFilter.Layer);
        Assert.Equal(FirewallRuleAction.Block, inFilter.Action);
        Assert.Equal(WfpFilterPlanCompiler.WeightBlockOverlay, inFilter.Weight);

        var bothFilters = compiled.Filters.Where(f => f.Name.Contains("ov-both", StringComparison.Ordinal)).ToList();
        Assert.Equal(2, bothFilters.Count);
        Assert.Contains(bothFilters, f => f.Layer == WfpLayerKind.BlockOverlayV4);
        Assert.Contains(bothFilters, f => f.Layer == WfpLayerKind.BlockOverlayInboundV4);
    }

    [Fact]
    public void PolicyEvaluator_DirectionFiltering_AllowsInboundWithoutOutbound_BlocksOutboundWithoutInbound_AndAvoidsFalseConflict()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            ListMode = PolicyListMode.WhiteList,
            FirewallRules = new[]
            {
                new PolicyRule(
                    "allow-in",
                    RuleScopeKind.App,
                    @"C:\Apps\server.exe",
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Direct),
                    Direction: TrafficDirection.Inbound,
                    Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule(
                    "allow-both",
                    RuleScopeKind.App,
                    @"C:\Apps\hybrid.exe",
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Direct),
                    Direction: TrafficDirection.Both,
                    Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule(
                    "block-out",
                    RuleScopeKind.App,
                    @"C:\Apps\hybrid.exe",
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Block),
                    Direction: TrafficDirection.Outbound,
                    Origin: PolicyRuleOrigin.Firewall)
            }
        };

        var evaluator = new PolicyEvaluator(policy);
        PolicyValidationResult validation = evaluator.Validate();
        Assert.False(validation.HasConflicts);

        // server.exe: Allow + Inbound -> Inbound allowed, Outbound blocked by DefaultDeny
        PolicyEvaluationResult serverIn = evaluator.Evaluate(new ConnectionQuery(@"C:\Apps\server.exe", "198.51.100.10", NetworkZone.Internet, Direction: TrafficDirection.Inbound));
        Assert.Equal(RouteAction.Direct, serverIn.Action);

        PolicyEvaluationResult serverOut = evaluator.Evaluate(new ConnectionQuery(@"C:\Apps\server.exe", "198.51.100.10", NetworkZone.Internet, Direction: TrafficDirection.Outbound));
        Assert.Equal(RouteAction.Block, serverOut.Action);
        Assert.Equal("DefaultDeny", serverOut.ReasonCode);

        // hybrid.exe: Allow + Both + Block + Outbound -> Outbound blocked, Inbound allowed
        PolicyEvaluationResult hybridOut = evaluator.Evaluate(new ConnectionQuery(@"C:\Apps\hybrid.exe", "198.51.100.10", NetworkZone.Internet, Direction: TrafficDirection.Outbound));
        Assert.Equal(RouteAction.Block, hybridOut.Action);

        PolicyEvaluationResult hybridIn = evaluator.Evaluate(new ConnectionQuery(@"C:\Apps\hybrid.exe", "198.51.100.10", NetworkZone.Internet, Direction: TrafficDirection.Inbound));
        Assert.Equal(RouteAction.Direct, hybridIn.Action);
    }

    [Fact]
    public async Task PolicyCoordinator_PendingRestart_ImmediateBlockOverlay_PreservesDirection_AndCompileFirewallPlanPropagatesAllDirections()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12b-coord-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var store = new PolicyStore(tempDir);
            var gen1 = PolicyDocument.CreateEmpty() with
            {
                Generation = 1,
                ProtectionMode = FirewallProtectionMode.Normal,
                ListMode = PolicyListMode.WhiteList,
                Groups = new[] { new PolicyGroup("grp-srv", "Servers") },
                Apps = new[] { new AppPolicyEntry(@"C:\Apps\srv.exe", "srv.exe", new[] { "grp-srv" }) },
                FirewallRules = new[]
                {
                    new PolicyRule("r-allow-both", RuleScopeKind.App, @"C:\Apps\srv.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Direction: TrafficDirection.Both, Origin: PolicyRuleOrigin.Firewall),
                    new PolicyRule("r-app-in", RuleScopeKind.App, @"C:\Apps\srv.exe", DestinationMatchKind.ExactIp, "198.51.100.5", new RouteDecision(RouteAction.Direct), Direction: TrafficDirection.Inbound, Origin: PolicyRuleOrigin.Firewall)
                },
                Rules = new[]
                {
                    new PolicyRule("r-allow-both", RuleScopeKind.App, @"C:\Apps\srv.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Direction: TrafficDirection.Both, Origin: PolicyRuleOrigin.Firewall),
                    new PolicyRule("r-app-in", RuleScopeKind.App, @"C:\Apps\srv.exe", DestinationMatchKind.ExactIp, "198.51.100.5", new RouteDecision(RouteAction.Direct), Direction: TrafficDirection.Inbound, Origin: PolicyRuleOrigin.Firewall)
                }
            };
            store.SaveEffective(gen1);

            using var coord = new PolicyCoordinator(
                store,
                new NamedPipeIpcClient($"pcn-unused-{Guid.NewGuid():N}", "Test", "4.0.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
            await coord.InitializeAsync();

            // Stage a Block + Outbound rule in PendingRestart mode -> creates immediate Outbound-only BlockOverlay
            var blockOutRule = new PolicyRule(
                "r-block-out",
                RuleScopeKind.App,
                @"C:\Apps\srv.exe",
                DestinationMatchKind.Any,
                "*",
                new RouteDecision(RouteAction.Block),
                Direction: TrafficDirection.Outbound,
                Origin: PolicyRuleOrigin.Firewall);
            var proposed = gen1 with
            {
                FirewallRules = gen1.FirewallRules.Append(blockOutRule).ToList(),
                Rules = gen1.Rules.Append(blockOutRule).ToList()
            };

            PolicyStateEnvelopeDto draftState = await coord.SaveDraftAsync(proposed, "corr-12b", CancellationToken.None);
            Assert.Equal(1, draftState.ActiveBlockOverlayCount);

            CoordinatorSimulationResultDto outEval = coord.EvaluateConnection(new PolicySimulateRequestDto
            {
                AppId = @"C:\Apps\srv.exe",
                Destination = "198.51.100.20",
                Zone = "Internet",
                Direction = "Outbound"
            });
            Assert.Equal("Block", outEval.Action);
            Assert.True(outEval.AppliedFromBlockOverlay);

            CoordinatorSimulationResultDto inEval = coord.EvaluateConnection(new PolicySimulateRequestDto
            {
                AppId = @"C:\Apps\srv.exe",
                Destination = "198.51.100.20",
                Zone = "Internet",
                Direction = "Inbound"
            });
            Assert.Equal("Direct", inEval.Action);
            Assert.False(inEval.AppliedFromBlockOverlay);

            PolicyDocument activeDoc = JsonSerializer.Deserialize<PolicyDocument>(draftState.ActivePolicyJson, PolicyStore.JsonOptions)!;
            FirewallPlanDto plan = PolicyCoordinator.CompileFirewallPlan(activeDoc, simulateFailure: false, activeCoreExePath: @"C:\Cores\sing-box.exe");
            FirewallRuleEntryDto overlayDto = Assert.Single(plan.BlockOverlayRules);
            Assert.Equal(TrafficDirection.Outbound, overlayDto.Direction);

            FirewallRuleEntryDto appIn = Assert.Single(plan.Rules, r => r.RuleId == "r-app-in");
            Assert.Equal(TrafficDirection.Inbound, appIn.Direction);

            WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);
            Assert.Contains(compiled.Filters, f => f.IsOverlay && f.Layer == WfpLayerKind.BlockOverlayV4 && string.Equals(f.AppPath, @"C:\Apps\srv.exe", StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(compiled.Filters, f => f.IsOverlay && f.Layer == WfpLayerKind.BlockOverlayInboundV4);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void CoreConfigGenerators_SkipInboundOnlyRules_AndKeepOutboundAndBothRules()
    {
        var profile = new ProxyProfile("p1", "TestVless", ProfileProtocol.VLess, "203.0.113.10", 443, Password: "11111111-1111-1111-1111-111111111111", Encryption: "none");
        var policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = TransportMode.Mixed,
            Profiles = new[] { profile },
            FirewallRules = new[]
            {
                new PolicyRule("fw-app", RuleScopeKind.App, "app.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("r-in", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "inbound-only.example", new RouteDecision(RouteAction.Direct), Direction: TrafficDirection.Inbound, Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r-out", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "outbound-only.example", new RouteDecision(RouteAction.Direct), Direction: TrafficDirection.Outbound, Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r-both", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "both.example", new RouteDecision(RouteAction.Proxy, "p1"), Direction: TrafficDirection.Both, Origin: PolicyRuleOrigin.Proxy)
            },
            BlockOverlays = new[]
            {
                new BlockOverlayEntry("ov-in", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "inbound-overlay.example", DateTimeOffset.UtcNow, Direction: TrafficDirection.Inbound),
                new BlockOverlayEntry("ov-out", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "outbound-overlay.example", DateTimeOffset.UtcNow, Direction: TrafficDirection.Outbound)
            }
        };

        string sbJson = SingBoxConfigGenerator.GenerateTransportConfig(profile, new SingBoxRuntimeOptions(TransportMode: TransportMode.Mixed), policy);
        JsonArray sbRules = JsonNode.Parse(sbJson)!["route"]!["rules"]!.AsArray();
        Assert.DoesNotContain(sbRules, r => r?["domain"]?.AsArray().Any(d => d?.GetValue<string>() is "inbound-only.example" or "inbound-overlay.example") == true);
        Assert.Contains(sbRules, r => r?["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "outbound-only.example") == true);
        Assert.Contains(sbRules, r => r?["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "both.example") == true);
        Assert.Contains(sbRules, r => r?["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "outbound-overlay.example") == true);

        string xrayJson = XrayConfigGenerator.GenerateTransportConfig(profile, new XrayRuntimeOptions(TransportMode: TransportMode.Mixed), policy);
        JsonArray xrayRules = JsonNode.Parse(xrayJson)!["routing"]!["rules"]!.AsArray();
        Assert.DoesNotContain(xrayRules, r => r?["domain"]?.AsArray().Any(d => d?.GetValue<string>() is "full:inbound-only.example" or "full:inbound-overlay.example") == true);
        Assert.Contains(xrayRules, r => r?["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "full:outbound-only.example") == true);
        Assert.Contains(xrayRules, r => r?["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "full:both.example") == true);
        Assert.Contains(xrayRules, r => r?["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "full:outbound-overlay.example") == true);
    }

    [Fact]
    public void Migration_And_LegacyPolicyStoreJson_DefaultRuleAndOverlayDirectionToBoth()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), $"pcn-12b-mig-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        try
        {
            string sourcePath = Path.Combine(tempRoot, "settings.json");
            string backupDir = Path.Combine(tempRoot, "backups");
            string targetPolicyPath = Path.Combine(tempRoot, "policy.v1.json");

            string legacyJson = """
                {
                  "CurrentMode": 0,
                  "BlackListSelectedProxyId": "p1",
                  "Proxies": [
                    { "Id": "p1", "Name": "Main", "Type": 2, "IpAddress": "127.0.0.1", "Port": 1080, "IsEnabled": true }
                  ],
                  "BlackListRules": [
                    { "Id": "r-direct", "IsEnabled": true, "Action": 1, "TargetApps": ["chrome.exe"], "TargetHosts": ["corp.local"] },
                    { "Id": "r-proxy", "IsEnabled": true, "Action": 0, "ProxyId": "p1", "TargetApps": ["chrome.exe"], "TargetHosts": ["example.com"] },
                    { "Id": "r-block", "IsEnabled": true, "Action": 2, "TargetApps": ["*"], "TargetHosts": ["ads.test"] }
                  ]
                }
                """;
            File.WriteAllText(sourcePath, legacyJson);

            MigrationDryRunReport report = ProxyControlMigrator.DryRun(sourcePath, backupDir);
            var allProposed = report.ProposedPolicy.FirewallRules!.Concat(report.ProposedPolicy.ProxyRules!).ToList();
            Assert.Equal(3, allProposed.Count);
            Assert.All(allProposed, r => Assert.Equal(TrafficDirection.Both, r.Direction));

            PolicyDocument committed = ProxyControlMigrator.CommitPolicyAtomically(report, targetPolicyPath);
            Assert.All(committed.FirewallRules!.Concat(committed.ProxyRules!), r => Assert.Equal(TrafficDirection.Both, r.Direction));

            // Also verify pre-12b policy.effective.json (without "Direction" field) deserializes as Both
            string storeDir = Path.Combine(tempRoot, "store");
            Directory.CreateDirectory(storeDir);
            string pre12bPolicyJson = """
                {
                  "SchemaVersion": 1,
                  "Generation": 2,
                  "PolicyId": "legacy-pol",
                  "ProtectionMode": "Normal",
                  "GlobalTransportMode": "ProxyOnly",
                  "Profiles": [],
                  "Groups": [],
                  "Apps": [],
                  "Rules": [
                    {
                      "RuleId": "old-rule-1",
                      "ScopeKind": "App",
                      "ScopeId": "C:\\Apps\\app.exe",
                      "MatchKind": "Any",
                      "DestinationPattern": "*",
                      "Decision": { "Action": "Direct", "LanOnly": false },
                      "IsEnabled": true
                    }
                  ],
                  "BlockOverlays": [
                    {
                      "OverlayId": "ov-old",
                      "ScopeKind": "Global",
                      "ScopeId": null,
                      "MatchKind": "ExactIp",
                      "DestinationPattern": "198.51.100.99",
                      "AppliedAtUtc": "2026-01-01T00:00:00+00:00",
                      "Reason": "ImmediateBlockOverlay"
                    }
                  ]
                }
                """;
            File.WriteAllText(Path.Combine(storeDir, "policy.effective.json"), pre12bPolicyJson);
            var store = new PolicyStore(storeDir);
            var loaded = store.LoadEffective();
            Assert.False(loaded.IsDegraded);
            PolicyRule loadedRule = Assert.Single(loaded.Policy.ProxyRules!);
            Assert.Equal(TrafficDirection.Both, loadedRule.Direction);
            BlockOverlayEntry loadedOverlay = Assert.Single(loaded.Policy.BlockOverlays);
            Assert.Equal(TrafficDirection.Both, loadedOverlay.Direction);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                foreach (string f in Directory.GetFiles(tempRoot, "*", SearchOption.AllDirectories))
                {
                    File.SetAttributes(f, FileAttributes.Normal);
                }
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    private sealed class FakeLifecycleOps : ILifecycleSystemOperations
    {
        public bool IsAdministrator => true;
        public void DisableSafetyNet() { }
        public void RestoreSystemProxy() { }
        public void RestoreSystemDnsIfManagedByProxyControl() { }
        public void FlushSystemDnsCache() { }
        public void StopOrphanedManagedProcesses() { }
        public Task CleanupFirewallServiceAndWfpAsync() => Task.CompletedTask;
        public Task RemoveTunAdaptersAsync() => Task.CompletedTask;
        public bool RestoreHostsBaselineFallback() => true;
        public Task<ExitWfpPromptResult> ShowWfpExitPromptAsync(CancellationToken cancellationToken = default) => Task.FromResult(new ExitWfpPromptResult(ExitWfpChoice.DisableWfpAndExit));
        public Task<bool> ShowWfpCleanupFailurePromptAsync(string sanitizedError, CancellationToken cancellationToken = default) => Task.FromResult(false);
        public void ShutdownApplication() { }
        public bool RestartAsAdmin() => true;
        public Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default) => Task.FromResult("Running");
    }

    [Fact]
    public void BuildPolicyDocumentFromUi_PreservesDirectionForProxyDirectBlockAndSavedFirewallRules()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12b-uisync-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            using var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient($"pcn-unused-{Guid.NewGuid():N}", "Test", "4.0.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                var config = new AppConfig
                {
                    CurrentMode = RuleMode.BlackList,
                    BlackListRules = new List<TrafficRule>
                    {
                        new TrafficRule
                        {
                            Id = "r-direct-in",
                            IsEnabled = true,
                            Action = RuleAction.Direct,
                            BlockDirection = BlockDirection.Inbound,
                            TargetApps = new List<string> { @"C:\Apps\srv.exe" },
                            TargetHosts = new List<string> { "*" }
                        },
                        new TrafficRule
                        {
                            Id = "r-proxy-out",
                            IsEnabled = true,
                            Action = RuleAction.Proxy,
                            BlockDirection = BlockDirection.Outbound,
                            TargetApps = new List<string> { @"C:\Apps\cli.exe" },
                            TargetHosts = new List<string> { "example.com" }
                        },
                        new TrafficRule
                        {
                            Id = "r-block-out",
                            IsEnabled = true,
                            Action = RuleAction.Block,
                            BlockDirection = BlockDirection.Outbound,
                            TargetApps = new List<string> { @"C:\Apps\blk.exe" },
                            TargetHosts = new List<string> { "*" }
                        }
                    },
                    FirewallRules = new List<SavedFirewallRule>
                    {
                        new SavedFirewallRule
                        {
                            RuleId = "fw-in-allow",
                            ScopeKind = "App",
                            ScopeId = @"C:\Apps\fw.exe",
                            MatchKind = "Any",
                            DestinationPattern = "*",
                            Action = "Direct",
                            Direction = "Inbound",
                            IsEnabled = true
                        }
                    }
                };

                PolicyDocument rebuilt = vm.BuildPolicyDocumentFromUi(PolicyDocument.CreateEmpty(), config, new List<ProxyItem>());

                Assert.Equal(TrafficDirection.Inbound, Assert.Single(rebuilt.ProxyRules!, r => r.RuleId == "ui-BlackList-r-direct-in").Direction);
                Assert.Equal(TrafficDirection.Outbound, Assert.Single(rebuilt.ProxyRules!, r => r.RuleId == "ui-BlackList-r-proxy-out").Direction);
                Assert.Equal(TrafficDirection.Outbound, Assert.Single(rebuilt.ProxyRules!, r => r.RuleId == "ui-BlackList-r-block-out").Direction);
                Assert.Equal(TrafficDirection.Inbound, Assert.Single(rebuilt.FirewallRules!, r => r.RuleId == "fw-in-allow").Direction);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task FirewallModal_And_ActiveRules_ManageDirectionForBothAllowAndBlock_AndCompileWfp()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12b-modal-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = $"pcn-fw-12b-{Guid.NewGuid():N}";
        using var fwServer = new NamedPipeIpcServer(
            pipeName,
            (req, _) => Task.FromResult(IpcResponse.Ok(req.CorrelationId, JsonSerializer.Serialize(new FirewallApplyResultDto
            {
                Applied = true,
                DryRunMode = true
            }, IpcFraming.JsonOptions))));
        fwServer.Start();
        try
        {
            using var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient(pipeName, "Test", "4.0.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
            await coord.InitializeAsync();
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                // 1. Create Allow + Inbound rule via modal
                vm.OpenRuleModalCommand.Execute(null);
                vm.ModalSaveAsFirewallOnly = true;
                vm.ModalProcessName = @"C:\Apps\inbound-allow.exe";
                vm.ModalHost = "*";
                vm.ModalFirewallAction = "Allow";
                vm.ModalBlockDirection = BlockDirection.Inbound;
                await vm.SaveRuleFromModalAsync();

                // 2. Create Block + Outbound rule via modal
                vm.OpenRuleModalCommand.Execute(null);
                vm.ModalSaveAsFirewallOnly = true;
                vm.ModalProcessName = @"C:\Apps\outbound-block.exe";
                vm.ModalHost = "*";
                vm.ModalFirewallAction = "Block";
                vm.ModalBlockDirection = BlockDirection.Outbound;
                await vm.SaveRuleFromModalAsync();

                await vm.FirewallMonitorVm.LoadActiveRulesAsync();
                ActiveRuleItem allowItem = Assert.Single(vm.FirewallMonitorVm.ActiveRules, r => r.Scope == @"C:\Apps\inbound-allow.exe");
                ActiveRuleItem blockItem = Assert.Single(vm.FirewallMonitorVm.ActiveRules, r => r.Scope == @"C:\Apps\outbound-block.exe");
                Assert.Equal("Inbound", allowItem.Direction);
                Assert.Equal("Outbound", blockItem.Direction);

                // Reopen Allow + Inbound in modal -> ModalBlockDirection must be Inbound
                vm.FirewallMonitorVm.EditRuleCommand.Execute(allowItem);
                Assert.Equal(BlockDirection.Inbound, vm.ModalBlockDirection);
                Assert.Equal("Allow", vm.ModalFirewallAction);
                vm.IsModalVisible = false;

                // Update direction directly from ActiveRules list on the Allow rule -> Outbound
                await vm.FirewallMonitorVm.UpdateRuleDirectionAsync(allowItem, "Outbound");
                await vm.FirewallMonitorVm.LoadActiveRulesAsync();
                ActiveRuleItem updatedAllow = Assert.Single(vm.FirewallMonitorVm.ActiveRules, r => r.RuleId == allowItem.RuleId);
                Assert.Equal("Outbound", updatedAllow.Direction);

                // Verify persistence in settings.json SavedFirewallRule
                Assert.True(vm.SaveSettingsCore());
                SavedFirewallRule persisted = Assert.Single(settingsSvc.Load().Config.FirewallRules, r => r.RuleId == allowItem.RuleId);
                Assert.Equal("Outbound", persisted.Direction);

                // Verify WFP compilation of active policy
                var state = await ((INetworkCoordinator)coord).GetPolicyStateAsync();
                PolicyDocument activeDoc = JsonSerializer.Deserialize<PolicyDocument>(state.ActivePolicyJson!, PolicyStore.JsonOptions)!;
                FirewallPlanDto plan = PolicyCoordinator.CompileFirewallPlan(activeDoc, simulateFailure: false, activeCoreExePath: @"C:\Cores\sing-box.exe");
                WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);

                var outBlockFilters = compiled.Filters
                    .Where(f => string.Equals(f.AppPath, @"C:\Apps\outbound-block.exe", StringComparison.OrdinalIgnoreCase))
                    .ToList();
                Assert.Equal(2, outBlockFilters.Count);
                Assert.All(outBlockFilters, f => Assert.Equal(FirewallRuleAction.Block, f.Action));
                Assert.Contains(outBlockFilters, f => f.Layer == WfpLayerKind.AleAuthConnectV4);
                Assert.Contains(outBlockFilters, f => f.Layer == WfpLayerKind.AleAuthConnectV6);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            await fwServer.StopAsync();
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void PolicyEvaluator_CrossDirectionBlockAndDirect_FollowsWfpBlockPrecedence_AndAllowOutgoingDeniesInbound()
    {
        PolicyDocument doc = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.AllowOutgoing,
            Apps = new[] { new AppPolicyEntry(@"C:\Apps\dual.exe", "dual.exe", Array.Empty<string>()) },
            Rules = new[]
            {
                new PolicyRule("r-block-both", RuleScopeKind.App, @"C:\Apps\dual.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Block), Direction: TrafficDirection.Both),
                new PolicyRule("r-allow-out", RuleScopeKind.App, @"C:\Apps\dual.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Direction: TrafficDirection.Outbound)
            }
        };

        var evaluator = new PolicyEvaluator(doc);

        PolicyEvaluationResult dualOut = evaluator.Evaluate(new ConnectionQuery(@"C:\Apps\dual.exe", "example.com", NetworkZone.Internet, Direction: TrafficDirection.Outbound));
        PolicyEvaluationResult dualIn = evaluator.Evaluate(new ConnectionQuery(@"C:\Apps\dual.exe", "example.com", NetworkZone.Internet, Direction: TrafficDirection.Inbound));
        Assert.Equal(RouteAction.Block, dualOut.Action);
        Assert.Equal("r-block-both", dualOut.WinningRuleId);
        Assert.NotEqual(PriorityLevel.ConflictBlock, dualOut.WinningLevel);
        Assert.Equal(RouteAction.Block, dualIn.Action);

        // AllowOutgoing permits unmatched outbound, denies unmatched inbound (matching WFP DefaultDenyInbound)
        PolicyEvaluationResult unmatchedOut = evaluator.Evaluate(new ConnectionQuery(@"C:\Apps\other.exe", "example.com", NetworkZone.Internet, Direction: TrafficDirection.Outbound));
        PolicyEvaluationResult unmatchedIn = evaluator.Evaluate(new ConnectionQuery(@"C:\Apps\other.exe", "example.com", NetworkZone.Internet, Direction: TrafficDirection.Inbound));
        Assert.Equal(RouteAction.Direct, unmatchedOut.Action);
        Assert.Equal(RouteAction.Block, unmatchedIn.Action);
    }

    [Fact]
    public async Task PolicyCoordinator_EvaluateDomainAction_IgnoresGlobalInboundOnlyBlockRuleAndOverlay()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12b-dnsdir-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var doc = PolicyDocument.CreateEmpty() with
            {
                Generation = 1,
                Rules = new[]
                {
                    new PolicyRule("g-in", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "inbound-only.test", new RouteDecision(RouteAction.Block), Direction: TrafficDirection.Inbound),
                    new PolicyRule("g-out", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "outbound-blocked.test", new RouteDecision(RouteAction.Block), Direction: TrafficDirection.Outbound)
                },
                BlockOverlays = new[]
                {
                    new BlockOverlayEntry("ov-in", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "overlay-in.test", DateTimeOffset.UtcNow, Direction: TrafficDirection.Inbound),
                    new BlockOverlayEntry("ov-both", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "overlay-both.test", DateTimeOffset.UtcNow, Direction: TrafficDirection.Both)
                }
            };
            var store = new PolicyStore(tempDir);
            store.SaveEffective(doc);

            using var coord = new PolicyCoordinator(
                store,
                new NamedPipeIpcClient($"pcn-unused-{Guid.NewGuid():N}", "Test", "4.0.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
            await coord.InitializeAsync();

            Assert.Equal(RouteAction.Direct, coord.EvaluateDomainAction("inbound-only.test"));
            Assert.Equal(RouteAction.Direct, coord.EvaluateDomainAction("overlay-in.test"));
            Assert.Equal(RouteAction.Block, coord.EvaluateDomainAction("outbound-blocked.test"));
            Assert.Equal(RouteAction.Block, coord.EvaluateDomainAction("overlay-both.test"));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task SyncFirewallRulesToConfig_PreservesDirectionForMultiTargetUiRule()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12b-multidir-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            using var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient($"pcn-unused-{Guid.NewGuid():N}", "Test", "4.0.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
            await coord.InitializeAsync();

            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var multiRule = new TrafficRule
            {
                Id = "multi-rule-1",
                IsEnabled = true,
                Action = RuleAction.Direct,
                BlockDirection = BlockDirection.Both,
                TargetApps = new List<string> { @"C:\Apps\multi.exe" },
                TargetHosts = new List<string> { "alpha.example", "beta.example" }
            };
            settingsSvc.Save(new AppSettings
            {
                Config = new AppConfig
                {
                    CurrentMode = RuleMode.BlackList,
                    BlackListRules = new List<TrafficRule> { multiRule }
                }
            });

            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                var config = settingsSvc.Load().Config;
                PolicyDocument doc = vm.BuildPolicyDocumentFromUi(PolicyDocument.CreateEmpty(), config, new List<ProxyItem>());
                await ((INetworkCoordinator)coord).SaveDraftAsync(new PolicySaveRequestDto
                {
                    PolicyJson = JsonSerializer.Serialize(doc, PolicyStore.JsonOptions)
                });
                await vm.FirewallMonitorVm.LoadActiveRulesAsync();
                Assert.DoesNotContain(vm.FirewallMonitorVm.ActiveRules, r =>
                    r.RuleId.StartsWith("ui-BlackList-multi-rule-1-", StringComparison.OrdinalIgnoreCase));

                PolicyRule multiPolicyRule = doc.ProxyRules!.First(r =>
                    r.RuleId.StartsWith("ui-BlackList-multi-rule-1-", StringComparison.OrdinalIgnoreCase));
                var multiItem = new ActiveRuleItem
                {
                    RuleId = multiPolicyRule.RuleId,
                    Scope = multiPolicyRule.ScopeId ?? "Global",
                    Pattern = multiPolicyRule.DestinationPattern,
                    Action = "Proxy",
                    Direction = "Both",
                    Origin = PolicyRuleOrigin.Proxy
                };
                await vm.FirewallMonitorVm.UpdateRuleDirectionAsync(multiItem, "Inbound");

                Assert.True(vm.SaveSettingsCore());
                TrafficRule persistedRule = Assert.Single(settingsSvc.Load().Config.BlackListRules, r => r.Id == "multi-rule-1");
                Assert.Equal(BlockDirection.Both, persistedRule.BlockDirection);

                PolicyDocument rebuilt = vm.BuildPolicyDocumentFromUi(PolicyDocument.CreateEmpty(), settingsSvc.Load().Config, new List<ProxyItem>());
                Assert.Contains(rebuilt.ProxyRules!, r => string.Equals(r.RuleId, multiItem.RuleId, StringComparison.OrdinalIgnoreCase) && r.Direction == TrafficDirection.Inbound);
                Assert.Contains(rebuilt.ProxyRules!, r => r.RuleId.StartsWith("ui-BlackList-multi-rule-1-", StringComparison.OrdinalIgnoreCase) && !string.Equals(r.RuleId, multiItem.RuleId, StringComparison.OrdinalIgnoreCase) && r.Direction == TrafficDirection.Both);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    private sealed class FailingDirectionApplier : IFirewallMonitorRuleApplier
    {
        public string PersistedDirection { get; set; } = "Outbound";
        public Task ApplyRuleAsync(FirewallMonitorRuleRequest request, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task<IReadOnlyList<ActiveRuleItem>> GetActiveRulesAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<ActiveRuleItem>>(new[]
            {
                new ActiveRuleItem { RuleId = "fw-1", Scope = @"C:\Apps\app.exe", Pattern = "*", Action = "Direct", Direction = PersistedDirection, IsEnabled = true }
            });
        public Task UpdateRuleDirectionAsync(string ruleId, string direction, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("WFP apply failed");
    }

    [Fact]
    public async Task FirewallMonitorViewModel_UpdateRuleDirectionFailure_SetsErrorAndRevertsActiveRules()
    {
        var applier = new FailingDirectionApplier { PersistedDirection = "Outbound" };
        var monitorVm = new FirewallMonitorViewModel(applier);
        await monitorVm.LoadActiveRulesAsync();
        ActiveRuleItem item = Assert.Single(monitorVm.ActiveRules);

        await monitorVm.UpdateRuleDirectionAsync(item, "Inbound");

        Assert.Contains("WFP apply failed", monitorVm.LastActionStatus, StringComparison.Ordinal);
        ActiveRuleItem reverted = Assert.Single(monitorVm.ActiveRules);
        Assert.Equal("Outbound", reverted.Direction);
    }
}
