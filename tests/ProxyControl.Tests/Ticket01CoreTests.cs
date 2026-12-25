using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using ProxyControl.Contracts;
using ProxyControl.Domain;
using ProxyControl.Network.Service;
using ProxyControl.Policy;
using Xunit;

namespace ProxyControl.Tests;

public class Ticket01CoreTests
{
    [Fact]
    public void FirewallMode_And_ProtectionMode_Include_Minimal_4()
    {
        Assert.Equal(4, (int)FirewallMode.Minimal);
        Assert.Equal(4, (int)FirewallProtectionMode.Minimal);
    }

    [Fact]
    public void MinimalMode_Evaluator_AllowsUnmatched_BlocksExplicitAndOverlay()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Minimal,
            FirewallRules = new[]
            {
                new PolicyRule(
                    RuleId: "fw-block-app",
                    ScopeKind: RuleScopeKind.App,
                    ScopeId: @"C:\Apps\blocked.exe",
                    MatchKind: DestinationMatchKind.Any,
                    DestinationPattern: "*",
                    Decision: new RouteDecision(RouteAction.Block),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Firewall)
            },
            BlockOverlays = new[]
            {
                new BlockOverlayEntry(
                    OverlayId: "overlay-fw-1",
                    ScopeKind: RuleScopeKind.App,
                    ScopeId: @"C:\Apps\overlay-blocked.exe",
                    MatchKind: DestinationMatchKind.Any,
                    DestinationPattern: "*",
                    AppliedAtUtc: DateTimeOffset.UtcNow,
                    Origin: PolicyRuleOrigin.Firewall)
            }
        };

        var evaluator = new FirewallEvaluator(policy);

        var allowed = evaluator.Evaluate(new ConnectionQuery(@"C:\Apps\unlisted.exe", "example.com"));
        Assert.Equal(FirewallCheckpointDecision.Allow, allowed.Action);
        Assert.Equal("ProtectionModeMinimal", allowed.ReasonCode);

        var blocked = evaluator.Evaluate(new ConnectionQuery(@"C:\Apps\blocked.exe", "example.com"));
        Assert.Equal(FirewallCheckpointDecision.Block, blocked.Action);

        var overlayBlocked = evaluator.Evaluate(new ConnectionQuery(@"C:\Apps\overlay-blocked.exe", "example.com"));
        Assert.Equal(FirewallCheckpointDecision.Block, overlayBlocked.Action);
    }

    [Fact]
    public void MinimalMode_WfpCompiler_DoesNotEmitDefaultDeny_KeepsBlockRules()
    {
        var plan = new FirewallPlanDto
        {
            Generation = 1,
            PolicyId = "p1",
            ProtectionMode = FirewallMode.Minimal,
            Rules = new List<FirewallRuleEntryDto>
            {
                new()
                {
                    RuleId = "fw-block-1",
                    Action = FirewallRuleAction.Block,
                    Direction = TrafficDirection.Both,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = @"C:\Apps\blocked.exe",
                    DestinationPattern = "*"
                }
            }
        };

        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);

        Assert.DoesNotContain(compiled.Filters, f => f.Reason == "DefaultDeny");
        Assert.Contains(compiled.Filters, f => f.Reason == "FirewallBlockRule" || f.Name.Contains("fw-block-1", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void AllowLocalTraffic_Evaluator_AllowsLan_BlocksInternetInNormalMode()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Normal,
            AllowLocalTraffic = true
        };

        var evaluator = new FirewallEvaluator(policy);

        var lanResult = evaluator.Evaluate(new ConnectionQuery(@"C:\Apps\client.exe", "192.168.1.10", Zone: NetworkZone.Lan));
        Assert.Equal(FirewallCheckpointDecision.Allow, lanResult.Action);
        Assert.Equal("AllowLocalTraffic", lanResult.ReasonCode);

        var internetResult = evaluator.Evaluate(new ConnectionQuery(@"C:\Apps\client.exe", "8.8.8.8", Zone: NetworkZone.Internet));
        Assert.Equal(FirewallCheckpointDecision.Block, internetResult.Action);
    }

    [Fact]
    public void AllowLocalTraffic_WfpCompiler_EmitsLanSubnetAllows_BelowBlockWeight()
    {
        var plan = new FirewallPlanDto
        {
            Generation = 1,
            PolicyId = "p1",
            ProtectionMode = FirewallMode.Normal,
            AllowLocalTraffic = true
        };

        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);
        var lanFilters = compiled.Filters.Where(f => f.Reason == "AllowLocalTraffic").ToList();

        Assert.NotEmpty(lanFilters);
        Assert.All(lanFilters, f =>
        {
            Assert.Equal(FirewallRuleAction.Allow, f.Action);
            Assert.True(f.Weight > WfpFilterPlanCompiler.WeightDefaultDeny);
            Assert.True(f.Weight < WfpFilterPlanCompiler.WeightBlockRule);
        });
    }

    [Fact]
    public void InheritToChildren_Flag_Propagates_FromPolicyRule_To_FirewallPlanDto()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Normal,
            FirewallRules = new[]
            {
                new PolicyRule(
                    RuleId: "fw-parent",
                    ScopeKind: RuleScopeKind.App,
                    ScopeId: @"C:\Apps\parent.exe",
                    MatchKind: DestinationMatchKind.Any,
                    DestinationPattern: "*",
                    Decision: new RouteDecision(RouteAction.Block),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Firewall,
                    InheritToChildren: true)
            }
        };

        FirewallPlanDto plan = FirewallPlanBuilder.Build(policy);
        FirewallRuleEntryDto parentRule = Assert.Single(plan.Rules, r => r.RuleId == "fw-parent");
        Assert.True(parentRule.InheritToChildren);
    }

    [Fact]
    public void WfpPathAndEndpointHelper_Normalizes_NonExistentPath_WithoutThrowing()
    {
        string raw = @"C:/NonExistent/Folder/../App.exe";
        string normalized = WfpPathAndEndpointHelper.NormalizeBlockedAppId(raw);
        Assert.Equal(@"C:\NonExistent\App.exe", normalized);

        var (name, path) = WfpPathAndEndpointHelper.SplitProcessDisplayAndPath(raw);
        Assert.Equal("App.exe", name);
        Assert.Equal(@"C:\NonExistent\App.exe", path);
    }

    [Fact]
    public void UntilSystemReboot_IsActiveAt_ChecksBootTimeWith30sTolerance()
    {
        var bootTime = new DateTimeOffset(2026, 12, 25, 6, 0, 0, TimeSpan.Zero);
        var now = bootTime.AddHours(2);

        PolicyRule CreateRule(DateTimeOffset? expiresAtUtc) => new(
            RuleId: "fw-reboot",
            ScopeKind: RuleScopeKind.App,
            ScopeId: @"C:\Apps\EpicWebHelper.exe",
            MatchKind: DestinationMatchKind.Any,
            DestinationPattern: "*",
            Decision: new RouteDecision(RouteAction.Direct),
            IsEnabled: true,
            ExpiresAtUtc: expiresAtUtc,
            Origin: PolicyRuleOrigin.Firewall,
            ExpirationMode: RuleExpirationMode.UntilSystemReboot);

        // Same boot (exact match) -> active even though ExpiresAtUtc < now
        Assert.True(PolicyRuleSchedule.IsActiveAt(CreateRule(bootTime), now, bootTime));
        // Within -30s tolerance -> active
        Assert.True(PolicyRuleSchedule.IsActiveAt(CreateRule(bootTime.AddSeconds(-30)), now, bootTime));
        // Older boot (-31s) -> expired
        Assert.False(PolicyRuleSchedule.IsActiveAt(CreateRule(bootTime.AddSeconds(-31)), now, bootTime));
        // Missing ExpiresAtUtc -> expired
        Assert.False(PolicyRuleSchedule.IsActiveAt(CreateRule(null), now, bootTime));
    }

    [Fact]
    public void UntilSystemReboot_RulesOverlap_UsesBootTimeAndUnboundedHorizon()
    {
        var bootTime = new DateTimeOffset(2026, 12, 25, 6, 0, 0, TimeSpan.Zero);
        var now = bootTime.AddHours(2);

        var ruleA = new PolicyRule(
            RuleId: "fw-reboot-a",
            ScopeKind: RuleScopeKind.App,
            ScopeId: @"C:\Apps\app.exe",
            MatchKind: DestinationMatchKind.Any,
            DestinationPattern: "*",
            Decision: new RouteDecision(RouteAction.Direct),
            IsEnabled: true,
            ExpiresAtUtc: bootTime.AddSeconds(-10),
            Origin: PolicyRuleOrigin.Firewall,
            ExpirationMode: RuleExpirationMode.UntilSystemReboot);

        var ruleB = new PolicyRule(
            RuleId: "fw-reboot-b",
            ScopeKind: RuleScopeKind.App,
            ScopeId: @"C:\Apps\app.exe",
            MatchKind: DestinationMatchKind.Any,
            DestinationPattern: "*",
            Decision: new RouteDecision(RouteAction.Block),
            IsEnabled: true,
            ExpiresAtUtc: bootTime,
            Origin: PolicyRuleOrigin.Firewall,
            ExpirationMode: RuleExpirationMode.UntilSystemReboot);

        Assert.True(PolicyRuleSchedule.RulesOverlap(ruleA, ruleB, now, bootTime));

        // After reboot (boot time moved forward past tolerance) -> no overlap
        Assert.False(PolicyRuleSchedule.RulesOverlap(ruleA, ruleB, now, bootTime.AddMinutes(5)));

        // Null ExpiresAtUtc on UntilSystemReboot -> expired, no overlap
        Assert.False(PolicyRuleSchedule.RulesOverlap(ruleA with { ExpiresAtUtc = null }, ruleB, now, bootTime));
    }

    [Fact]
    public void FirewallPlanBuilder_Build_WithMinimalMode_EmitsFirewallModeMinimal_AndNoDefaultDeny()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Minimal,
            FirewallRules = new[]
            {
                new PolicyRule(
                    RuleId: "fw-block-minimal",
                    ScopeKind: RuleScopeKind.App,
                    ScopeId: @"C:\Apps\blocked.exe",
                    MatchKind: DestinationMatchKind.Any,
                    DestinationPattern: "*",
                    Decision: new RouteDecision(RouteAction.Block),
                    IsEnabled: true,
                    Origin: PolicyRuleOrigin.Firewall)
            }
        };

        FirewallPlanDto plan = FirewallPlanBuilder.Build(policy);

        Assert.Equal(FirewallMode.Minimal, plan.ProtectionMode);
        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);
        Assert.DoesNotContain(compiled.Filters, f => f.Reason == "DefaultDeny");
    }

    [Fact]
    public void FirewallPlanBuilder_Build_ExemptsAutoEssentialRule_FromSha256Invalidation()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "pcn-t01-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        string helperExe = Path.Combine(tempDir, "helper.exe");
        File.WriteAllBytes(helperExe, new byte[] { 1, 2, 3, 4 });

        try
        {
            var policy = PolicyDocument.CreateEmpty() with
            {
                ProtectionMode = FirewallProtectionMode.Normal,
                GlobalTransportMode = TransportMode.ProxyOnly,
                FirewallRules = new[]
                {
                    new PolicyRule(
                        RuleId: "auto-essential-custom-helper",
                        ScopeKind: RuleScopeKind.App,
                        ScopeId: helperExe,
                        MatchKind: DestinationMatchKind.Any,
                        DestinationPattern: "*",
                        Decision: new RouteDecision(RouteAction.Direct),
                        IsEnabled: true,
                        Origin: PolicyRuleOrigin.Firewall,
                        ExpectedFileHashSha256: "0000000000000000000000000000000000000000000000000000000000000000")
                }
            };

            FirewallPlanDto plan = FirewallPlanBuilder.Build(policy);

            Assert.Contains(plan.Rules, r =>
                string.Equals(r.AppPathOrId, helperExe, StringComparison.OrdinalIgnoreCase)
                && r.Action == FirewallRuleAction.Allow);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }
}
