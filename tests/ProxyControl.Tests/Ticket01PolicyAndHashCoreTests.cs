using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using ProxyControl.Contracts;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Policy;
using ProxyControl.Services;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Ticket01PolicyAndHashCoreTests
{
    private static ProxyProfile HealthyProfile(string id = "p1", bool isEnabled = true) => new(
        id,
        $"Proxy-{id}",
        ProfileProtocol.VLess,
        "203.0.113.10",
        443,
        IsEnabled: isEnabled,
        Password: "00000000-0000-0000-0000-000000000001",
        Security: new StreamSecuritySettings(StreamSecurityKind.Tls, ServerName: "proxy.example.invalid"),
        IsPinned: true);

    [Fact]
    public void WhiteList_WithoutEnabledProxyProfiles_AllowsFirewallPermittedAppDirect()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = TransportMode.ProxyOnly,
            ListMode = PolicyListMode.WhiteList,
            DefaultProxyProfileId = null,
            Profiles = Array.Empty<ProxyProfile>(),
            FirewallRules = new[]
            {
                new PolicyRule(
                    "fw-allow-app",
                    RuleScopeKind.App,
                    @"C:\Tools\app.exe",
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Direct),
                    Origin: PolicyRuleOrigin.Firewall)
            }
        };

        PolicyEvaluationResult result = new PolicyEvaluator(policy).Evaluate(new ConnectionQuery(@"C:\Tools\app.exe", "example.com"));

        Assert.Equal(RouteAction.Direct, result.Action);
        Assert.Equal("WhiteListModeDefaultDirect", result.ReasonCode);
    }

    [Fact]
    public void BlackList_WithEnabledDefaultProxy_RoutesUnmatchedToDefaultAndRespectsExplicitRules()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = TransportMode.ProxyOnly,
            ListMode = PolicyListMode.BlackList,
            DefaultProxyProfileId = "p1",
            Profiles = new[] { HealthyProfile("p1"), HealthyProfile("p2") },
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-app", RuleScopeKind.App, "app.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("ui-direct", RuleScopeKind.App, "app.exe", DestinationMatchKind.ExactDomain, "direct.test", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("ui-block", RuleScopeKind.App, "app.exe", DestinationMatchKind.ExactDomain, "block.test", new RouteDecision(RouteAction.Block), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("ui-p2", RuleScopeKind.App, "app.exe", DestinationMatchKind.ExactDomain, "p2.test", new RouteDecision(RouteAction.Proxy, "p2"), Origin: PolicyRuleOrigin.Proxy)
            }
        };

        var evaluator = new PolicyEvaluator(policy);

        PolicyEvaluationResult defaultRes = evaluator.Evaluate(new ConnectionQuery("app.exe", "other.test"));
        Assert.Equal(RouteAction.Proxy, defaultRes.Action);
        Assert.Equal("p1", defaultRes.ProfileId);

        PolicyEvaluationResult directRes = evaluator.Evaluate(new ConnectionQuery("app.exe", "direct.test"));
        Assert.Equal(RouteAction.Direct, directRes.Action);

        PolicyEvaluationResult blockRes = evaluator.Evaluate(new ConnectionQuery("app.exe", "block.test"));
        Assert.Equal(RouteAction.Block, blockRes.Action);

        PolicyEvaluationResult p2Res = evaluator.Evaluate(new ConnectionQuery("app.exe", "p2.test"));
        Assert.Equal(RouteAction.Proxy, p2Res.Action);
        Assert.Equal("p2", p2Res.ProfileId);
    }

    [Theory]
    [InlineData(FirewallProtectionMode.Normal)]
    [InlineData(FirewallProtectionMode.AllowOutgoing)]
    public void BlackList_WithoutValidDefaultProxy_BlocksWithMissingOrDisabledProxyProfile(FirewallProtectionMode mode)
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = mode,
            GlobalTransportMode = TransportMode.ProxyOnly,
            ListMode = PolicyListMode.BlackList,
            DefaultProxyProfileId = null,
            Profiles = Array.Empty<ProxyProfile>(),
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-app", RuleScopeKind.App, "app.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            }
        };

        PolicyEvaluationResult result = new PolicyEvaluator(policy).Evaluate(new ConnectionQuery("app.exe", "example.com"));

        Assert.Equal(RouteAction.Block, result.Action);
        Assert.Equal("MissingOrDisabledProxyProfile", result.ReasonCode);
    }

    [Fact]
    public void UiPolicySynchronizer_BlackListWithoutProxy_DoesNotHardcodeGlobalDefaultRouteToBlock()
    {
        var config = new AppConfig
        {
            CurrentMode = RuleMode.BlackList,
            DefaultProxyProfileId = null,
            BlackListSelectedProxyId = null
        };

        var input = new UiPolicySyncInput(
            SelectedFirewallMode: FirewallMode.AllowOutgoing,
            RoutingMode: ProxyRoutingMode.SystemProxy,
            LocalProxyPort: 8000,
            UseImmediateRuleReapplyV350: false,
            ActiveCoreEngine: CoreEngineKind.SingBox,
            LocalDnsPort: 53);

        PolicyDocument doc = new UiPolicySynchronizer().BuildPolicyDocumentFromUi(
            PolicyDocument.CreateEmpty(),
            config,
            Array.Empty<ProxyItem>(),
            input);

        Assert.Equal(PolicyListMode.BlackList, doc.ListMode);
        Assert.Null(doc.GlobalDefaultRoute);
    }

    [Fact]
    public void UiPolicySynchronizer_MapsSavedFirewallRuleExpectedHashToPolicyRule()
    {
        string expectedHash = new string('a', 64);
        var config = new AppConfig
        {
            CurrentMode = RuleMode.WhiteList,
            FirewallRules = new List<SavedFirewallRule>
            {
                new()
                {
                    RuleId = "fw-hash-1",
                    ScopeKind = "App",
                    ScopeId = @"C:\Tools\app.exe",
                    MatchKind = "Any",
                    DestinationPattern = "*",
                    Action = "Direct",
                    Direction = "Both",
                    IsEnabled = true,
                    ExpectedFileHashSha256 = expectedHash
                }
            }
        };

        var input = new UiPolicySyncInput(
            SelectedFirewallMode: FirewallMode.Normal,
            RoutingMode: ProxyRoutingMode.SystemProxy,
            LocalProxyPort: 8000,
            UseImmediateRuleReapplyV350: false,
            ActiveCoreEngine: CoreEngineKind.SingBox,
            LocalDnsPort: 53);

        PolicyDocument doc = new UiPolicySynchronizer().BuildPolicyDocumentFromUi(
            PolicyDocument.CreateEmpty(),
            config,
            Array.Empty<ProxyItem>(),
            input);

        PolicyRule mapped = Assert.Single(doc.FirewallRules!, r => r.RuleId == "fw-hash-1");
        Assert.Equal(expectedHash, mapped.ExpectedFileHashSha256);
    }

    [Fact]
    public void ExecutableHashHelper_ComputesVerifiesAndInvalidatesCacheOnChange()
    {
        string tempFile = Path.Combine(Path.GetTempPath(), $"pcn-hash-{Guid.NewGuid():N}.bin");
        try
        {
            byte[] content1 = new byte[] { 1, 2, 3, 4 };
            File.WriteAllBytes(tempFile, content1);
            string expected1 = ComputeExpectedSha256(content1);

            Assert.Equal(expected1, ExecutableHashHelper.ComputeSha256Safe(tempFile));
            Assert.Equal(FirewallRuleHashStatus.Valid, ExecutableHashHelper.VerifyFileHash(tempFile, expected1.ToUpperInvariant(), out string? actual1));
            Assert.Equal(expected1, actual1);
            Assert.Equal(FirewallRuleHashStatus.NotApplicable, ExecutableHashHelper.VerifyFileHash(tempFile, null, out _));
            Assert.True(ExecutableHashHelper.HashesEqual($"sha256:{expected1}", expected1.ToUpperInvariant()));
            Assert.Null(ExecutableHashHelper.NormalizeSha256("not-a-hash"));

            byte[] content2 = new byte[] { 1, 2, 3, 4, 5, 6 };
            File.WriteAllBytes(tempFile, content2);
            File.SetLastWriteTimeUtc(tempFile, DateTime.UtcNow.AddSeconds(5));
            string expected2 = ComputeExpectedSha256(content2);

            Assert.Equal(FirewallRuleHashStatus.Mismatch, ExecutableHashHelper.VerifyFileHash(tempFile, expected1, out string? actual2));
            Assert.Equal(expected2, actual2);

            File.Delete(tempFile);
            Assert.Null(ExecutableHashHelper.ComputeSha256Safe(tempFile));
            Assert.Equal(FirewallRuleHashStatus.MissingFile, ExecutableHashHelper.VerifyFileHash(tempFile, expected2, out string? actualMissing));
            Assert.Null(actualMissing);
        }
        finally
        {
            if (File.Exists(tempFile)) File.Delete(tempFile);
        }
    }

    [Fact]
    public void FirewallEvaluator_EnforcesSha256ForAllowRules_AndNeverSuppressesBlockRules()
    {
        string goodHash = new string('1', 64);
        string badHash = new string('2', 64);

        var allowPolicy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            FirewallRules = new[]
            {
                new PolicyRule(
                    "fw-allow-hashed",
                    RuleScopeKind.App,
                    @"C:\Tools\app.exe",
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Direct),
                    Origin: PolicyRuleOrigin.Firewall,
                    ExpectedFileHashSha256: goodHash)
            }
        };

        FirewallEvaluationResult allowRes = new FirewallEvaluator(
            allowPolicy,
            hashVerifier: (string? _, string? _, out string? actual) =>
            {
                actual = goodHash;
                return FirewallRuleHashStatus.Valid;
            }).Evaluate(new ConnectionQuery(@"C:\Tools\app.exe", "example.com"));
        Assert.Equal(FirewallCheckpointDecision.Allow, allowRes.Action);

        FirewallEvaluationResult mismatchRes = new FirewallEvaluator(
            allowPolicy,
            hashVerifier: (string? _, string? _, out string? actual) =>
            {
                actual = badHash;
                return FirewallRuleHashStatus.Mismatch;
            }).Evaluate(new ConnectionQuery(@"C:\Tools\app.exe", "example.com"));
        Assert.Equal(FirewallCheckpointDecision.Block, mismatchRes.Action);
        Assert.Equal("ExecutableHashMismatch", mismatchRes.ReasonCode);

        FirewallEvaluationResult missingRes = new FirewallEvaluator(
            allowPolicy,
            hashVerifier: (string? _, string? _, out string? actual) =>
            {
                actual = null;
                return FirewallRuleHashStatus.MissingFile;
            }).Evaluate(new ConnectionQuery(@"C:\Tools\app.exe", "example.com"));
        Assert.Equal(FirewallCheckpointDecision.Block, missingRes.Action);
        Assert.Equal("ExecutableHashMismatch", missingRes.ReasonCode);

        var blockPolicy = allowPolicy with
        {
            FirewallRules = new[]
            {
                allowPolicy.FirewallRules![0] with { RuleId = "fw-block-hashed", Decision = new RouteDecision(RouteAction.Block) }
            }
        };
        FirewallEvaluationResult blockRes = new FirewallEvaluator(
            blockPolicy,
            hashVerifier: (string? _, string? _, out string? actual) =>
            {
                actual = badHash;
                return FirewallRuleHashStatus.Mismatch;
            }).Evaluate(new ConnectionQuery(@"C:\Tools\app.exe", "example.com"));
        Assert.Equal(FirewallCheckpointDecision.Block, blockRes.Action);
        Assert.Equal("FirewallBlockRule", blockRes.ReasonCode);
    }

    [Fact]
    public void WfpFilterPlanCompiler_SkipsAllowRuleOnHashMismatchOrMissing_AndKeepsBlockRule()
    {
        string expectedHash = new string('a', 64);
        string appPath = @"C:\Tools\app.exe";

        var plan = new FirewallPlanDto
        {
            Generation = 1,
            ProtectionMode = FirewallMode.Normal,
            Rules = new List<FirewallRuleEntryDto>
            {
                new()
                {
                    RuleId = "fw-allow-1",
                    Action = FirewallRuleAction.Allow,
                    Direction = TrafficDirection.Outbound,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = appPath,
                    DestinationPattern = "1.1.1.1",
                    ExpectedFileHashSha256 = expectedHash
                },
                new()
                {
                    RuleId = "fw-block-1",
                    Action = FirewallRuleAction.Block,
                    Direction = TrafficDirection.Outbound,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = appPath,
                    DestinationPattern = "8.8.8.8",
                    ExpectedFileHashSha256 = expectedHash
                }
            }
        };

        WfpCompiledPlan mismatchPlan = WfpFilterPlanCompiler.Compile(
            plan,
            fileExists: _ => true,
            hashVerifier: (string? _, string? _, out string? actual) =>
            {
                actual = new string('b', 64);
                return FirewallRuleHashStatus.Mismatch;
            });

        Assert.DoesNotContain(mismatchPlan.Filters, f => f.Action == FirewallRuleAction.Allow && f.AppPath == appPath && f.RemoteAddress == "1.1.1.1");
        Assert.Contains(mismatchPlan.Filters, f => f.Action == FirewallRuleAction.Block && f.AppPath == appPath && f.RemoteAddress == "8.8.8.8");
        Assert.Contains(mismatchPlan.Filters, f => f.Action == FirewallRuleAction.Block && f.AppPath == appPath && f.RemoteAddress == null && f.Reason.Contains("ExecutableHashMismatch", StringComparison.Ordinal));
        Assert.Contains(mismatchPlan.Diagnostics, d => d.RuleId == "fw-allow-1" && d.Code == "ExecutableHashMismatch");

        WfpCompiledPlan validPlan = WfpFilterPlanCompiler.Compile(
            plan,
            fileExists: _ => true,
            hashVerifier: (string? _, string? _, out string? actual) =>
            {
                actual = expectedHash;
                return FirewallRuleHashStatus.Valid;
            });

        Assert.Contains(validPlan.Filters, f => f.Action == FirewallRuleAction.Allow && f.AppPath == appPath && f.RemoteAddress == "1.1.1.1");
    }

    [Fact]
    public void FirewallPlanBuilder_PropagatesExpectedHash_AndBlocksLoopbackAllowWhenMismatch()
    {
        string tempExe = Path.Combine(Path.GetTempPath(), $"pcn-plan-{Guid.NewGuid():N}.exe");
        try
        {
            File.WriteAllBytes(tempExe, new byte[] { 10, 20, 30 });
            string wrongHash = new string('f', 64);

            var policy = PolicyDocument.CreateEmpty() with
            {
                Generation = 1,
                ProtectionMode = FirewallProtectionMode.Normal,
                GlobalTransportMode = TransportMode.ProxyOnly,
                FirewallRules = new[]
                {
                    new PolicyRule(
                        "fw-allow-bad-hash",
                        RuleScopeKind.App,
                        tempExe,
                        DestinationMatchKind.Any,
                        "*",
                        new RouteDecision(RouteAction.Direct),
                        Origin: PolicyRuleOrigin.Firewall,
                        ExpectedFileHashSha256: wrongHash)
                }
            };

            FirewallPlanDto dto = FirewallPlanBuilder.Build(policy);

            Assert.DoesNotContain(dto.Rules, r => r.IsLoopbackProxyRule && string.Equals(r.AppPathOrId, tempExe, StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            if (File.Exists(tempExe)) File.Delete(tempExe);
        }
    }

    private static string ComputeExpectedSha256(byte[] data)
    {
        using var sha = SHA256.Create();
        return BitConverter.ToString(sha.ComputeHash(data)).Replace("-", string.Empty).ToLowerInvariant();
    }
}
