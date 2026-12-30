using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using ProxyControl.Contracts;
using ProxyControl.Cores;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Network.Service;
using ProxyControl.Policy;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Task03FirewallDisabledFixesTests
{
    [Fact]
    public async Task PolicyCoordinator_ImmediateV350_DoesNotCommitActiveOrEffective_WhenFirewallFails()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-task03-imm-fail-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = $"pcn-fw-task03-fail-{Guid.NewGuid():N}";
        bool failPlan = false;
        using var fwServer = new NamedPipeIpcServer(pipeName, (req, _) =>
        {
            if (failPlan && req.Command == IpcCommands.FirewallApplyPlan)
            {
                return Task.FromResult(IpcResponse.Fail(req.CorrelationId, IpcErrorCode.InternalError, "WFP commit failed"));
            }
            return Task.FromResult(IpcResponse.Ok(req.CorrelationId, JsonSerializer.Serialize(new FirewallApplyResultDto
            {
                Applied = true,
                ActiveGeneration = 1,
                CompiledFilterCount = 1
            })));
        });
        fwServer.Start();

        try
        {
            var store = new PolicyStore(tempDir);
            using var coord = new PolicyCoordinator(
                store,
                new NamedPipeIpcClient(pipeName, "test", "1.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: 19931);

            PolicyDocument initial = PolicyDocument.CreateEmpty() with
            {
                PolicyId = "pol-task03",
                ProtectionMode = FirewallProtectionMode.Normal,
                GlobalTransportMode = TransportMode.ProxyOnly,
                RuleApplicationMode = RuleApplicationMode.ImmediateV350
            };

            PolicyStateEnvelopeDto initialState = await coord.SaveDraftAsync(initial, "init-ok", CancellationToken.None);
            Assert.Equal("Active", initialState.GenerationStatus);
            Assert.False(initialState.HasPendingRestart);

            failPlan = true;
            PolicyDocument attemptedDisabled = initial with { ProtectionMode = FirewallProtectionMode.Disabled };
            PolicyStateEnvelopeDto failedState = await coord.SaveDraftAsync(attemptedDisabled, "fail-disabled", CancellationToken.None);

            Assert.Equal("PendingRestart", failedState.GenerationStatus);
            Assert.True(failedState.HasPendingRestart);
            Assert.Contains("WFP commit failed", failedState.LastError ?? string.Empty, StringComparison.Ordinal);

            PolicyDocument activeAfter = JsonSerializer.Deserialize<PolicyDocument>(
                failedState.ActivePolicyJson,
                new JsonSerializerOptions { Converters = { new JsonStringEnumConverter() } })!;
            Assert.Equal(FirewallProtectionMode.Normal, activeAfter.ProtectionMode);

            var effectiveOnDisk = store.LoadEffective();
            Assert.False(effectiveOnDisk.IsFirstRun);
            Assert.Equal(FirewallProtectionMode.Normal, effectiveOnDisk.Policy.ProtectionMode);
        }
        finally
        {
            await fwServer.StopAsync();
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task PolicyCoordinator_ImmediateV350_DoesNotCommitActiveOrEffective_WhenFirewallOffline()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-task03-imm-offline-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            var store = new PolicyStore(tempDir);
            var offlineFwClient = new NamedPipeIpcClient($"pcn-offline-task03-{Guid.NewGuid():N}", "test", "1.0");
            using var coord = new PolicyCoordinator(
                store,
                offlineFwClient,
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: 19932);

            PolicyDocument attemptedDisabled = PolicyDocument.CreateEmpty() with
            {
                PolicyId = "pol-task03-offline",
                ProtectionMode = FirewallProtectionMode.Disabled,
                GlobalTransportMode = TransportMode.ProxyOnly,
                RuleApplicationMode = RuleApplicationMode.ImmediateV350
            };

            PolicyStateEnvelopeDto state = await coord.SaveDraftAsync(attemptedDisabled, "offline-disabled", CancellationToken.None);

            Assert.Equal("PendingRestart", state.GenerationStatus);
            Assert.True(state.HasPendingRestart);
            Assert.False(string.IsNullOrWhiteSpace(state.LastError));

            PolicyDocument activeAfter = JsonSerializer.Deserialize<PolicyDocument>(
                state.ActivePolicyJson,
                new JsonSerializerOptions { Converters = { new JsonStringEnumConverter() } })!;
            Assert.NotEqual(FirewallProtectionMode.Disabled, activeAfter.ProtectionMode);
            var loaded = store.LoadEffective();
            Assert.True(loaded.IsFirstRun || loaded.Policy.ProtectionMode != FirewallProtectionMode.Disabled);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void FirewallPlanBuilder_DisabledMode_ExcludesBlockOverlaysAndInheritToChildren()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Disabled,
            GlobalTransportMode = TransportMode.ProxyOnly,
            FirewallRules = new[]
            {
                new PolicyRule(
                    "fw-app-inherit",
                    RuleScopeKind.App,
                    @"C:\Windows\System32\cmd.exe",
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Direct),
                    IsEnabled: true,
                    InheritToChildren: true)
            },
            BlockOverlays = new[]
            {
                new BlockOverlayEntry(
                    "ov-fw-1",
                    RuleScopeKind.App,
                    @"C:\Windows\System32\notepad.exe",
                    DestinationMatchKind.Any,
                    "*",
                    DateTimeOffset.UtcNow,
                    ExpiresAtUtc: null)
            }
        };

        FirewallPlanDto plan = FirewallPlanBuilder.Build(policy);

        Assert.Equal(FirewallMode.Disabled, plan.ProtectionMode);
        Assert.Empty(plan.BlockOverlayRules);
        Assert.All(plan.Rules, r => Assert.False(r.InheritToChildren));
    }

    [Fact]
    public void ProxyEvaluator_Level5AppWithoutDefaultRoute_ConvertsBlockToDirect_WhenDisabled()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Disabled,
            GlobalTransportMode = TransportMode.ProxyOnly,
            ListMode = PolicyListMode.BlackList,
            DefaultProxyProfileId = null,
            Apps = new[]
            {
                new AppPolicyEntry("chrome.exe", "Chrome", Array.Empty<string>(), DefaultRoute: null)
            }
        };

        var evaluator = new ProxyEvaluator(policy);
        ProxyEvaluationResult result = evaluator.Evaluate(
            new ConnectionQuery("chrome.exe", "example.com", NetworkZone.Internet));

        Assert.Equal(RouteAction.Direct, result.Action);
        Assert.Equal("ProtectionModeDisabled", result.ReasonCode);
        Assert.Equal(PriorityLevel.AppDefault, result.WinningLevel);
    }

    [Fact]
    public void SingBoxConfigGenerator_DisabledMode_RoutesUnpinnedOrMissingProfileToDirect()
    {
        var unpinnedSubProfile = new ProxyProfile(
            "p-unpinned",
            "SubProfile",
            ProfileProtocol.VLess,
            "203.0.113.10",
            443,
            Password: "11111111-1111-1111-1111-111111111111",
            IsEnabled: true,
            SubscriptionId: "sub-1",
            IsPinned: false);

        var disabledPolicy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Disabled,
            GlobalTransportMode = TransportMode.ProxyOnly,
            Profiles = new[] { unpinnedSubProfile },
            ProxyRules = new[]
            {
                new PolicyRule(
                    "pr-missing",
                    RuleScopeKind.Global,
                    null,
                    DestinationMatchKind.ExactDomain,
                    "missing.example",
                    new RouteDecision(RouteAction.Proxy, "p-missing"))
            }
        };

        string json = SingBoxConfigGenerator.GenerateTransportConfig(
            unpinnedSubProfile,
            new SingBoxRuntimeOptions(TransportMode: TransportMode.ProxyOnly),
            disabledPolicy);
        using var doc = JsonDocument.Parse(json);
        var rules = doc.RootElement.GetProperty("route").GetProperty("rules");
        bool hasMissingDomainDirect = false;
        foreach (var rule in rules.EnumerateArray())
        {
            if (rule.TryGetProperty("domain", out var d)
                && d.EnumerateArray().Any(x => x.GetString() == "missing.example")
                && rule.TryGetProperty("outbound", out var o)
                && o.GetString() == "direct")
            {
                hasMissingDomainDirect = true;
                break;
            }
        }
        Assert.True(hasMissingDomainDirect, "In Disabled mode, missing profile proxy rule should route to direct.");
    }
}
