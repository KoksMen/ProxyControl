using System;
using System.Globalization;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using ProxyControl.Contracts;
using ProxyControl.Domain;
using ProxyControl.Policy;
using ProxyControl.ViewModels;
using ProxyControl.Views.Hub;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Task01FirewallPolicyFixesTests
{
    private sealed class StubRuleApplier : IFirewallMonitorRuleApplier
    {
        public Task ApplyRuleAsync(FirewallMonitorRuleRequest request, CancellationToken cancellationToken = default)
            => Task.CompletedTask;

        public Task<System.Collections.Generic.IReadOnlyList<ActiveRuleItem>> GetActiveRulesAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<System.Collections.Generic.IReadOnlyList<ActiveRuleItem>>(Array.Empty<ActiveRuleItem>());

        public Task UpdateRuleEnabledAsync(string ruleId, bool isEnabled, CancellationToken cancellationToken = default)
            => Task.CompletedTask;
    }

    [Fact]
    public void R01_UntilSystemReboot_IsEligibleForBlockOverlay_AndClassifyChangesCreatesNonExpiredOverlay()
    {
        var now = DateTimeOffset.UtcNow;
        var bootTime = now - TimeSpan.FromMilliseconds(Environment.TickCount64);

        var rule = new PolicyRule(
            RuleId: "fw-reboot-block",
            ScopeKind: RuleScopeKind.App,
            ScopeId: @"C:\Apps\blocked.exe",
            MatchKind: DestinationMatchKind.Any,
            DestinationPattern: "*",
            Decision: new RouteDecision(RouteAction.Block),
            IsEnabled: true,
            ExpiresAtUtc: bootTime,
            Origin: PolicyRuleOrigin.Firewall,
            ExpirationMode: RuleExpirationMode.UntilSystemReboot);

        Assert.True(PolicyEvaluator.IsEligibleForBlockOverlay(rule, now));

        var active = PolicyDocument.CreateEmpty();
        var proposed = active with { FirewallRules = new[] { rule } };
        var classification = PolicyEvaluator.ClassifyChanges(active, proposed, now);

        Assert.Single(classification.ImmediateBlockChanges);
        Assert.Null(classification.ImmediateBlockChanges[0].ExpiresAtUtc);
    }

    [Fact]
    public void R01_RuleExpirationConverter_UntilSystemReboot_ShowsUntilRebootNotExpired()
    {
        var bootTime = DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64);
        var converter = new RuleExpirationConverter();

        object result = converter.Convert(
            new object[] { RuleExpirationMode.UntilSystemReboot, bootTime },
            typeof(string),
            parameter: null!,
            CultureInfo.InvariantCulture);

        Assert.Equal("Until reboot", result);
    }

    [Fact]
    public void R03_WfpFilterPlanCompiler_MinimalMode_LanOnly_EmitsNonLanBlockFilters()
    {
        var plan = new FirewallPlanDto
        {
            ProtectionMode = FirewallMode.Minimal,
            Rules = new System.Collections.Generic.List<FirewallRuleEntryDto>
            {
                new FirewallRuleEntryDto
                {
                    RuleId = "fw-lan-only-minimal",
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = @"C:\Windows\System32\notepad.exe",
                    Action = FirewallRuleAction.Allow,
                    NetworkZone = FirewallNetworkZone.Lan,
                    Direction = TrafficDirection.Outbound,
                    DestinationPattern = "*"
                }
            }
        };

        var compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true, hashVerifier: (string? _, string? _, out string? actual) =>
        {
            actual = null;
            return FirewallRuleHashStatus.NotApplicable;
        });

        Assert.Contains(compiled.Filters, f =>
            f.Layer == WfpLayerKind.AleAuthConnectV4
            && f.Action == FirewallRuleAction.Block
            && f.Reason.Contains("LanOnlyNonLanBlock", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(compiled.Filters, f =>
            f.Layer == WfpLayerKind.AleAuthConnectV6
            && f.Action == FirewallRuleAction.Block
            && f.Reason.Contains("LanOnlyNonLanBlock", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void R05_FlushPendingEvents_DeactivatesClosedOsConnections()
    {
        var vm = new FirewallMonitorViewModel(new StubRuleApplier());
        var connA = new FirewallMonitorEvent
        {
            TimestampUtc = DateTimeOffset.UtcNow,
            ProcessName = "app.exe",
            Destination = "1.1.1.1",
            Port = 443,
            Transport = MonitorTransport.Wfp,
            Decision = MonitorDecision.AllowedDirect,
            IsActiveConnection = true
        };
        var connB = new FirewallMonitorEvent
        {
            TimestampUtc = DateTimeOffset.UtcNow,
            ProcessName = "lan.exe",
            Destination = "192.168.1.10",
            Port = 80,
            Transport = MonitorTransport.Wfp,
            Decision = MonitorDecision.AllowedDirect,
            IsActiveConnection = true
        };

        vm.EnqueueNewOsConnections(new[] { connA, connB });
        vm.FlushPendingEvents();
        Assert.Equal(2, vm.FilteredEvents.Count(e => e.IsActiveConnection));

        // Next OS snapshot only contains connA; connB closed.
        vm.EnqueueNewOsConnections(new[] { connA });
        vm.FlushPendingEvents();

        Assert.Contains(vm.FilteredEvents, e => e.Destination == "1.1.1.1" && e.IsActiveConnection);
        Assert.DoesNotContain(vm.FilteredEvents, e => e.Destination == "192.168.1.10" && e.IsActiveConnection);
    }

    [Fact]
    public void R04_IsStartupRuleExpired_PrunesUntilAppRestartAndStaleUntilSystemReboot()
    {
        var now = DateTimeOffset.UtcNow;
        var bootTime = now - TimeSpan.FromMinutes(10);

        Assert.True(MainViewModel.IsStartupRuleExpired(RuleExpirationMode.UntilAppRestart, null, now, bootTime));
        Assert.True(MainViewModel.IsStartupRuleExpired(RuleExpirationMode.UntilSystemReboot, null, now, bootTime));
        Assert.True(MainViewModel.IsStartupRuleExpired(RuleExpirationMode.UntilSystemReboot, bootTime.AddSeconds(-31), now, bootTime));
        Assert.False(MainViewModel.IsStartupRuleExpired(RuleExpirationMode.UntilSystemReboot, bootTime, now, bootTime));
        Assert.True(MainViewModel.IsStartupRuleExpired(RuleExpirationMode.For5Minutes, now.AddSeconds(-1), now, bootTime));
        Assert.False(MainViewModel.IsStartupRuleExpired(RuleExpirationMode.For5Minutes, now.AddMinutes(5), now, bootTime));
        Assert.False(MainViewModel.IsStartupRuleExpired(RuleExpirationMode.Permanent, null, now, bootTime));
    }

    [Fact]
    public void R05_ResolveOsConnectionAppId_UsesUnknownInsteadOfPidFallback()
    {
        Assert.Equal(@"C:\Apps\tool.exe", MainViewModel.ResolveOsConnectionAppId(@"C:\Apps\tool.exe", "pid:1234"));
        Assert.Equal("Unknown", MainViewModel.ResolveOsConnectionAppId("", "pid:1234"));
        Assert.Equal("Unknown", MainViewModel.ResolveOsConnectionAppId(null, ""));
        Assert.Equal("curl.exe", MainViewModel.ResolveOsConnectionAppId("", "curl.exe"));
    }
}
