using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using ProxyControl.Contracts;
using ProxyControl.Domain;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

public sealed class FirewallMonitorViewModelTests
{
    private sealed class FakeRuleApplier : IFirewallMonitorRuleApplier
    {
        public List<FirewallMonitorRuleRequest> AppliedRequests { get; } = new();

        public Task ApplyRuleAsync(FirewallMonitorRuleRequest request, CancellationToken cancellationToken = default)
        {
            AppliedRequests.Add(request);
            return Task.CompletedTask;
        }
    }

    [Fact]
    public void AggregatesEventsFromProxyTunAndWfp_OrderedByNewestFirst()
    {
        var vm = new FirewallMonitorViewModel(new FakeRuleApplier());
        var now = DateTimeOffset.UtcNow;

        vm.IngestEvent(new FirewallMonitorEvent
        {
            Id = "1",
            TimestampUtc = now.AddSeconds(-10),
            ProcessName = "chrome.exe",
            Destination = "example.com",
            Port = 443,
            Transport = MonitorTransport.Proxy,
            Decision = MonitorDecision.AllowedProxy,
            RuleIdOrReason = "rule-proxy-1"
        });

        vm.IngestEvent(new FirewallMonitorEvent
        {
            Id = "2",
            TimestampUtc = now.AddSeconds(-5),
            ProcessName = "curl.exe",
            Destination = "1.1.1.1",
            Port = 443,
            Transport = MonitorTransport.Tun,
            Decision = MonitorDecision.BlockedDefaultDeny,
            RuleIdOrReason = "default-deny"
        });

        vm.IngestEvent(new FirewallMonitorEvent
        {
            Id = "3",
            TimestampUtc = now,
            ProcessName = "svchost.exe",
            Destination = "8.8.8.8",
            Port = 53,
            Transport = MonitorTransport.Wfp,
            Decision = MonitorDecision.BlockedWfp,
            RuleIdOrReason = "wfp-block-dns"
        });

        Assert.Equal(3, vm.FilteredEvents.Count);
        Assert.Equal("3", vm.FilteredEvents[0].Id);
        Assert.Equal("2", vm.FilteredEvents[1].Id);
        Assert.Equal("1", vm.FilteredEvents[2].Id);
    }

    [Fact]
    public void QuickFiltersAndSearch_FilterEventsAccurately()
    {
        var vm = new FirewallMonitorViewModel(new FakeRuleApplier());
        var now = DateTimeOffset.UtcNow;

        vm.IngestEvent(new FirewallMonitorEvent
        {
            Id = "p1",
            TimestampUtc = now,
            ProcessName = "chrome.exe",
            Destination = "github.com",
            Port = 443,
            Transport = MonitorTransport.Proxy,
            Decision = MonitorDecision.AllowedProxy,
            RuleIdOrReason = "allow-github"
        });
        vm.IngestEvent(new FirewallMonitorEvent
        {
            Id = "t1",
            TimestampUtc = now.AddSeconds(-1),
            ProcessName = "discord.exe",
            Destination = "discord.gg",
            Port = 443,
            Transport = MonitorTransport.Tun,
            Decision = MonitorDecision.BlockedRule,
            RuleIdOrReason = "block-discord"
        });
        vm.IngestEvent(new FirewallMonitorEvent
        {
            Id = "w1",
            TimestampUtc = now.AddSeconds(-2),
            ProcessName = "telemetry.exe",
            Destination = "20.190.1.1",
            Port = 443,
            Transport = MonitorTransport.Wfp,
            Decision = MonitorDecision.BlockedWfp,
            RuleIdOrReason = "wfp-default-deny"
        });

        vm.BlockedOnly = true;
        Assert.Equal(2, vm.FilteredEvents.Count);
        Assert.All(vm.FilteredEvents, e => Assert.True(e.IsBlocked));

        vm.BlockedOnly = false;
        vm.ProxyOnly = true;
        Assert.Single(vm.FilteredEvents);
        Assert.Equal("p1", vm.FilteredEvents[0].Id);

        vm.ProxyOnly = false;
        vm.TunOnly = true;
        Assert.Single(vm.FilteredEvents);
        Assert.Equal("t1", vm.FilteredEvents[0].Id);

        vm.TunOnly = false;
        vm.WfpOnly = true;
        Assert.Single(vm.FilteredEvents);
        Assert.Equal("w1", vm.FilteredEvents[0].Id);

        vm.WfpOnly = false;
        vm.SearchText = "github";
        Assert.Single(vm.FilteredEvents);
        Assert.Equal("p1", vm.FilteredEvents[0].Id);
    }

    [Fact]
    public async Task OneClickActions_GenerateExpectedRuleRequests()
    {
        var applier = new FakeRuleApplier();
        var vm = new FirewallMonitorViewModel(applier);
        var evt = new FirewallMonitorEvent
        {
            Id = "e1",
            TimestampUtc = DateTimeOffset.UtcNow,
            ProcessName = "app.exe",
            Destination = "sub.example.com",
            Port = 443,
            Transport = MonitorTransport.Wfp,
            Decision = MonitorDecision.BlockedWfp,
            RuleIdOrReason = "wfp-default-deny"
        };

        await vm.ApplyOneClickActionAsync(evt, OneClickRuleActionKind.AllowDomainProxy);
        await vm.ApplyOneClickActionAsync(evt, OneClickRuleActionKind.AllowWildcardDomainDirect);
        await vm.ApplyOneClickActionAsync(evt, OneClickRuleActionKind.AllowAppProxy);
        await vm.ApplyOneClickActionAsync(evt, OneClickRuleActionKind.AllowAppDirect);
        await vm.ApplyOneClickActionAsync(evt, OneClickRuleActionKind.AllowLanOnly);
        await vm.ApplyOneClickActionAsync(evt, OneClickRuleActionKind.BlockForeverOverlay);

        Assert.Equal(6, applier.AppliedRequests.Count);
        Assert.Equal("sub.example.com", applier.AppliedRequests[0].DomainPattern);
        Assert.Equal(OneClickRuleActionKind.AllowDomainProxy, applier.AppliedRequests[0].ActionKind);
        Assert.Equal("*.example.com", applier.AppliedRequests[1].DomainPattern);
        Assert.Equal(OneClickRuleActionKind.AllowWildcardDomainDirect, applier.AppliedRequests[1].ActionKind);
        Assert.Equal("app.exe", applier.AppliedRequests[2].ProcessName);
        Assert.Equal(OneClickRuleActionKind.AllowAppProxy, applier.AppliedRequests[2].ActionKind);
        Assert.Equal(OneClickRuleActionKind.AllowAppDirect, applier.AppliedRequests[3].ActionKind);
        Assert.Equal(OneClickRuleActionKind.AllowLanOnly, applier.AppliedRequests[4].ActionKind);
        Assert.Equal(OneClickRuleActionKind.BlockForeverOverlay, applier.AppliedRequests[5].ActionKind);
    }

    [Fact]
    public void FirewallServiceStatus_ShowsWarningWhenNotRunning()
    {
        var vm = new FirewallMonitorViewModel(new FakeRuleApplier());
        vm.UpdateFirewallServiceStatus(isRunning: false, statusText: "Stopped");

        Assert.False(vm.IsFirewallServiceRunning);
        Assert.True(vm.ShowFirewallServiceWarning);

        vm.UpdateFirewallServiceStatus(isRunning: true, statusText: "Running");
        Assert.True(vm.IsFirewallServiceRunning);
        Assert.False(vm.ShowFirewallServiceWarning);
    }

    [Fact]
    public void ConfigureRuleCommand_InvokesModalCallbackWithEvent()
    {
        FirewallMonitorEvent? captured = null;
        var vm = new FirewallMonitorViewModel(
            new FakeRuleApplier(),
            openRuleModalCallback: evt => captured = evt);

        var target = new FirewallMonitorEvent
        {
            Id = "m1",
            ProcessName = "chrome.exe",
            Destination = "example.org",
            Port = 443,
            Transport = MonitorTransport.Proxy,
            Decision = MonitorDecision.BlockedDefaultDeny
        };

        vm.ConfigureRuleCommand.Execute(target);

        Assert.NotNull(captured);
        Assert.Equal("chrome.exe", captured!.ProcessName);
        Assert.Equal("example.org", captured.Destination);
    }
}
