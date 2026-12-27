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
        public List<ActiveRuleItem> RulesToReturn { get; } = new();
        public List<(string RuleId, bool IsEnabled)> EnabledUpdates { get; } = new();
        public Exception? UpdateRuleEnabledException { get; set; }

        public Task ApplyRuleAsync(FirewallMonitorRuleRequest request, CancellationToken cancellationToken = default)
        {
            AppliedRequests.Add(request);
            return Task.CompletedTask;
        }

        public Task<IReadOnlyList<ActiveRuleItem>> GetActiveRulesAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<ActiveRuleItem>>(RulesToReturn);

        public Task UpdateRuleEnabledAsync(string ruleId, bool isEnabled, CancellationToken cancellationToken = default)
        {
            if (UpdateRuleEnabledException != null)
            {
                throw UpdateRuleEnabledException;
            }

            EnabledUpdates.Add((ruleId, isEnabled));
            for (int i = 0; i < RulesToReturn.Count; i++)
            {
                if (string.Equals(RulesToReturn[i].RuleId, ruleId, StringComparison.Ordinal))
                {
                    var current = RulesToReturn[i];
                    RulesToReturn[i] = new ActiveRuleItem
                    {
                        RuleId = current.RuleId,
                        Scope = current.Scope,
                        Pattern = current.Pattern,
                        Action = current.Action,
                        Direction = current.Direction,
                        Notes = current.Notes,
                        LanOnly = current.LanOnly,
                        IsEnabled = isEnabled,
                        InheritToChildren = current.InheritToChildren,
                        ExpirationMode = current.ExpirationMode,
                        ExpiresAtUtc = current.ExpiresAtUtc,
                        Origin = current.Origin
                    };
                }
            }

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
    public async Task ConfigureRuleCommand_OpensPresetModalWithEventDetails()
    {
        var vm = new FirewallMonitorViewModel(new FakeRuleApplier());

        var target = new FirewallMonitorEvent
        {
            Id = "m1",
            ProcessName = "chrome.exe",
            Destination = "example.org",
            Port = 443,
            Transport = MonitorTransport.Proxy,
            Decision = MonitorDecision.BlockedDefaultDeny
        };

        await vm.OpenPresetModalAsync(target);

        Assert.True(vm.IsPresetModalVisible);
        Assert.Equal("chrome.exe", vm.PresetProcessName);
        Assert.Equal("example.org", vm.PresetDestination);
        Assert.True(vm.PresetCreateFirewallRule);
        Assert.True(vm.PresetCreateProxyRule);
    }

    [Fact]
    public async Task ActiveRules_SeparatesFirewallRulesFromProxySyncedRules()
    {
        var applier = new FakeRuleApplier();
        applier.RulesToReturn.Add(new ActiveRuleItem { RuleId = "ui-BlackList-1-chrome.exe-example.com", Scope = "chrome.exe", Pattern = "example.com", Action = "Proxy", IsEnabled = true });
        applier.RulesToReturn.Add(new ActiveRuleItem { RuleId = "monitor-123", Scope = "discord.exe", Pattern = "discord.gg", Action = "Direct", IsEnabled = true });

        var vm = new FirewallMonitorViewModel(applier);
        await vm.LoadActiveRulesAsync();

        Assert.Single(vm.ActiveRules);
        Assert.Equal("monitor-123", vm.ActiveRules[0].RuleId);

        vm.ShowProxySyncedRules = true;
        Assert.Equal(2, vm.ActiveRules.Count);
    }

    [Fact]
    public void EditRuleCommand_InvokesEditCallbackWithRule()
    {
        ActiveRuleItem? captured = null;
        var vm = new FirewallMonitorViewModel(
            new FakeRuleApplier(),
            editRuleModalCallback: r => captured = r);

        var rule = new ActiveRuleItem
        {
            RuleId = "fw-1",
            Scope = "app.exe",
            Pattern = "example.com",
            Action = "Block",
            IsEnabled = true
        };

        vm.EditRuleCommand.Execute(rule);

        Assert.NotNull(captured);
        Assert.Equal("fw-1", captured!.RuleId);
        Assert.Equal("app.exe", captured.Scope);
    }

    [Fact]
    public async Task FirewallActionFilter_FiltersByAllowLanOnlyAndBlock()
    {
        var applier = new FakeRuleApplier();
        applier.RulesToReturn.Add(new ActiveRuleItem { RuleId = "fw-1", Scope = "a.exe", Pattern = "*", Action = "Direct", IsEnabled = true });
        applier.RulesToReturn.Add(new ActiveRuleItem { RuleId = "fw-2", Scope = "b.exe", Pattern = "*", Action = "Direct", Notes = "LanOnly", IsEnabled = true });
        applier.RulesToReturn.Add(new ActiveRuleItem { RuleId = "fw-3", Scope = "c.exe", Pattern = "*", Action = "Block", IsEnabled = true });

        var vm = new FirewallMonitorViewModel(applier);
        await vm.LoadActiveRulesAsync();
        Assert.Equal(3, vm.ActiveRules.Count);

        vm.SelectedFirewallActionFilter = "Allow";
        Assert.Single(vm.ActiveRules);
        Assert.Equal("fw-1", vm.ActiveRules[0].RuleId);

        vm.SelectedFirewallActionFilter = "LanOnly";
        Assert.Single(vm.ActiveRules);
        Assert.Equal("fw-2", vm.ActiveRules[0].RuleId);

        vm.SelectedFirewallActionFilter = "Block";
        Assert.Single(vm.ActiveRules);
        Assert.Equal("fw-3", vm.ActiveRules[0].RuleId);
    }

    [Fact]
    public void IngestNewOsConnections_DeduplicatesExistingConnections()
    {
        var vm = new FirewallMonitorViewModel(new FakeRuleApplier());
        var batch1 = new[]
        {
            new FirewallMonitorEvent { ProcessName = "Telegram.exe", Destination = "149.154.167.91", Port = 443, Transport = MonitorTransport.Wfp, Decision = MonitorDecision.AllowedDirect }
        };
        var batch2 = new[]
        {
            new FirewallMonitorEvent { ProcessName = "Telegram.exe", Destination = "149.154.167.91", Port = 443, Transport = MonitorTransport.Wfp, Decision = MonitorDecision.AllowedDirect },
            new FirewallMonitorEvent { ProcessName = "Discord.exe", Destination = "162.159.130.234", Port = 443, Transport = MonitorTransport.Wfp, Decision = MonitorDecision.AllowedDirect }
        };

        vm.IngestNewOsConnections(batch1);
        Assert.Single(vm.FilteredEvents);

        vm.IngestNewOsConnections(batch2);
        Assert.Equal(2, vm.FilteredEvents.Count);
    }

    [Fact]
    public void SelectedProtectionMode_InvokesApplyCallback()
    {
        string? appliedMode = null;
        var vm = new FirewallMonitorViewModel(
            new FakeRuleApplier(),
            setProtectionModeCallback: mode =>
            {
                appliedMode = mode;
                return Task.CompletedTask;
            });

        vm.SelectedProtectionMode = "BlockAll";
        Assert.Equal("BlockAll", appliedMode);
    }

    [Fact]
    public void ActiveOnlyFilter_ShowsOnlyActiveConnections()
    {
        var vm = new FirewallMonitorViewModel(new FakeRuleApplier());
        vm.IngestEvent(new FirewallMonitorEvent { Id = "b1", ProcessName = "a.exe", Destination = "1.1.1.1", IsActiveConnection = false, Decision = MonitorDecision.BlockedWfp });
        vm.IngestEvent(new FirewallMonitorEvent { Id = "a1", ProcessName = "Telegram.exe", Destination = "149.154.167.91", IsActiveConnection = true, Decision = MonitorDecision.AllowedDirect });

        vm.ActiveOnly = true;
        Assert.Single(vm.FilteredEvents);
        Assert.Equal("a1", vm.FilteredEvents[0].Id);
    }

    [Fact]
    public void ReplaceWfpEvents_PreservesActiveOsConnections()
    {
        var vm = new FirewallMonitorViewModel(new FakeRuleApplier());
        vm.IngestNewOsConnections(new[]
        {
            new FirewallMonitorEvent
            {
                Id = "os-tg",
                ProcessName = "Telegram.exe",
                Destination = "149.154.167.41",
                Port = 443,
                Transport = MonitorTransport.Wfp,
                Decision = MonitorDecision.BlockedDefaultDeny,
                IsActiveConnection = true
            }
        });

        vm.ReplaceWfpEvents(new[]
        {
            new FirewallMonitorEvent
            {
                Id = "wfp-block-1",
                ProcessName = "svchost.exe",
                Destination = "8.8.8.8",
                Port = 53,
                Transport = MonitorTransport.Wfp,
                Decision = MonitorDecision.BlockedWfp,
                IsActiveConnection = false
            }
        });

        Assert.Equal(2, vm.FilteredEvents.Count);
        Assert.Contains(vm.FilteredEvents, e => e.ProcessName == "Telegram.exe" && e.IsActiveConnection);
        Assert.Contains(vm.FilteredEvents, e => e.Id == "wfp-block-1");
    }

    [Fact]
    public void BackgroundEventCollection_Accumulates_Proxy_Dns_And_Wfp_Events_With_MaxEvents_Limit()
    {
        var vm = new FirewallMonitorViewModel(new FakeRuleApplier());

        // Simulate background ingestion from TcpProxyService, DnsProxyService, and WFP
        // while no FirewallMonitor UI tab is attached/active.
        for (int i = 0; i < 1005; i++)
        {
            vm.IngestEvent(new FirewallMonitorEvent
            {
                Id = $"proxy-{i}",
                ProcessName = i % 2 == 0 ? "chrome.exe" : "DNS",
                Destination = $"example{i}.com",
                Port = i % 2 == 0 ? 443 : 53,
                Transport = MonitorTransport.Proxy,
                Decision = MonitorDecision.AllowedProxy
            });
        }

        vm.ReplaceWfpEvents(new[]
        {
            new FirewallMonitorEvent
            {
                Id = "wfp-bg-1",
                ProcessName = "curl.exe",
                Destination = "1.1.1.1",
                Port = 443,
                Transport = MonitorTransport.Wfp,
                Decision = MonitorDecision.BlockedWfp,
                IsActiveConnection = false
            }
        });

        Assert.Equal(1001, vm.FilteredEvents.Count);
        Assert.DoesNotContain(vm.FilteredEvents, e => e.Id == "proxy-0");
        Assert.Contains(vm.FilteredEvents, e => e.Id == "proxy-1004");
        Assert.Contains(vm.FilteredEvents, e => e.Id == "wfp-bg-1");
    }

    [Fact]
    public async Task ExecuteAllowEssentialsSafeAsync_ReportsAllAllowedEssentialBinariesInStatus()
    {
        var applier = new FakeRuleApplier();
        applier.RulesToReturn.Add(new ActiveRuleItem { RuleId = "essential-proxycontrol", Scope = "ProxyControl.exe", Pattern = "*", Action = "Direct", IsEnabled = true });
        applier.RulesToReturn.Add(new ActiveRuleItem { RuleId = "essential-sing-box", Scope = "sing-box.exe", Pattern = "*", Action = "Direct", IsEnabled = true });
        applier.RulesToReturn.Add(new ActiveRuleItem { RuleId = "essential-xray", Scope = "xray.exe", Pattern = "*", Action = "Direct", IsEnabled = true });

        bool callbackInvoked = false;
        var vm = new FirewallMonitorViewModel(
            applier,
            allowEssentialsCallback: () =>
            {
                callbackInvoked = true;
                return Task.CompletedTask;
            });

        await vm.ExecuteAllowEssentialsSafeAsync();

        Assert.True(callbackInvoked);
        Assert.Contains("ProxyControl.exe", vm.LastActionStatus, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("sing-box.exe", vm.LastActionStatus, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("xray.exe", vm.LastActionStatus, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task UpdateRuleEnabledAsync_TogglesRuleStateAndUpdatesStatus()
    {
        var applier = new FakeRuleApplier();
        applier.RulesToReturn.Add(new ActiveRuleItem
        {
            RuleId = "fw-toggle-1",
            Scope = "curl.exe",
            Pattern = "example.com",
            Action = "Allow",
            Direction = "Outbound",
            IsEnabled = true
        });

        var vm = new FirewallMonitorViewModel(applier);
        await vm.LoadActiveRulesAsync();
        Assert.True(vm.ActiveRules.Single().IsEnabled);

        await vm.UpdateRuleEnabledAsync("fw-toggle-1", false);
        Assert.Single(applier.EnabledUpdates);
        Assert.Equal(("fw-toggle-1", false), applier.EnabledUpdates[0]);
        Assert.False(vm.ActiveRules.Single().IsEnabled);
        Assert.Contains("example.com", vm.LastActionStatus, StringComparison.OrdinalIgnoreCase);

        await vm.UpdateRuleEnabledAsync("fw-toggle-1", true);
        Assert.Equal(2, applier.EnabledUpdates.Count);
        Assert.Equal(("fw-toggle-1", true), applier.EnabledUpdates[1]);
        Assert.True(vm.ActiveRules.Single().IsEnabled);
    }

    [Fact]
    public async Task UpdateRuleEnabledAsync_WhenApplierThrows_RollsBackStateAndReportsErrorInStatus()
    {
        var applier = new FakeRuleApplier
        {
            UpdateRuleEnabledException = new InvalidOperationException("Simulated toggle failure")
        };
        applier.RulesToReturn.Add(new ActiveRuleItem
        {
            RuleId = "fw-toggle-err",
            Scope = "curl.exe",
            Pattern = "api.example.com",
            Action = "Block",
            Direction = "Outbound",
            IsEnabled = true
        });

        var vm = new FirewallMonitorViewModel(applier);
        await vm.LoadActiveRulesAsync();

        await vm.UpdateRuleEnabledAsync("fw-toggle-err", false);

        Assert.Empty(applier.EnabledUpdates);
        Assert.True(vm.ActiveRules.Single().IsEnabled);
        Assert.Contains("Simulated toggle failure", vm.LastActionStatus, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task UpdateRuleEnabledAsync_NoOpWhenStateUnchanged()
    {
        var applier = new FakeRuleApplier();
        applier.RulesToReturn.Add(new ActiveRuleItem
        {
            RuleId = "fw-toggle-noop",
            Scope = "curl.exe",
            Pattern = "*",
            Action = "Allow",
            Direction = "Both",
            IsEnabled = true
        });

        var vm = new FirewallMonitorViewModel(applier);
        await vm.LoadActiveRulesAsync();

        await vm.UpdateRuleEnabledAsync("fw-toggle-noop", true);

        Assert.Empty(applier.EnabledUpdates);
    }
}
