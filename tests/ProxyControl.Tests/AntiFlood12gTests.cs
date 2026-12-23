using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using ProxyControl.Contracts;
using ProxyControl.Diagnostics;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Services;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

public sealed class AntiFlood12gTests
{
    private sealed class FakeMonitorRuleApplier : IFirewallMonitorRuleApplier
    {
        public List<FirewallMonitorRuleRequest> AppliedRequests { get; } = new();
        public Task ApplyRuleAsync(FirewallMonitorRuleRequest request, CancellationToken cancellationToken = default)
        {
            AppliedRequests.Add(request);
            return Task.CompletedTask;
        }
    }

    private sealed class MinimalLifecycleOps : ILifecycleSystemOperations
    {
        public bool IsAdministrator => false;
        public void DisableSafetyNet() { }
        public void RestoreSystemProxy() { }
        public void RestoreSystemDnsIfManagedByProxyControl() { }
        public void FlushSystemDnsCache() { }
        public void StopOrphanedManagedProcesses() { }
        public Task CleanupFirewallServiceAndWfpAsync() => Task.CompletedTask;
        public Task RemoveTunAdaptersAsync() => Task.CompletedTask;
        public bool RestoreHostsBaselineFallback() => false;
        public Task<ExitWfpPromptResult> ShowWfpExitPromptAsync(CancellationToken cancellationToken = default) => Task.FromResult(new ExitWfpPromptResult(ExitWfpChoice.DisableWfpAndExit));
        public Task<bool> ShowWfpCleanupFailurePromptAsync(string sanitizedError, CancellationToken cancellationToken = default) => Task.FromResult(false);
        public void ShutdownApplication() { }
        public bool RestartAsAdmin() => false;
        public Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default)
            => Task.FromResult("Running");
    }

    private static void CleanupTempDir(string dir)
    {
        try
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
    [Fact]
    public void PerAppQuotaRingBuffer_WhenNoisyAppFloods_PreservesOtherAppsEntries()
    {
        var buffer = new PerAppQuotaRingBuffer<string>(capacity: 50);

        for (int i = 0; i < 5; i++)
        {
            buffer.Add("chrome.exe", $"chrome-{i}");
            buffer.Add("discord.exe", $"discord-{i}");
        }

        for (int i = 0; i < 500; i++)
        {
            buffer.Add("noisy.exe", $"noisy-{i}");
        }

        var items = buffer.ToListOldestFirst();
        Assert.Equal(50, items.Count);
        Assert.Equal(5, items.Count(x => x.StartsWith("chrome-", StringComparison.Ordinal)));
        Assert.Equal(5, items.Count(x => x.StartsWith("discord-", StringComparison.Ordinal)));
        Assert.Equal(40, items.Count(x => x.StartsWith("noisy-", StringComparison.Ordinal)));
        Assert.Contains("noisy-499", items);
        Assert.DoesNotContain("noisy-0", items);
    }

    [Fact]
    public void PerAppQuotaRingBuffer_WhenQuietAppArrivesAfterFlood_EvictsFromNoisiestApp()
    {
        var buffer = new PerAppQuotaRingBuffer<string>(capacity: 20);

        for (int i = 0; i < 100; i++)
        {
            buffer.Add("noisy.exe", $"noisy-{i}");
        }

        for (int i = 0; i < 4; i++)
        {
            buffer.Add("curl.exe", $"curl-{i}");
        }

        var items = buffer.ToListNewestFirst();
        Assert.Equal(20, items.Count);
        Assert.Equal(4, items.Count(x => x.StartsWith("curl-", StringComparison.Ordinal)));
        Assert.Equal(16, items.Count(x => x.StartsWith("noisy-", StringComparison.Ordinal)));
        Assert.Equal("curl-3", items[0]);
    }

    [Fact]
    public void HideDuplicates_DefaultsToTrue_PersistsAcrossRestart_AndSyncsBetweenMainAndMonitor()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12g-cfg-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string settingsPath = Path.Combine(tempDir, "settings.json");
            File.WriteAllText(settingsPath, """{"Config":{"UseAdvancedLogFilters":false}}""");

            var coord1 = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient("nonexistent-12g-cfg-1", "Test12g", "4.0.0"),
                new InMemoryDiagnosticSink());
            var vm1 = new MainViewModel(coord1, new SettingsService(settingsPath), new MinimalLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                Assert.True(vm1.HideDuplicates);
                Assert.True(vm1.FirewallMonitorVm.HideDuplicates);

                vm1.FirewallMonitorVm.HideDuplicates = false;
                Assert.False(vm1.HideDuplicates);
                Assert.True(vm1.SaveSettingsCore());
            }
            finally
            {
                vm1.Cleanup();
                coord1.Dispose();
            }

            var coord2 = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient("nonexistent-12g-cfg-2", "Test12g", "4.0.0"),
                new InMemoryDiagnosticSink());
            var vm2 = new MainViewModel(coord2, new SettingsService(settingsPath), new MinimalLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                Assert.False(vm2.HideDuplicates);
                Assert.False(vm2.FirewallMonitorVm.HideDuplicates);
            }
            finally
            {
                vm2.Cleanup();
                coord2.Dispose();
            }
        }
        finally
        {
            CleanupTempDir(tempDir);
        }
    }

    [Fact]
    public void FirewallMonitor_HideDuplicates_Aggregates500IdenticalEventsIntoSingleRowWithLatestTimestamp()
    {
        var vm = new FirewallMonitorViewModel(new FakeMonitorRuleApplier());
        Assert.True(vm.HideDuplicates);

        var baseTime = new DateTimeOffset(2026, 12, 10, 10, 0, 0, TimeSpan.Zero);
        for (int i = 0; i < 500; i++)
        {
            vm.EnqueueEvent(new FirewallMonitorEvent
            {
                Id = $"dup-{i}",
                TimestampUtc = baseTime.AddSeconds(i),
                ProcessName = "chrome.exe",
                Destination = "telemetry.example.com",
                Port = 443,
                Transport = MonitorTransport.Proxy,
                Decision = MonitorDecision.AllowedProxy,
                RuleIdOrReason = "allow-proxy"
            });
        }

        // Same process + host/port, different transport -> must stay a separate entry
        vm.EnqueueEvent(new FirewallMonitorEvent
        {
            Id = "diff-transport",
            TimestampUtc = baseTime.AddSeconds(10),
            ProcessName = "chrome.exe",
            Destination = "telemetry.example.com",
            Port = 443,
            Transport = MonitorTransport.Tun,
            Decision = MonitorDecision.AllowedProxy,
            RuleIdOrReason = "allow-tun"
        });

        vm.FlushPendingEvents();

        Assert.Equal(2, vm.FilteredEvents.Count);
        var aggregated = vm.FilteredEvents.First(e => e.Transport == MonitorTransport.Proxy);
        Assert.Equal(500, aggregated.RepeatCount);
        Assert.Equal("×500", aggregated.RepeatCountDisplay);
        Assert.True(aggregated.HasMultipleOccurrences);
        Assert.Equal(baseTime.AddSeconds(499), aggregated.TimestampUtc);
        Assert.Equal(baseTime.AddSeconds(499).ToLocalTime().ToString("HH:mm:ss"), aggregated.TimeText);

        var other = vm.FilteredEvents.First(e => e.Transport == MonitorTransport.Tun);
        Assert.Equal(1, other.RepeatCount);
        Assert.Equal(string.Empty, other.RepeatCountDisplay);
        Assert.False(other.HasMultipleOccurrences);

        // Switching to raw mode shows raw events without mutating their RepeatCount
        vm.HideDuplicates = false;
        Assert.Equal(501, vm.FilteredEvents.Count);
        Assert.All(vm.FilteredEvents, e => Assert.Equal(1, e.RepeatCount));

        // Switching back restores ×500
        vm.HideDuplicates = true;
        Assert.Equal(2, vm.FilteredEvents.Count);
        Assert.Equal(500, vm.FilteredEvents.First(e => e.Transport == MonitorTransport.Proxy).RepeatCount);
    }

    [Fact]
    public void FirewallMonitor_RawMode_AppliesPerAppQuotaToProtectQuietAppsFromNoisyFlood()
    {
        var vm = new FirewallMonitorViewModel(new FakeMonitorRuleApplier())
        {
            HideDuplicates = false
        };

        var baseTime = DateTimeOffset.UtcNow;
        for (int i = 0; i < 10; i++)
        {
            vm.IngestEvent(new FirewallMonitorEvent
            {
                Id = $"q1-{i}",
                TimestampUtc = baseTime.AddMilliseconds(i),
                ProcessName = "quiet1.exe",
                Destination = $"q1-{i}.org",
                Port = 443,
                Transport = MonitorTransport.Proxy,
                Decision = MonitorDecision.AllowedProxy
            });
            vm.IngestEvent(new FirewallMonitorEvent
            {
                Id = $"q2-{i}",
                TimestampUtc = baseTime.AddMilliseconds(i),
                ProcessName = "quiet2.exe",
                Destination = $"q2-{i}.org",
                Port = 443,
                Transport = MonitorTransport.Proxy,
                Decision = MonitorDecision.AllowedDirect
            });
        }

        for (int i = 0; i < 1500; i++)
        {
            vm.EnqueueEvent(new FirewallMonitorEvent
            {
                Id = $"noisy-{i}",
                TimestampUtc = baseTime.AddMilliseconds(100 + i),
                ProcessName = "noisy.exe",
                Destination = $"flood-{i}.net",
                Port = 80,
                Transport = MonitorTransport.Wfp,
                Decision = MonitorDecision.BlockedWfp
            });
        }

        vm.FlushPendingEvents();

        Assert.Equal(1000, vm.FilteredEvents.Count);
        Assert.Equal(10, vm.FilteredEvents.Count(e => e.ProcessName == "quiet1.exe"));
        Assert.Equal(10, vm.FilteredEvents.Count(e => e.ProcessName == "quiet2.exe"));
        Assert.Equal(980, vm.FilteredEvents.Count(e => e.ProcessName == "noisy.exe"));
    }

    [Fact]
    public void FirewallMonitor_HideDuplicates_AggregatesWfpSnapshotWithoutDoubleCountingAcrossPolls()
    {
        var vm = new FirewallMonitorViewModel(new FakeMonitorRuleApplier());
        var baseTime = new DateTimeOffset(2026, 12, 10, 11, 0, 0, TimeSpan.Zero);

        var snapshot = Enumerable.Range(0, 50)
            .Select(i => new FirewallMonitorEvent
            {
                Id = $"wfp-{i}",
                TimestampUtc = baseTime.AddSeconds(i),
                ProcessName = "curl.exe",
                Destination = "1.1.1.1",
                Port = 443,
                Transport = MonitorTransport.Wfp,
                Decision = MonitorDecision.BlockedWfp,
                RuleIdOrReason = "default-deny"
            })
            .ToList();

        vm.EnqueueWfpEventsSnapshot(snapshot);
        vm.FlushPendingEvents();

        Assert.Single(vm.FilteredEvents);
        Assert.Equal(50, vm.FilteredEvents[0].RepeatCount);
        Assert.Equal(baseTime.AddSeconds(49), vm.FilteredEvents[0].TimestampUtc);

        // Next poll returns the same 50 WFP events -> must still be ×50, not ×100
        vm.EnqueueWfpEventsSnapshot(snapshot);
        vm.FlushPendingEvents();

        Assert.Single(vm.FilteredEvents);
        Assert.Equal(50, vm.FilteredEvents[0].RepeatCount);
    }

    [Fact]
    public void FirewallMonitor_HideProcess_FiltersFeedWithoutTouchingRules_AndSupportsUnhideAndReset()
    {
        var applier = new FakeMonitorRuleApplier();
        var vm = new FirewallMonitorViewModel(applier);
        var now = DateTimeOffset.UtcNow;

        var noisyEvt = new FirewallMonitorEvent
        {
            Id = "n1",
            TimestampUtc = now,
            ProcessName = "telemetry.exe",
            Destination = "vortex.data.microsoft.com",
            Port = 443,
            Transport = MonitorTransport.Wfp,
            Decision = MonitorDecision.BlockedWfp
        };
        var chromeEvt = new FirewallMonitorEvent
        {
            Id = "c1",
            TimestampUtc = now.AddSeconds(-1),
            ProcessName = "chrome.exe",
            Destination = "example.com",
            Port = 443,
            Transport = MonitorTransport.Proxy,
            Decision = MonitorDecision.AllowedProxy
        };

        vm.IngestEvent(noisyEvt);
        vm.IngestEvent(chromeEvt);
        Assert.Equal(2, vm.FilteredEvents.Count);
        Assert.False(vm.HasHiddenProcesses);

        // Hide via SelectedEvent or explicit command parameter
        vm.SelectedEvent = noisyEvt;
        vm.HideProcessCommand.Execute(null);

        Assert.True(vm.HasHiddenProcesses);
        Assert.Contains("telemetry.exe", vm.HiddenProcesses);
        Assert.Single(vm.FilteredEvents);
        Assert.Equal("chrome.exe", vm.FilteredEvents[0].ProcessName);
        Assert.Empty(applier.AppliedRequests); // Never modifies firewall rules

        // New events from hidden process continue to be buffered but hidden from view
        vm.IngestEvent(new FirewallMonitorEvent
        {
            Id = "n2",
            TimestampUtc = now.AddSeconds(5),
            ProcessName = "telemetry.exe",
            Destination = "vortex.data.microsoft.com",
            Port = 443,
            Transport = MonitorTransport.Wfp,
            Decision = MonitorDecision.BlockedWfp
        });
        Assert.Single(vm.FilteredEvents);

        // Unhide restores the buffered (and aggregated ×2) events
        vm.UnhideProcessCommand.Execute("telemetry.exe");
        Assert.False(vm.HasHiddenProcesses);
        Assert.Equal(2, vm.FilteredEvents.Count);
        Assert.Equal(2, vm.FilteredEvents.First(e => e.ProcessName == "telemetry.exe").RepeatCount);

        // Hide again and clear all
        vm.HideProcessCommand.Execute(noisyEvt);
        Assert.Single(vm.FilteredEvents);
        vm.ClearHiddenProcessesCommand.Execute(null);
        Assert.False(vm.HasHiddenProcesses);
        Assert.Equal(2, vm.FilteredEvents.Count);
        Assert.Empty(applier.AppliedRequests);
    }

    [Fact]
    public void MainViewModel_ConnectionLogs_HideDuplicates_Aggregates500IdenticalLogsIntoSingleRowWithLatestTime()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12g-logs-dup-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient("nonexistent-12g-logs-dup", "Test12g", "4.0.0"),
                new InMemoryDiagnosticSink());
            var vm = new MainViewModel(coord, new SettingsService(Path.Combine(tempDir, "settings.json")), new MinimalLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                Assert.True(vm.HideDuplicates);
                var baseTime = new DateTimeOffset(2026, 12, 10, 12, 0, 0, TimeSpan.Zero);

                for (int i = 0; i < 500; i++)
                {
                    var ts = baseTime.AddSeconds(i);
                    vm.OnLogReceived(new ConnectionLog
                    {
                        TimestampUtc = ts,
                        Time = ts.ToString("HH:mm:ss"),
                        ProcessName = "chrome.exe",
                        Host = "api.example.com:443",
                        Result = "Proxied",
                        Type = TrafficType.HTTPS
                    });
                }

                vm.OnLogReceived(new ConnectionLog
                {
                    TimestampUtc = baseTime.AddSeconds(5),
                    Time = baseTime.AddSeconds(5).ToString("HH:mm:ss"),
                    ProcessName = "chrome.exe",
                    Host = "api.example.com:443",
                    Result = "Proxied",
                    Type = TrafficType.TCP
                });

                vm.FlushPendingBatch();

                Assert.Equal(2, vm.Logs.Count);
                var agg = vm.Logs.First(l => l.Type == TrafficType.HTTPS);
                Assert.Equal(500, agg.RepeatCount);
                Assert.Equal("×500", agg.RepeatCountDisplay);
                Assert.True(agg.HasMultipleOccurrences);
                Assert.Equal(baseTime.AddSeconds(499).ToString("HH:mm:ss"), agg.Time);

                // Toggle to raw mode -> shows raw logs with RepeatCount = 1
                vm.HideDuplicates = false;
                Assert.Equal(501, vm.Logs.Count);
                Assert.All(vm.Logs, l => Assert.Equal(1, l.RepeatCount));

                // Toggle back -> restores ×500
                vm.HideDuplicates = true;
                Assert.Equal(2, vm.Logs.Count);
                Assert.Equal(500, vm.Logs.First(l => l.Type == TrafficType.HTTPS).RepeatCount);
            }
            finally
            {
                vm.Cleanup();
                coord.Dispose();
            }
        }
        finally
        {
            CleanupTempDir(tempDir);
        }
    }

    [Fact]
    public void MainViewModel_ConnectionLogs_RawMode_AppliesPerAppQuotaWhenNoisyProcessFloods()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12g-logs-quota-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient("nonexistent-12g-logs-quota", "Test12g", "4.0.0"),
                new InMemoryDiagnosticSink());
            var vm = new MainViewModel(coord, new SettingsService(Path.Combine(tempDir, "settings.json")), new MinimalLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                vm.HideDuplicates = false;
                var baseTime = DateTimeOffset.UtcNow;

                for (int i = 0; i < 10; i++)
                {
                    vm.OnLogReceived(new ConnectionLog
                    {
                        TimestampUtc = baseTime.AddMilliseconds(i),
                        Time = "12:00:00",
                        ProcessName = "quiet.exe",
                        Host = $"quiet-{i}.com:443",
                        Result = "Direct",
                        Type = TrafficType.HTTPS
                    });
                }

                for (int i = 0; i < 3000; i++)
                {
                    vm.OnLogReceived(new ConnectionLog
                    {
                        TimestampUtc = baseTime.AddMilliseconds(100 + i),
                        Time = "12:00:01",
                        ProcessName = "noisy.exe",
                        Host = $"flood-{i}.example.net:443",
                        Result = "Blocked",
                        Type = TrafficType.TCP
                    });
                }

                vm.FlushPendingBatch();

                Assert.Equal(2500, vm.Logs.Count);
                Assert.Equal(10, vm.Logs.Count(l => l.ProcessName == "quiet.exe"));
                Assert.Equal(2490, vm.Logs.Count(l => l.ProcessName == "noisy.exe"));
            }
            finally
            {
                vm.Cleanup();
                coord.Dispose();
            }
        }
        finally
        {
            CleanupTempDir(tempDir);
        }
    }

    [Fact]
    public void MainViewModel_HideProcessFromFeed_FiltersLogsAndMonitor_PersistsAndPreservesRules()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12g-logs-hide-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string settingsPath = Path.Combine(tempDir, "settings.json");
            var coord1 = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient("nonexistent-12g-logs-hide-1", "Test12g", "4.0.0"),
                new InMemoryDiagnosticSink());
            var vm1 = new MainViewModel(coord1, new SettingsService(settingsPath), new MinimalLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                vm1.RulesList.Add(new TrafficRule
                {
                    GroupName = "Test",
                    TargetApps = new List<string> { "telemetry.exe" },
                    TargetHosts = new List<string> { "*" },
                    Action = RuleAction.Block,
                    IsEnabled = true
                });

                var telemetryLog = new ConnectionLog
                {
                    Time = "12:00:00",
                    ProcessName = "telemetry.exe",
                    Host = "vortex.example.com:443",
                    Result = "Blocked",
                    Type = TrafficType.HTTPS
                };
                vm1.OnLogReceived(telemetryLog);
                vm1.OnLogReceived(new ConnectionLog
                {
                    Time = "12:00:01",
                    ProcessName = "chrome.exe",
                    Host = "github.com:443",
                    Result = "Proxied",
                    Type = TrafficType.HTTPS
                });
                vm1.FlushPendingBatch();

                Assert.Equal(2, vm1.LogsView.Cast<ConnectionLog>().Count());
                Assert.Equal(2, vm1.FirewallMonitorVm.FilteredEvents.Count);

                vm1.HideProcessFromFeedCommand.Execute(telemetryLog);

                Assert.True(vm1.HasHiddenProcesses);
                Assert.Contains("telemetry.exe", vm1.HiddenProcesses);
                Assert.Contains("telemetry.exe", vm1.FirewallMonitorVm.HiddenProcesses);
                Assert.Single(vm1.LogsView.Cast<ConnectionLog>());
                Assert.Equal("chrome.exe", vm1.LogsView.Cast<ConnectionLog>().Single().ProcessName);
                Assert.Single(vm1.FirewallMonitorVm.FilteredEvents);
                Assert.Equal("chrome.exe", vm1.FirewallMonitorVm.FilteredEvents[0].ProcessName);

                // Rules untouched
                Assert.Single(vm1.RulesList);
                Assert.Equal(RuleAction.Block, vm1.RulesList[0].Action);

                Assert.True(vm1.SaveSettingsCore());
            }
            finally
            {
                vm1.Cleanup();
                coord1.Dispose();
            }

            // Reload and verify hidden processes persisted and unhide/reset works
            var coord2 = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient("nonexistent-12g-logs-hide-2", "Test12g", "4.0.0"),
                new InMemoryDiagnosticSink());
            var vm2 = new MainViewModel(coord2, new SettingsService(settingsPath), new MinimalLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                Assert.True(vm2.HasHiddenProcesses);
                Assert.Contains("telemetry.exe", vm2.HiddenProcesses);
                Assert.Contains("telemetry.exe", vm2.FirewallMonitorVm.HiddenProcesses);

                vm2.OnLogReceived(new ConnectionLog
                {
                    Time = "12:05:00",
                    ProcessName = "telemetry.exe",
                    Host = "vortex.example.com:443",
                    Result = "Blocked",
                    Type = TrafficType.HTTPS
                });
                vm2.FlushPendingBatch();
                Assert.Empty(vm2.LogsView.Cast<ConnectionLog>());

                vm2.UnhideProcessFromFeedCommand.Execute("telemetry.exe");
                Assert.False(vm2.HasHiddenProcesses);
                Assert.Single(vm2.LogsView.Cast<ConnectionLog>());
            }
            finally
            {
                vm2.Cleanup();
                coord2.Dispose();
            }
        }
        finally
        {
            CleanupTempDir(tempDir);
        }
    }

    [Fact]
    public void Views_And_Resources_ExposeHideDuplicates_RepeatCount_And_HideProcessControls()
    {
        var dir = AppContext.BaseDirectory;
        while (!string.IsNullOrEmpty(dir) && !File.Exists(Path.Combine(dir, "ProxyControl.Next.sln")))
        {
            dir = Directory.GetParent(dir)?.FullName ?? string.Empty;
        }
        Assert.False(string.IsNullOrEmpty(dir));

        string fwMonitorXaml = File.ReadAllText(Path.Combine(dir, "ProxyControl", "Views", "FirewallMonitorView.xaml"));
        string mainWindowXaml = File.ReadAllText(Path.Combine(dir, "ProxyControl", "MainWindow.xaml"));
        string enResx = File.ReadAllText(Path.Combine(dir, "ProxyControl", "Resources", "Strings.resx"));
        string ruResx = File.ReadAllText(Path.Combine(dir, "ProxyControl", "Resources", "Strings.ru.resx"));

        Assert.Contains("HideDuplicates", fwMonitorXaml, StringComparison.Ordinal);
        Assert.Contains("RepeatCountDisplay", fwMonitorXaml, StringComparison.Ordinal);
        Assert.Contains("HideProcessCommand", fwMonitorXaml, StringComparison.Ordinal);
        Assert.Contains("UnhideProcessCommand", fwMonitorXaml, StringComparison.Ordinal);
        Assert.Contains("ClearHiddenProcessesCommand", fwMonitorXaml, StringComparison.Ordinal);

        Assert.Contains("HideDuplicates", mainWindowXaml, StringComparison.Ordinal);
        Assert.Contains("RepeatCountDisplay", mainWindowXaml, StringComparison.Ordinal);
        Assert.Contains("HideProcessFromFeedCommand", mainWindowXaml, StringComparison.Ordinal);
        Assert.Contains("UnhideProcessFromFeedCommand", mainWindowXaml, StringComparison.Ordinal);
        Assert.Contains("ClearHiddenProcessesFromFeedCommand", mainWindowXaml, StringComparison.Ordinal);

        string[] requiredKeys =
        [
            "Loc_Logs_HideDuplicates",
            "Loc_Logs_HideDuplicatesTooltip",
            "Loc_Logs_HideProcess",
            "Loc_Logs_HideProcessTooltip",
            "Loc_Logs_HiddenProcessesFormat",
            "Loc_Logs_HiddenProcessesTitle",
            "Loc_Logs_ShowProcess",
            "Loc_Logs_ResetHiddenProcesses",
            "Fw_HideDuplicates",
            "Fw_HideDuplicatesTooltip",
            "Fw_HideProcessButton",
            "Fw_HideProcessTooltip",
            "Fw_HideProcessShort",
            "Fw_HiddenProcessesFormat",
            "Fw_HiddenProcessesTitle",
            "Fw_ShowProcessButton",
            "Fw_ResetHiddenButton",
            "Fw_CountColumnHeader"
        ];

        foreach (string key in requiredKeys)
        {
            Assert.Contains($"name=\"{key}\"", enResx, StringComparison.Ordinal);
            Assert.Contains($"name=\"{key}\"", ruResx, StringComparison.Ordinal);
        }
    }

    private sealed class FakeWfpEventsCoordinator : INetworkCoordinator
    {
        private readonly IReadOnlyList<BlockedConnectionEventDto> _events;
        public FakeWfpEventsCoordinator(IReadOnlyList<BlockedConnectionEventDto> events) => _events = events;

        public event Action? PolicyChanged { add { } remove { } }
        public int LocalProxyPort { get; set; } = 8000;
        public int LocalDnsPort => 5353;
        public RuleApplicationMode RuleApplicationMode { get; set; }
        public bool HasActivePolicy => false;
        public FirewallMode ActiveProtectionMode => FirewallMode.Normal;
        public int? GetActiveCoreSocksPort() => null;
        public string? GetActiveCoreAuthPassword() => null;
        public Task<PolicyStateEnvelopeDto> InitializeAsync(CancellationToken cancellationToken = default) => Task.FromResult(new PolicyStateEnvelopeDto());
        public Task<PolicyStateEnvelopeDto> GetPolicyStateAsync(CancellationToken cancellationToken = default) => Task.FromResult(new PolicyStateEnvelopeDto());
        public Task<PolicyStateEnvelopeDto> SaveDraftAsync(PolicySaveRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new PolicyStateEnvelopeDto());
        public Task<PolicyApplyResponseDto> ApplyAndRestartAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new PolicyApplyResponseDto { Success = true });
        public Task<PolicyApplyResponseDto> ApplyFirewallOnlyAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new PolicyApplyResponseDto { Success = true });
        public CoordinatorSimulationResultDto EvaluateConnection(PolicySimulateRequestDto request) => new();
        public string EvaluateDomainAction(string domain) => "Block";
        public Task<CoordinatorActionResultDto> ImportShareUriAsync(ImportUriRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto());
        public Task<CoordinatorActionResultDto> ImportSubscriptionAsync(ImportSubscriptionRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto());
        public Task<CoordinatorActionResultDto> AddAndFetchSubscriptionUrlAsync(AddSubscriptionUrlRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto());
        public Task<CoordinatorActionResultDto> RefreshAllSubscriptionsAsync(string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto());
        public Task<PolicyStateEnvelopeDto> StopProtectionAsync(ProtectionStopRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new PolicyStateEnvelopeDto());
        public Task<NetworkServiceStatusDto> GetStatusAsync(string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new NetworkServiceStatusDto());
        public Task<IReadOnlyList<BlockedConnectionEventDto>> GetBlockedEventsAsync(CancellationToken cancellationToken = default) => Task.FromResult(_events);
        public Task<IReadOnlyList<CoreConnectionLogDto>> GetRecentCoreConnectionLogsAsync(long afterSequence = 0, DateTimeOffset? sinceUtc = null, CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyList<CoreConnectionLogDto>>(Array.Empty<CoreConnectionLogDto>());
        public Task RecordBlockedEventAsync(BlockedConnectionEventDto blockedEvent, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task<HostsStatusDto?> GetHostsStatusAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> ApproveHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> SetHostsPolicyAsync(SetHostsPolicyRequestDto request, CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RestoreHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> TemporaryUnlockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RelockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public void Dispose() { }
    }

    [Fact]
    public async Task MainViewModel_RefreshWfpBlockedEvents_PreservesLatestTimestampAndChronologicalOrder()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12g-wfp-ts-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var oldestWfp = new DateTimeOffset(2026, 12, 10, 8, 0, 0, TimeSpan.Zero);
            var latestWfp = new DateTimeOffset(2026, 12, 10, 8, 5, 30, TimeSpan.Zero);
            var newerProxy = new DateTimeOffset(2026, 12, 10, 8, 10, 0, TimeSpan.Zero);

            var coord = new FakeWfpEventsCoordinator(new[]
            {
                new BlockedConnectionEventDto
                {
                    TimestampUtc = oldestWfp,
                    AppId = "curl.exe",
                    Destination = "1.1.1.1",
                    Port = 443,
                    ReasonCode = "DefaultDeny"
                },
                new BlockedConnectionEventDto
                {
                    TimestampUtc = latestWfp,
                    AppId = "curl.exe",
                    Destination = "1.1.1.1",
                    Port = 443,
                    ReasonCode = "DefaultDeny"
                }
            });

            var vm = new MainViewModel(coord, new SettingsService(Path.Combine(tempDir, "settings.json")), new MinimalLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                vm.OnLogReceived(new ConnectionLog
                {
                    TimestampUtc = newerProxy,
                    Time = newerProxy.ToLocalTime().ToString("HH:mm:ss"),
                    ProcessName = "chrome.exe",
                    Host = "github.com:443",
                    Result = "Proxied",
                    Type = TrafficType.HTTPS
                });

                await vm.RefreshWfpBlockedEventsAsync();
                vm.FlushPendingBatch();

                Assert.Equal(2, vm.Logs.Count);
                Assert.Equal("chrome.exe", vm.Logs[0].ProcessName); // Newer proxy log must be above older WFP log
                var wfpLog = vm.Logs[1];
                Assert.Equal("curl.exe", wfpLog.ProcessName);
                Assert.Equal(2, wfpLog.RepeatCount);
                Assert.Equal(latestWfp, wfpLog.TimestampUtc);
                Assert.Equal(latestWfp.ToLocalTime().ToString("HH:mm:ss"), wfpLog.Time);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            CleanupTempDir(tempDir);
        }
    }
}
