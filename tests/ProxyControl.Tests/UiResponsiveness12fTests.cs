using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Xml.Linq;
using ProxyControl.Contracts;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Services;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

public sealed class UiResponsiveness12fTests
{
    private sealed class FakeRuleApplier : IFirewallMonitorRuleApplier
    {
        public Task ApplyRuleAsync(FirewallMonitorRuleRequest request, CancellationToken cancellationToken = default)
            => Task.CompletedTask;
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

    private static string FindRepoRoot()
    {
        var dir = AppContext.BaseDirectory;
        while (!string.IsNullOrEmpty(dir))
        {
            if (File.Exists(Path.Combine(dir, "ProxyControl.Next.sln")))
                return dir;
            dir = Directory.GetParent(dir)?.FullName ?? string.Empty;
        }
        throw new DirectoryNotFoundException("Could not locate ProxyControl.Next.sln");
    }

    [Fact]
    public async Task FirewallMonitor_BatchOf600ConcurrentEvents_RecalculatesFilterAtMostOncePerBatch()
    {
        var vm = new FirewallMonitorViewModel(new FakeRuleApplier());
        int collectionChangedCount = 0;
        ((INotifyCollectionChanged)vm.FilteredEvents).CollectionChanged += (_, _) => collectionChangedCount++;

        var tasks = Enumerable.Range(0, 6).Select(worker => Task.Run(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                int idx = worker * 100 + i;
                vm.EnqueueEvent(new FirewallMonitorEvent
                {
                    Id = $"evt-{idx}",
                    TimestampUtc = DateTimeOffset.UtcNow.AddMilliseconds(idx),
                    ProcessName = $"app{worker}.exe",
                    Destination = $"host{idx}.example.com",
                    Port = 443,
                    Transport = MonitorTransport.Proxy,
                    Decision = MonitorDecision.AllowedProxy,
                    RuleIdOrReason = "allow-proxy"
                });
            }
        }));
        await Task.WhenAll(tasks);

        Assert.Equal(0, vm.FilterRecalculationCount);
        Assert.Equal(0, collectionChangedCount);
        Assert.Empty(vm.FilteredEvents);

        vm.FlushPendingEvents();

        Assert.Equal(1, vm.FilterRecalculationCount);
        Assert.True(collectionChangedCount <= 1, $"Expected <= 1 collection change notification, got {collectionChangedCount}");
        Assert.Equal(600, vm.FilteredEvents.Count);
    }

    [Fact]
    public void FirewallMonitor_WhenUiUpdatesPaused_BuffersEventsWithoutRedraw_AndFlushesOnResume()
    {
        var vm = new FirewallMonitorViewModel(new FakeRuleApplier());
        int collectionChangedCount = 0;
        ((INotifyCollectionChanged)vm.FilteredEvents).CollectionChanged += (_, _) => collectionChangedCount++;

        vm.SetUiUpdatesPaused(true);

        for (int i = 0; i < 550; i++)
        {
            vm.EnqueueEvent(new FirewallMonitorEvent
            {
                Id = $"paused-{i}",
                TimestampUtc = DateTimeOffset.UtcNow.AddMilliseconds(i),
                ProcessName = "curl.exe",
                Destination = $"site{i}.org",
                Port = 443,
                Transport = MonitorTransport.Wfp,
                Decision = MonitorDecision.BlockedWfp,
                RuleIdOrReason = "default-deny"
            });
        }

        vm.FlushPendingEvents();
        Assert.Equal(0, vm.FilterRecalculationCount);
        Assert.Equal(0, collectionChangedCount);
        Assert.Empty(vm.FilteredEvents);

        vm.SetUiUpdatesPaused(false);
        Assert.Equal(1, vm.FilterRecalculationCount);
        Assert.Equal(1, collectionChangedCount);
        Assert.Equal(550, vm.FilteredEvents.Count);
    }

    [Fact]
    public void MainViewModel_BatchOf600ConnectionLogs_UpdatesLogsAndMonitorInSingleBatch_AndRespectsPause()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12f-mvm-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient("nonexistent-12f-pipe", "Test12f", "4.0.0"),
                new InMemoryDiagnosticSink());
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new MinimalLifecycleOps(), skipStartupSideEffects: true);

            try
            {
                Assert.InRange(vm.UiBatchIntervalMs, 250, 300);

                int logsCollectionChanges = 0;
                int monitorCollectionChanges = 0;
                ((INotifyCollectionChanged)vm.Logs).CollectionChanged += (_, _) => logsCollectionChanges++;
                ((INotifyCollectionChanged)vm.FirewallMonitorVm.FilteredEvents).CollectionChanged += (_, _) => monitorCollectionChanges++;

                for (int i = 0; i < 600; i++)
                {
                    vm.OnLogReceived(new ConnectionLog
                    {
                        Time = "12:00:00",
                        ProcessName = "chrome.exe",
                        Host = $"node{i}.example.net:443",
                        Result = "Proxied",
                        Type = TrafficType.HTTPS
                    });
                }

                vm.FlushPendingBatch();

                Assert.Equal(1, logsCollectionChanges);
                Assert.Equal(1, vm.FirewallMonitorVm.FilterRecalculationCount);
                Assert.Equal(1, monitorCollectionChanges);
                Assert.Equal(600, vm.Logs.Count);
                Assert.Equal(600, vm.FirewallMonitorVm.FilteredEvents.Count);

                vm.SetUiUpdatesPaused(true);
                for (int i = 0; i < 500; i++)
                {
                    vm.OnLogReceived(new ConnectionLog
                    {
                        Time = "12:01:00",
                        ProcessName = "firefox.exe",
                        Host = $"paused{i}.example.net:443",
                        Result = "Direct",
                        Type = TrafficType.HTTPS
                    });
                }

                vm.FlushPendingBatch();

                Assert.Equal(1, logsCollectionChanges);
                Assert.Equal(1, vm.FirewallMonitorVm.FilterRecalculationCount);
                Assert.Equal(600, vm.Logs.Count);

                vm.SetUiUpdatesPaused(false);
                Assert.Equal(2, logsCollectionChanges);
                Assert.Equal(2, vm.FirewallMonitorVm.FilterRecalculationCount);
                Assert.Equal(1100, vm.Logs.Count);
                Assert.Equal(1000, vm.FirewallMonitorVm.FilteredEvents.Count);
                Assert.Contains(vm.FirewallMonitorVm.FilteredEvents, e => e.ProcessName == "firefox.exe");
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
    public async Task NavigateToViewAsync_SwitchesSectionsImmediatelyWithoutArtificialDelays()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12f-nav-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient("nonexistent-12f-nav", "Test12f", "4.0.0"),
                new InMemoryDiagnosticSink());
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new MinimalLifecycleOps(), skipStartupSideEffects: true);

            try
            {
                var sw = System.Diagnostics.Stopwatch.StartNew();
                await vm.NavigateToViewAsync("Logs");
                await vm.NavigateToViewAsync("Monitor");
                await vm.NavigateToViewAsync("Settings");
                await vm.NavigateToViewAsync("Rules");
                sw.Stop();

                Assert.Equal("Rules", vm.CurrentView);
                Assert.False(vm.IsLogsLoading);
                Assert.False(vm.IsMonitorLoading);
                Assert.True(sw.ElapsedMilliseconds < 100, $"Expected instant navigation without artificial delays, took {sw.ElapsedMilliseconds}ms");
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
    public void TrafficMonitorService_WhenUiRedrawPaused_BuffersAndFlushesInSingleBatchOnResume()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12f-tms-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var monitor = new TrafficMonitorService(tempDir);
            monitor.SetUiRedrawPaused(true);

            var proc = monitor.GetOrAddLiveProcess("chrome.exe", @"C:\Program Files\Google\Chrome\Application\chrome.exe", null);
            int connCollectionChanges = 0;
            ((INotifyCollectionChanged)proc.Connections).CollectionChanged += (_, _) => connCollectionChanges++;

            for (int i = 0; i < 520; i++)
            {
                var item = monitor.CreateConnectionItem("chrome.exe", null, $"site{i}.com", "Proxied", "Proxy", null, "#10B981");
                monitor.AddLiveTraffic("chrome.exe", 1024, isDownload: true);
                monitor.CompleteConnection(item);
            }

            monitor.FlushUiBatch();
            Assert.Equal(0, connCollectionChanges);
            Assert.Empty(proc.Connections);
            Assert.Empty(monitor.DisplayedProcessList);

            monitor.SetUiRedrawPaused(false);
            Assert.Equal(1, connCollectionChanges);
            Assert.Equal(520, proc.Connections.Count);
            Assert.Contains(monitor.DisplayedProcessList, p => p.ProcessName == "chrome.exe");
            Assert.Equal(520 * 1024L, proc.TotalDownload);
        }
        finally
        {
            CleanupTempDir(tempDir);
        }
    }

    private static void CleanupTempDir(string dir)
    {
        try
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
        catch (IOException)
        {
            // Best-effort temp cleanup in unit tests.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort temp cleanup in unit tests.
        }
    }

    [Fact]
    public async Task MainViewModel_WfpSnapshotWithLargeLogBacklog_Respects2500VisibleLogCap()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12f-wfp-cap-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient("nonexistent-12f-cap", "Test12f", "4.0.0"),
                new InMemoryDiagnosticSink());
            await coord.SaveDraftAsync(PolicyDocument.CreateEmpty(), "seed", CancellationToken.None);

            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new MinimalLifecycleOps(), skipStartupSideEffects: true);
            System.Windows.Data.BindingOperations.EnableCollectionSynchronization(vm.Logs, new object());

            try
            {
                for (int i = 0; i < 2500; i++)
                {
                    vm.OnLogReceived(new ConnectionLog
                    {
                        Time = "12:00:00",
                        ProcessName = "chrome.exe",
                        Host = $"log{i}.example.com:443",
                        Result = "Proxied",
                        Type = TrafficType.HTTPS
                    });
                }

                vm.FlushPendingBatch();
                Assert.Equal(2500, vm.Logs.Count);

                await vm.RefreshWfpBlockedEventsAsync();
                vm.FirewallMonitorVm.EnqueueWfpEventsSnapshot(new[]
                {
                    new FirewallMonitorEvent
                    {
                        TimestampUtc = DateTimeOffset.UtcNow,
                        ProcessName = "curl.exe",
                        Destination = "8.8.8.8",
                        Port = 53,
                        Transport = MonitorTransport.Wfp,
                        Decision = MonitorDecision.BlockedWfp,
                        RuleIdOrReason = "wfp-block"
                    }
                });
                vm.FlushPendingBatch();

                Assert.True(vm.Logs.Count <= 2500, $"Expected Logs.Count <= 2500, got {vm.Logs.Count}");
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
    public void Views_EnableTabCachingAndListVirtualization()
    {
        string root = FindRepoRoot();
        string mainWindowXaml = File.ReadAllText(Path.Combine(root, "ProxyControl", "MainWindow.xaml"));
        string fwMonitorXaml = File.ReadAllText(Path.Combine(root, "ProxyControl", "Views", "FirewallMonitorView.xaml"));
        string rulesNextXaml = File.ReadAllText(Path.Combine(root, "ProxyControl", "Views", "RulesNextView.xaml"));

        var mainDoc = XDocument.Parse(mainWindowXaml);
        var fwDoc = XDocument.Parse(fwMonitorXaml);
        var rulesNextDoc = XDocument.Parse(rulesNextXaml);

        XNamespace wpf = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
        XNamespace helpers = "clr-namespace:ProxyControl.Helpers";

        var mainTabControls = mainDoc.Descendants(wpf + "TabControl").ToList();
        Assert.NotEmpty(mainTabControls);
        Assert.All(mainTabControls, tc =>
            Assert.Equal("True", (string?)tc.Attribute(helpers + "TabContentCache.IsCached")));

        var fwTabControls = fwDoc.Descendants(wpf + "TabControl").ToList();
        Assert.NotEmpty(fwTabControls);
        Assert.All(fwTabControls, tc =>
            Assert.Equal("True", (string?)tc.Attribute(helpers + "TabContentCache.IsCached")));

        Assert.DoesNotContain(mainDoc.Descendants(wpf + "ScrollViewer"), sv =>
            sv.Elements(wpf + "ItemsControl").Any(ic =>
            {
                string src = (string?)ic.Attribute("ItemsSource") ?? string.Empty;
                return src.Contains("RuleGroups")
                    || src.Contains("SelectedGroupApps")
                    || src.Contains("SelectedGroupRules")
                    || src.Contains("HostsHistory");
            }));

        var fwGrids = fwDoc.Descendants(wpf + "DataGrid").ToList();
        Assert.Equal(2, fwGrids.Count);
        Assert.All(fwGrids, dg =>
        {
            Assert.Equal("True", (string?)dg.Attribute("EnableRowVirtualization"));
            Assert.Equal("True", (string?)dg.Attribute("VirtualizingPanel.IsVirtualizing"));
            Assert.Equal("Recycling", (string?)dg.Attribute("VirtualizingPanel.VirtualizationMode"));
        });

        var rnTrees = rulesNextDoc.Descendants(wpf + "TreeView").ToList();
        Assert.NotEmpty(rnTrees);
        Assert.All(rnTrees, tv =>
        {
            Assert.Equal("True", (string?)tv.Attribute("VirtualizingPanel.IsVirtualizing"));
            Assert.Equal("Recycling", (string?)tv.Attribute("VirtualizingPanel.VirtualizationMode"));
        });

        var rnListBoxes = rulesNextDoc.Descendants(wpf + "ListBox").ToList();
        Assert.NotEmpty(rnListBoxes);
        Assert.All(rnListBoxes, lb =>
        {
            Assert.Equal("True", (string?)lb.Attribute("VirtualizingPanel.IsVirtualizing"));
            Assert.Equal("Recycling", (string?)lb.Attribute("VirtualizingPanel.VirtualizationMode"));
        });
    }
}
