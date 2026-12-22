using System;
using System.Collections.Specialized;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using ProxyControl.Contracts;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Services;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Ticket17jHiddenTabPauseTests
{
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
        public Task<ExitWfpPromptResult> ShowWfpExitPromptAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(new ExitWfpPromptResult(ExitWfpChoice.DisableWfpAndExit));
        public Task<bool> ShowWfpCleanupFailurePromptAsync(string sanitizedError, CancellationToken cancellationToken = default)
            => Task.FromResult(false);
        public void ShutdownApplication() { }
        public bool RestartAsAdmin() => false;
        public Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default)
            => Task.FromResult("Running");
    }

    private static (MainViewModel Vm, PolicyCoordinator Coord, string TempDir) CreateVm()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-17j-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var coord = new PolicyCoordinator(
            new PolicyStore(tempDir),
            new NamedPipeIpcClient("nonexistent-17j-pipe", "Test17j", "4.0.0"),
            new InMemoryDiagnosticSink());
        var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
        var vm = new MainViewModel(coord, settingsSvc, new MinimalLifecycleOps(), skipStartupSideEffects: true);
        return (vm, coord, tempDir);
    }

    private static void TryDeleteDirectory(string dir)
    {
        try
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
        catch (IOException ex)
        {
            System.Diagnostics.Debug.WriteLine($"Ticket17j temp cleanup skipped (IO): {ex.Message}");
        }
        catch (UnauthorizedAccessException ex)
        {
            System.Diagnostics.Debug.WriteLine($"Ticket17j temp cleanup skipped (Auth): {ex.Message}");
        }
    }

    private static void Cleanup(MainViewModel vm, PolicyCoordinator coord, string tempDir)
    {
        vm.Cleanup();
        coord.Dispose();
        TryDeleteDirectory(tempDir);
    }

    [Fact]
    public void TrafficMonitorService_SetUiRedrawPaused_StopsAndRestartsUiBatchTimer()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-17j-tms-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var monitor = new TrafficMonitorService(tempDir);
            Assert.True(monitor.IsUiBatchTimerRunning);

            monitor.SetUiRedrawPaused(true);
            Assert.True(monitor.IsUiRedrawPaused);
            Assert.False(monitor.IsUiBatchTimerRunning);

            // Background data collection still works while timer is paused.
            var item = monitor.CreateConnectionItem("chrome.exe", null, "example.com", "Proxied", "Proxy", null, "#10B981");
            monitor.AddLiveTraffic("chrome.exe", 2048, isDownload: true);
            monitor.CompleteConnection(item);
            monitor.FlushUiBatch();
            Assert.Empty(monitor.DisplayedProcessList);

            // Resume restarts timer (live mode) and immediately flushes buffered data.
            monitor.SetUiRedrawPaused(false);
            Assert.False(monitor.IsUiRedrawPaused);
            Assert.True(monitor.IsUiBatchTimerRunning);
            Assert.Contains(monitor.DisplayedProcessList, p => p.ProcessName == "chrome.exe");

            // SwitchToLiveMode while paused must not restart the timer prematurely.
            monitor.SetUiRedrawPaused(true);
            monitor.SwitchToLiveMode();
            Assert.False(monitor.IsUiBatchTimerRunning);

            monitor.SetUiRedrawPaused(false);
            Assert.True(monitor.IsUiBatchTimerRunning);
        }
        finally
        {
            TryDeleteDirectory(tempDir);
        }
    }

    [Fact]
    public void MainViewModel_WhenHiddenTabPauseEnabled_PausesHiddenTabsAndFlushesOnReturn()
    {
        var (vm, coord, tempDir) = CreateVm();
        try
        {
            vm.SetHiddenTabUiPauseEnabled(true);

            // Starting on "Rules": Monitor, FirewallMonitor, and Logs UI redraws are paused/deferred.
            Assert.Equal("Rules", vm.CurrentView);
            Assert.True(vm.IsMonitorUiUpdatesPaused);
            Assert.True(vm.FirewallMonitorVm.IsUiUpdatesPaused);

            int logsChanges = 0;
            int fwChanges = 0;
            ((INotifyCollectionChanged)vm.Logs).CollectionChanged += (_, _) => logsChanges++;
            ((INotifyCollectionChanged)vm.FirewallMonitorVm.FilteredEvents).CollectionChanged += (_, _) => fwChanges++;

            vm.OnLogReceived(new ConnectionLog
            {
                Time = "12:00:00",
                ProcessName = "chrome.exe",
                Host = "hidden-tab.example.com:443",
                Result = "Proxied",
                Type = TrafficType.HTTPS
            });
            vm.FlushPendingBatch();

            // Background data collected, but hidden Logs and FirewallMonitor did not redraw.
            Assert.Equal(0, logsChanges);
            Assert.Empty(vm.Logs);
            Assert.Equal(0, fwChanges);
            Assert.Equal(0, vm.FirewallMonitorVm.FilterRecalculationCount);
            Assert.Empty(vm.FirewallMonitorVm.FilteredEvents);

            // Switching to "Logs" immediately updates Logs, while Monitor and FirewallMonitor remain paused.
            vm.CurrentView = "Logs";
            Assert.Equal(1, logsChanges);
            Assert.Single(vm.Logs);
            Assert.True(vm.IsMonitorUiUpdatesPaused);
            Assert.True(vm.FirewallMonitorVm.IsUiUpdatesPaused);
            Assert.Empty(vm.FirewallMonitorVm.FilteredEvents);

            // Switching to "Monitor" unpauses Monitor, pauses FirewallMonitor (fixing prior Monitor/FirewallMonitor overlap).
            vm.CurrentView = "Monitor";
            Assert.False(vm.IsMonitorUiUpdatesPaused);
            Assert.True(vm.FirewallMonitorVm.IsUiUpdatesPaused);
            Assert.Empty(vm.FirewallMonitorVm.FilteredEvents);

            vm.OnLogReceived(new ConnectionLog
            {
                Time = "12:00:05",
                ProcessName = "firefox.exe",
                Host = "while-on-monitor.example.com:443",
                Result = "Direct",
                Type = TrafficType.HTTPS
            });
            vm.FlushPendingBatch();

            // Still on Monitor: Logs & FirewallMonitor stay deferred.
            Assert.Equal(1, logsChanges);
            Assert.Single(vm.Logs);
            Assert.Equal(0, fwChanges);
            Assert.Empty(vm.FirewallMonitorVm.FilteredEvents);

            // Returning to "FirewallMonitor" unpauses it and immediately flushes both events.
            vm.CurrentView = "FirewallMonitor";
            Assert.True(vm.IsMonitorUiUpdatesPaused);
            Assert.False(vm.FirewallMonitorVm.IsUiUpdatesPaused);
            Assert.Equal(2, vm.FirewallMonitorVm.FilteredEvents.Count);
            Assert.Equal(1, fwChanges);

            // Returning to "Logs" immediately shows the second log collected while on Monitor.
            vm.CurrentView = "Logs";
            Assert.True(vm.FirewallMonitorVm.IsUiUpdatesPaused);
            Assert.Equal(2, vm.Logs.Count);
            Assert.Equal(2, logsChanges);
        }
        finally
        {
            Cleanup(vm, coord, tempDir);
        }
    }

    [Fact]
    public void MainViewModel_WindowPauseOverridesActiveTab_AndResumeOnlyUnpausesActiveTab()
    {
        var (vm, coord, tempDir) = CreateVm();
        try
        {
            vm.SetHiddenTabUiPauseEnabled(true);
            vm.CurrentView = "FirewallMonitor";
            Assert.False(vm.FirewallMonitorVm.IsUiUpdatesPaused);
            Assert.True(vm.IsMonitorUiUpdatesPaused);

            vm.SetUiUpdatesPaused(true);
            Assert.True(vm.FirewallMonitorVm.IsUiUpdatesPaused);
            Assert.True(vm.IsMonitorUiUpdatesPaused);

            vm.SetUiUpdatesPaused(false);
            Assert.False(vm.FirewallMonitorVm.IsUiUpdatesPaused);
            Assert.True(vm.IsMonitorUiUpdatesPaused);
        }
        finally
        {
            Cleanup(vm, coord, tempDir);
        }
    }

    [Fact]
    public void MainViewModel_HiddenTab_DoesNotRedrawLogsOrFirewallMonitorOnMultipleBatches_UntilReturn()
    {
        var (vm, coord, tempDir) = CreateVm();
        try
        {
            vm.SetHiddenTabUiPauseEnabled(true);
            vm.CurrentView = "Settings";

            int logsChanges = 0;
            ((INotifyCollectionChanged)vm.Logs).CollectionChanged += (_, _) => logsChanges++;

            for (int batch = 0; batch < 5; batch++)
            {
                vm.OnLogReceived(new ConnectionLog
                {
                    Time = $"12:0{batch}:00",
                    ProcessName = "curl.exe",
                    Host = $"b{batch}.example.org:443",
                    Result = "Proxied",
                    Type = TrafficType.HTTPS
                });
                vm.FlushPendingBatch();
            }

            Assert.Equal(0, logsChanges);
            Assert.Empty(vm.Logs);

            vm.CurrentView = "Logs";
            Assert.Equal(1, logsChanges);
            Assert.Equal(5, vm.Logs.Count);
        }
        finally
        {
            Cleanup(vm, coord, tempDir);
        }
    }
}
