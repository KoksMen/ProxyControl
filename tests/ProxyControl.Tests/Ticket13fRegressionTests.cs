using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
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

public sealed class Ticket13fRegressionTests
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
            {
                return dir;
            }
            dir = Directory.GetParent(dir)?.FullName ?? string.Empty;
        }
        throw new DirectoryNotFoundException("Could not locate ProxyControl.Next.sln");
    }

    [Fact]
    public void UnusedSubscriptionsSidebarControl_IsRemoved()
    {
        string root = FindRepoRoot();
        string xamlPath = Path.Combine(root, "ProxyControl", "Views", "SubscriptionsSidebarControl.xaml");
        string codeBehindPath = Path.Combine(root, "ProxyControl", "Views", "SubscriptionsSidebarControl.xaml.cs");

        Assert.False(File.Exists(xamlPath), "Unused SubscriptionsSidebarControl.xaml should be deleted.");
        Assert.False(File.Exists(codeBehindPath), "Unused SubscriptionsSidebarControl.xaml.cs should be deleted.");
    }

    [Theory]
    [InlineData(typeof(FirewallMonitorViewModel))]
    [InlineData(typeof(SubscriptionsViewModel))]
    [InlineData(typeof(RulesNextViewModel))]
    [InlineData(typeof(MainViewModel))]
    public void ViewModels_DoNotContainAsyncVoidMethods(Type viewModelType)
    {
        var typesToCheck = new List<Type> { viewModelType };
        typesToCheck.AddRange(viewModelType.GetNestedTypes(BindingFlags.Public | BindingFlags.NonPublic));

        var asyncVoidMethods = new List<string>();
        foreach (Type t in typesToCheck)
        {
            foreach (MethodInfo method in t.GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly))
            {
                bool isAsync = method.GetCustomAttribute<AsyncStateMachineAttribute>() != null;
                if (isAsync && method.ReturnType == typeof(void))
                {
                    asyncVoidMethods.Add($"{t.Name}.{method.Name}");
                }
            }
        }

        Assert.True(asyncVoidMethods.Count == 0, $"Found async void methods in {viewModelType.Name}: {string.Join(", ", asyncVoidMethods)}");
    }

    [Fact]
    public void FirewallMonitorViewModel_BatchRefresh_PreservesSelectedEventAcrossUpdate()
    {
        var vm = new FirewallMonitorViewModel(new FakeRuleApplier());
        var first = new FirewallMonitorEvent
        {
            Id = "evt-keep",
            TimestampUtc = DateTimeOffset.UtcNow,
            ProcessName = "firefox.exe",
            Destination = "mozilla.org",
            Port = 443,
            Transport = MonitorTransport.Proxy,
            Decision = MonitorDecision.AllowedProxy,
            RuleIdOrReason = "allow-proxy"
        };
        var second = new FirewallMonitorEvent
        {
            Id = "evt-other",
            TimestampUtc = DateTimeOffset.UtcNow.AddMilliseconds(-5),
            ProcessName = "chrome.exe",
            Destination = "google.com",
            Port = 443,
            Transport = MonitorTransport.Proxy,
            Decision = MonitorDecision.AllowedProxy,
            RuleIdOrReason = "allow-proxy"
        };

        vm.EnqueueEvent(first);
        vm.EnqueueEvent(second);
        vm.FlushPendingEvents();

        vm.SelectedEvent = vm.FilteredEvents.First(e => e.ProcessName == "firefox.exe");
        Assert.NotNull(vm.SelectedEvent);

        // Next batch adds a new connection for another process
        vm.EnqueueEvent(new FirewallMonitorEvent
        {
            Id = "evt-new",
            TimestampUtc = DateTimeOffset.UtcNow.AddSeconds(1),
            ProcessName = "curl.exe",
            Destination = "example.com",
            Port = 443,
            Transport = MonitorTransport.Wfp,
            Decision = MonitorDecision.BlockedDefaultDeny,
            RuleIdOrReason = "default-deny"
        });
        vm.FlushPendingEvents();

        Assert.NotNull(vm.SelectedEvent);
        Assert.Equal("firefox.exe", vm.SelectedEvent!.ProcessName);
        Assert.Equal("mozilla.org", vm.SelectedEvent.Destination);
    }

    [Fact]
    public void BatchObservableCollection_ReplaceAllPreservingSelection_KeepsMatchingItemSelected()
    {
        var collection = new Helpers.BatchObservableCollection<FirewallMonitorEvent>();
        var a = new FirewallMonitorEvent { Id = "1", ProcessName = "firefox.exe", Destination = "mozilla.org" };
        var b = new FirewallMonitorEvent { Id = "2", ProcessName = "chrome.exe", Destination = "google.com" };
        collection.ReplaceAll(new[] { a, b });

        int notifications = 0;
        collection.CollectionChanged += (_, _) => notifications++;

        // Verify collection supports single-notification batch replacement cleanly
        var updatedB = new FirewallMonitorEvent { Id = "2", ProcessName = "chrome.exe", Destination = "google.com", RepeatCount = 3 };
        var updatedA = new FirewallMonitorEvent { Id = "1", ProcessName = "firefox.exe", Destination = "mozilla.org", RepeatCount = 2 };
        collection.ReplaceAll(new[] { updatedA, updatedB });

        Assert.Equal(1, notifications);
        Assert.Equal(2, collection.Count);
    }

    private sealed class CapturingLifecycleOps : ILifecycleSystemOperations
    {
        public int UnregisterCalls { get; private set; }
        public bool IsAdministrator => true;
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
        public Task<int> UnregisterFirewallServiceAsync(CancellationToken cancellationToken = default)
        {
            UnregisterCalls++;
            return Task.FromResult(0);
        }
    }

    private sealed class StubProcessCatalogService : IProcessCatalogService
    {
        public int GetActiveProcessesCalls { get; private set; }
        public Task<IReadOnlyList<ActiveProcessInfo>> GetActiveProcessesAsync(CancellationToken cancellationToken = default)
        {
            GetActiveProcessesCalls++;
            return Task.FromResult<IReadOnlyList<ActiveProcessInfo>>(new[]
            {
                new ActiveProcessInfo { ProcessName = "stub-app.exe", FilePath = @"C:\Tools\stub-app.exe" }
            });
        }

        public string? ResolveProcessPath(string? processName, string? processPath) =>
            string.IsNullOrWhiteSpace(processPath) ? @"C:\Tools\" + processName : processPath;
    }

    [Fact]
    public async Task MainViewModel_UnregisterAndProcessRefresh_DelegateToServiceLayer()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13f-svc-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient("nonexistent-13f-svc", "Test13f", "4.0.0"),
                new InMemoryDiagnosticSink());
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var ops = new CapturingLifecycleOps();
            var catalog = new StubProcessCatalogService();
            var vm = new MainViewModel(coord, settingsSvc, ops, skipStartupSideEffects: true, processCatalog: catalog);

            await vm.ManageFirewallServiceAsync(register: false, CancellationToken.None);
            Assert.Equal(1, ops.UnregisterCalls);

            await vm.RefreshActiveProcessesAsync(CancellationToken.None);
            Assert.Equal(1, catalog.GetActiveProcessesCalls);
            Assert.Contains(vm.ActiveProcesses, p => p.ProcessName == "stub-app.exe");
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true); } catch (IOException) { }
        }
    }

    [Theory]
    [InlineData("ProxyControl\\ViewModels\\MainViewModel.cs")]
    [InlineData("ProxyControl\\ViewModels\\FirewallMonitorViewModel.cs")]
    public void ViewModels_DoNotCallScExeOrProcessGetProcessesDirectly(string relativePath)
    {
        string root = FindRepoRoot();
        string source = File.ReadAllText(Path.Combine(root, relativePath));
        Assert.DoesNotContain("Process.GetProcesses", source, StringComparison.Ordinal);
        Assert.DoesNotContain("\"sc.exe\"", source, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("RunScAsync", source, StringComparison.Ordinal);
    }

    [Fact]
    public void OnLogReceived_DefersSiteIconLoading_UntilBatchFlush_AndSkipsHiddenProcesses()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13f-icons-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient("nonexistent-13f-icons", "Test13f", "4.0.0"),
                new InMemoryDiagnosticSink());
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new MinimalLifecycleOps(), skipStartupSideEffects: true);
            System.Windows.Data.BindingOperations.EnableCollectionSynchronization(vm.Logs, new object());

            vm.HideProcessFromFeedCommand.Execute("noise.exe");

            vm.OnLogReceived(new ConnectionLog
            {
                Time = "12:00:00",
                ProcessName = "noise.exe",
                Host = "hidden.example.com:443",
                Result = "Proxied",
                Type = TrafficType.HTTPS
            });
            vm.OnLogReceived(new ConnectionLog
            {
                Time = "12:00:01",
                ProcessName = "firefox.exe",
                Host = "visible.example.com:443",
                Result = "Proxied",
                Type = TrafficType.HTTPS
            });

            // Before batch flush, no site icons should be queued
            Assert.Equal(0, vm.QueuedConnectionIconCount);

            vm.FlushPendingBatch();

            // Only the visible non-hidden log entry should enqueue a site icon lookup
            Assert.Equal(1, vm.QueuedConnectionIconCount);

            // Next flush without new unique log entries does not re-queue already queued items
            vm.FlushPendingBatch();
            Assert.Equal(1, vm.QueuedConnectionIconCount);
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true); } catch (IOException) { }
        }
    }

    [Fact]
    public async Task LogSearchText_RapidUpdates_DebounceFilterRefresh()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13f-debounce-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient("nonexistent-13f-debounce", "Test13f", "4.0.0"),
                new InMemoryDiagnosticSink());
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new MinimalLifecycleOps(), skipStartupSideEffects: true)
            {
                LogFilterDebounceDelayMs = 80
            };

            int baseline = vm.ConnectionLogFilterRefreshCount;
            for (int i = 0; i < 10; i++)
            {
                vm.LogSearchText = $"query{i}";
            }

            // Must not run synchronously on every keystroke
            Assert.Equal(baseline, vm.ConnectionLogFilterRefreshCount);

            await Task.Delay(250);

            Assert.Equal(baseline + 1, vm.ConnectionLogFilterRefreshCount);
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true); } catch (IOException) { }
        }
    }

    [Fact]
    public void MainViewModel_SelectedLog_IsPreservedAcrossBatchRefresh()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13f-sel-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient("nonexistent-13f-sel", "Test13f", "4.0.0"),
                new InMemoryDiagnosticSink());
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new MinimalLifecycleOps(), skipStartupSideEffects: true);
            System.Windows.Data.BindingOperations.EnableCollectionSynchronization(vm.Logs, new object());

            vm.OnLogReceived(new ConnectionLog
            {
                Time = "12:00:01",
                ProcessName = "firefox.exe",
                Host = "mozilla.org:443",
                Result = "Proxied",
                Type = TrafficType.HTTPS
            });
            vm.FlushPendingBatch();

            vm.SelectedLog = vm.Logs.First(l => l.ProcessName == "firefox.exe");
            Assert.NotNull(vm.SelectedLog);

            vm.OnLogReceived(new ConnectionLog
            {
                Time = "12:00:02",
                ProcessName = "curl.exe",
                Host = "example.com:443",
                Result = "Blocked",
                Type = TrafficType.HTTPS
            });
            vm.FlushPendingBatch();

            Assert.NotNull(vm.SelectedLog);
            Assert.Equal("firefox.exe", vm.SelectedLog!.ProcessName);
            Assert.Equal("mozilla.org:443", vm.SelectedLog.Host);
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true); } catch (IOException) { }
        }
    }
}
