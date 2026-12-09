using System.Diagnostics;
using System.IO;
using System.Text.Json;
using ProxyControl.Contracts;
using ProxyControl.Diagnostics;
using ProxyControl.Network.Service;
using ProxyControl.Services;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

public sealed class HostsHardLockTests
{
    private static string LocateFirewallServiceExe()
    {
        DirectoryInfo? dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !File.Exists(Path.Combine(dir.FullName, "ProxyControl.Next.sln")))
        {
            dir = dir.Parent;
        }
        Assert.NotNull(dir);

        string release = Path.Combine(dir!.FullName, "src", "ProxyControl.Firewall.Service", "bin", "Release", "net48", "ProxyControl.Firewall.Service.exe");
        string debug = Path.Combine(dir.FullName, "src", "ProxyControl.Firewall.Service", "bin", "Debug", "net48", "ProxyControl.Firewall.Service.exe");
        if (File.Exists(release)) return release;
        if (File.Exists(debug)) return debug;
        throw new FileNotFoundException("ProxyControl.Firewall.Service.exe not found.");
    }

    private static async Task<Process> StartServiceAsync(string exe, string pipe, string hostsPath, string statePath)
    {
        var process = Process.Start(new ProcessStartInfo
        {
            FileName = exe,
            Arguments = $"--console --pipe {pipe} --hosts-path \"{hostsPath}\" --state-dir \"{statePath}\"",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        });
        Assert.NotNull(process);

        var probe = new NamedPipeIpcClient(pipe, "HostsHardLockTest", "4.0.0");
        for (int i = 0; i < 30; i++)
        {
            try
            {
                IpcResponse health = await probe.SendAsync(IpcCommands.GetHealth);
                if (health.Success)
                {
                    return process!;
                }
            }
            catch (Exception ex) when (ex is IOException or TimeoutException)
            {
                Debug.WriteLine($"Waiting for Firewall.Service pipe: {ex.Message}");
            }
            await Task.Delay(120);
        }

        KillProcessBestEffort(process);
        process?.Dispose();
        throw new TimeoutException("Firewall.Service did not become healthy in time.");
    }

    private static void KillProcessBestEffort(Process? proc)
    {
        if (proc == null) return;
        try
        {
            if (!proc.HasExited)
            {
                proc.Kill(entireProcessTree: true);
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or NotSupportedException)
        {
            Debug.WriteLine($"Process cleanup warning: {ex.Message}");
        }
        finally
        {
            proc.Dispose();
        }
    }

    private static void DeleteTempDirBestEffort(string tempDir)
    {
        try
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Debug.WriteLine($"Temp dir cleanup warning for '{tempDir}': {ex.Message}");
        }
    }

    private static HostsStatusDto DeserializeStatus(IpcResponse resp)
    {
        Assert.True(resp.Success, resp.ErrorMessage);
        Assert.False(string.IsNullOrWhiteSpace(resp.PayloadJson));
        return JsonSerializer.Deserialize<HostsStatusDto>(resp.PayloadJson!, IpcFraming.JsonOptions)!;
    }

    [Fact]
    public async Task ActiveProtection_HoldsFileShareReadLock_BlockingExternalWriteDeleteRename_WhileAllowingRead()
    {
        string exe = LocateFirewallServiceExe();
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-hosts-lock-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string fakeHosts = Path.Combine(tempDir, "hosts");
        string renamedHosts = Path.Combine(tempDir, "hosts.renamed");
        string stateDir = Path.Combine(tempDir, "state");
        const string baselineContent = "127.0.0.1 localhost\r\n::1 localhost\r\n";
        File.WriteAllText(fakeHosts, baselineContent);

        Process? proc = null;
        try
        {
            string pipe = $"ProxyControlNext.Test.HostsLock.{Guid.NewGuid():N}";
            proc = await StartServiceAsync(exe, pipe, fakeHosts, stateDir);
            var client = new NamedPipeIpcClient(pipe, "HostsHardLockTest", "4.0.0");

            HostsStatusDto approved = DeserializeStatus(await client.SendAsync(IpcCommands.HostsApproveBaseline));
            Assert.True(approved.HasApprovedBaseline);
            Assert.True(approved.MatchesBaseline);

            HostsStatusDto protectedStatus = DeserializeStatus(await client.SendAsync(
                IpcCommands.HostsSetPolicy,
                new SetHostsPolicyRequestDto { Policy = HostsProtectionPolicy.RestoreBaseline }));

            Assert.Equal(HostsProtectionPolicy.RestoreBaseline, protectedStatus.Policy);
            Assert.True(protectedStatus.IsLocked);
            Assert.False(protectedStatus.IsTemporarilyUnlocked);
            Assert.True(protectedStatus.MatchesBaseline);

            // External reading must remain completely free
            Assert.Equal(baselineContent, File.ReadAllText(fakeHosts));
            using (var readStream = new FileStream(fakeHosts, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                Assert.True(readStream.Length > 0);
            }

            // External write, append, delete, and rename must all be blocked at OS level (IOException sharing violation)
            Assert.Throws<IOException>(() => File.WriteAllText(fakeHosts, "127.0.0.1 evil.example\r\n"));
            Assert.Throws<IOException>(() => File.AppendAllText(fakeHosts, "127.0.0.1 appended.example\r\n"));
            Assert.Throws<IOException>(() => File.Delete(fakeHosts));
            Assert.Throws<IOException>(() => File.Move(fakeHosts, renamedHosts));

            Assert.Equal(baselineContent, File.ReadAllText(fakeHosts));
            Assert.False(File.Exists(renamedHosts));

            HostsStatusDto statusAfter = DeserializeStatus(await client.SendAsync(IpcCommands.HostsGetStatus));
            Assert.True(statusAfter.IsLocked);
            Assert.True(statusAfter.MatchesBaseline);
        }
        finally
        {
            KillProcessBestEffort(proc);
            DeleteTempDirBestEffort(tempDir);
        }
    }

    [Fact]
    public async Task StartupAfterOfflineTamper_AndOfflineDeletion_RestoresBaselineViaSha256BeforeLocking()
    {
        string exe = LocateFirewallServiceExe();
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-hosts-offline-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string fakeHosts = Path.Combine(tempDir, "hosts");
        string stateDir = Path.Combine(tempDir, "state");
        const string baselineContent = "127.0.0.1 localhost\r\n10.0.0.5 intranet.local\r\n";
        File.WriteAllText(fakeHosts, baselineContent);

        Process? proc1 = null;
        Process? proc2 = null;
        Process? proc3 = null;
        try
        {
            string pipe1 = $"ProxyControlNext.Test.HostsOffline.1.{Guid.NewGuid():N}";
            proc1 = await StartServiceAsync(exe, pipe1, fakeHosts, stateDir);
            var client1 = new NamedPipeIpcClient(pipe1, "HostsHardLockTest", "4.0.0");

            DeserializeStatus(await client1.SendAsync(IpcCommands.HostsApproveBaseline));
            HostsStatusDto locked = DeserializeStatus(await client1.SendAsync(
                IpcCommands.HostsSetPolicy,
                new SetHostsPolicyRequestDto { Policy = HostsProtectionPolicy.RestoreBaseline }));
            Assert.True(locked.IsLocked);

            proc1.Kill(entireProcessTree: true);
            proc1.WaitForExit(3000);
            proc1.Dispose();
            proc1 = null;

            // Offline tampering while service is stopped
            File.WriteAllText(fakeHosts, "127.0.0.1 hijacked.example\r\n");

            string pipe2 = $"ProxyControlNext.Test.HostsOffline.2.{Guid.NewGuid():N}";
            proc2 = await StartServiceAsync(exe, pipe2, fakeHosts, stateDir);
            var client2 = new NamedPipeIpcClient(pipe2, "HostsHardLockTest", "4.0.0");

            HostsStatusDto afterRestart = DeserializeStatus(await client2.SendAsync(IpcCommands.HostsGetStatus));
            Assert.True(afterRestart.MatchesBaseline);
            Assert.True(afterRestart.IsLocked);
            Assert.Equal(baselineContent, File.ReadAllText(fakeHosts));
            Assert.Contains(afterRestart.History, h => h.Action == "Restored");
            Assert.Throws<IOException>(() => File.WriteAllText(fakeHosts, "127.0.0.1 blocked-again.example\r\n"));

            proc2.Kill(entireProcessTree: true);
            proc2.WaitForExit(3000);
            proc2.Dispose();
            proc2 = null;

            // Offline deletion while service is stopped
            File.Delete(fakeHosts);
            Assert.False(File.Exists(fakeHosts));

            string pipe3 = $"ProxyControlNext.Test.HostsOffline.3.{Guid.NewGuid():N}";
            proc3 = await StartServiceAsync(exe, pipe3, fakeHosts, stateDir);
            var client3 = new NamedPipeIpcClient(pipe3, "HostsHardLockTest", "4.0.0");

            HostsStatusDto afterDeleteRestart = DeserializeStatus(await client3.SendAsync(IpcCommands.HostsGetStatus));
            Assert.True(File.Exists(fakeHosts));
            Assert.True(afterDeleteRestart.MatchesBaseline);
            Assert.True(afterDeleteRestart.IsLocked);
            Assert.Equal(baselineContent, File.ReadAllText(fakeHosts));
            Assert.Throws<IOException>(() => File.Delete(fakeHosts));
        }
        finally
        {
            KillProcessBestEffort(proc1);
            KillProcessBestEffort(proc2);
            KillProcessBestEffort(proc3);
            DeleteTempDirBestEffort(tempDir);
        }
    }

    [Fact]
    public async Task TemporaryUnlock_AllowsLegitimateEdit_AndReapproveOrRelockRestoresLock()
    {
        string exe = LocateFirewallServiceExe();
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-hosts-unlock-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string fakeHosts = Path.Combine(tempDir, "hosts");
        string stateDir = Path.Combine(tempDir, "state");
        const string initialBaseline = "127.0.0.1 localhost\r\n";
        const string legitimateEdit = "127.0.0.1 localhost\r\n192.168.1.10 nas.local\r\n";
        const string unapprovedEdit = "127.0.0.1 localhost\r\n192.168.1.99 rogue.local\r\n";
        File.WriteAllText(fakeHosts, initialBaseline);

        Process? proc = null;
        try
        {
            string pipe = $"ProxyControlNext.Test.HostsUnlock.{Guid.NewGuid():N}";
            proc = await StartServiceAsync(exe, pipe, fakeHosts, stateDir);
            var client = new NamedPipeIpcClient(pipe, "HostsHardLockTest", "4.0.0");

            DeserializeStatus(await client.SendAsync(IpcCommands.HostsApproveBaseline));
            HostsStatusDto locked = DeserializeStatus(await client.SendAsync(
                IpcCommands.HostsSetPolicy,
                new SetHostsPolicyRequestDto { Policy = HostsProtectionPolicy.RestoreBaseline }));
            Assert.True(locked.IsLocked);

            // 1. Temporarily unlock -> edit succeeds and is NOT auto-reverted while unlocked
            HostsStatusDto unlocked = DeserializeStatus(await client.SendAsync(IpcCommands.HostsTemporaryUnlock));
            Assert.False(unlocked.IsLocked);
            Assert.True(unlocked.IsTemporarilyUnlocked);

            File.WriteAllText(fakeHosts, legitimateEdit);
            await Task.Delay(200);
            Assert.Equal(legitimateEdit, File.ReadAllText(fakeHosts));

            HostsStatusDto statusWhileEditing = DeserializeStatus(await client.SendAsync(IpcCommands.HostsGetStatus));
            Assert.False(statusWhileEditing.IsLocked);
            Assert.True(statusWhileEditing.IsTemporarilyUnlocked);
            Assert.False(statusWhileEditing.MatchesBaseline);

            // 2. Re-approve baseline -> updates baseline to legitimateEdit and re-acquires hard lock
            HostsStatusDto reapproved = DeserializeStatus(await client.SendAsync(IpcCommands.HostsApproveBaseline));
            Assert.True(reapproved.IsLocked);
            Assert.False(reapproved.IsTemporarilyUnlocked);
            Assert.True(reapproved.MatchesBaseline);
            Assert.Equal(legitimateEdit, File.ReadAllText(fakeHosts));
            Assert.Throws<IOException>(() => File.WriteAllText(fakeHosts, unapprovedEdit));

            // 3. Temporary unlock again, write unapproved edit, then Relock without approving -> reverts to legitimateEdit & locks
            HostsStatusDto unlockedAgain = DeserializeStatus(await client.SendAsync(IpcCommands.HostsTemporaryUnlock));
            Assert.False(unlockedAgain.IsLocked);
            Assert.True(unlockedAgain.IsTemporarilyUnlocked);

            File.WriteAllText(fakeHosts, unapprovedEdit);
            await Task.Delay(150);

            HostsStatusDto relocked = DeserializeStatus(await client.SendAsync(IpcCommands.HostsRelock));
            Assert.True(relocked.IsLocked);
            Assert.False(relocked.IsTemporarilyUnlocked);
            Assert.True(relocked.MatchesBaseline);
            Assert.Equal(legitimateEdit, File.ReadAllText(fakeHosts));
            Assert.Throws<IOException>(() => File.WriteAllText(fakeHosts, "127.0.0.1 blocked.test\r\n"));
        }
        finally
        {
            KillProcessBestEffort(proc);
            DeleteTempDirBestEffort(tempDir);
        }
    }

    [Fact]
    public async Task RestoreBaseline_SucceedsEvenWhenTargetIsReadOnlyOrExternallyReadShared()
    {
        string exe = LocateFirewallServiceExe();
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-hosts-race-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string fakeHosts = Path.Combine(tempDir, "hosts");
        string stateDir = Path.Combine(tempDir, "state");
        const string baselineContent = "127.0.0.1 localhost\r\n";
        File.WriteAllText(fakeHosts, baselineContent);

        Process? proc = null;
        try
        {
            string pipe = $"ProxyControlNext.Test.HostsRace.{Guid.NewGuid():N}";
            proc = await StartServiceAsync(exe, pipe, fakeHosts, stateDir);
            var client = new NamedPipeIpcClient(pipe, "HostsHardLockTest", "4.0.0");

            DeserializeStatus(await client.SendAsync(IpcCommands.HostsApproveBaseline));

            // Under NotifyOnly, tamper and mark ReadOnly + hold an external reader with FileShare.ReadWrite
            File.WriteAllText(fakeHosts, "127.0.0.1 tampered.local\r\n");
            File.SetAttributes(fakeHosts, FileAttributes.ReadOnly);

            using (var externalReader = new FileStream(fakeHosts, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                // Switching to RestoreBaseline must clear ReadOnly / fall back cleanly without failing on the last replace attempt
                HostsStatusDto restored = DeserializeStatus(await client.SendAsync(
                    IpcCommands.HostsSetPolicy,
                    new SetHostsPolicyRequestDto { Policy = HostsProtectionPolicy.RestoreBaseline }));

                Assert.True(restored.MatchesBaseline);
                Assert.True(restored.IsLocked);
            }

            Assert.Equal(baselineContent, File.ReadAllText(fakeHosts));
            Assert.Throws<IOException>(() => File.WriteAllText(fakeHosts, "127.0.0.1 blocked.local\r\n"));
        }
        finally
        {
            try
            {
                if (File.Exists(fakeHosts))
                {
                    File.SetAttributes(fakeHosts, FileAttributes.Normal);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                Debug.WriteLine($"Restore attributes cleanup warning: {ex.Message}");
            }
            KillProcessBestEffort(proc);
            DeleteTempDirBestEffort(tempDir);
        }
    }

    private sealed class StubHostsLifecycleOps : ILifecycleSystemOperations
    {
        public bool IsAdministrator => true;
        public void DisableSafetyNet() { }
        public void RestoreSystemProxy() { }
        public void RestoreSystemDnsIfManagedByProxyControl() { }
        public void FlushSystemDnsCache() { }
        public void StopOrphanedManagedProcesses() { }
        public Task CleanupFirewallServiceAndWfpAsync() => Task.CompletedTask;
        public Task RemoveTunAdaptersAsync() => Task.CompletedTask;
        public bool RestoreHostsBaselineFallback() => true;
        public System.Windows.MessageBoxResult ShowExitPrompt(string message, string title) => System.Windows.MessageBoxResult.No;
        public void ShutdownApplication() { }
        public bool RestartAsAdmin() => true;
        public Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default) => Task.FromResult("Running");
    }

    [Fact]
    public async Task MainViewModel_StartupLoadsAndLocksHosts_AndSupportsTemporaryUnlockReapproveAndToasts()
    {
        string exe = LocateFirewallServiceExe();
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-hosts-vm-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string fakeHosts = Path.Combine(tempDir, "hosts");
        string stateDir = Path.Combine(tempDir, "state");
        string dataDir = Path.Combine(tempDir, "data");
        Directory.CreateDirectory(dataDir);
        const string initialContent = "127.0.0.1 localhost\r\n";
        const string editedContent = "127.0.0.1 localhost\r\n10.0.0.20 devbox.local\r\n";
        File.WriteAllText(fakeHosts, initialContent);

        Process? proc = null;
        try
        {
            string pipe = $"ProxyControlNext.Test.HostsVm.{Guid.NewGuid():N}";
            proc = await StartServiceAsync(exe, pipe, fakeHosts, stateDir);

            using var coord = new PolicyCoordinator(
                new PolicyStore(dataDir),
                new NamedPipeIpcClient(pipe, "HostsVmTest", "4.0.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
            await ((INetworkCoordinator)coord).InitializeAsync();

            var settingsSvc = new SettingsService(Path.Combine(dataDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new StubHostsLifecycleOps(), skipStartupSideEffects: true);
            var toasts = new List<(string Title, string Message)>();
            vm.RequestShowNotification += (title, msg, _) => toasts.Add((title, msg));
            try
            {
                await vm.InitializeHostsProtectionOnStartupAsync();

                Assert.True(vm.HostsHasApprovedBaseline);
                Assert.True(vm.HostsMatchesBaseline);
                Assert.True(vm.IsHostsLocked);
                Assert.False(vm.IsHostsTemporarilyUnlocked);
                Assert.Equal(HostsProtectionPolicy.RestoreBaseline, vm.SelectedHostsPolicy);
                Assert.True(vm.HasHostsHistory);
                Assert.True(vm.CanTemporaryUnlockHosts);
                Assert.False(vm.CanRelockHosts);
                Assert.Throws<IOException>(() => File.WriteAllText(fakeHosts, editedContent));

                // Temporary unlock via ViewModel -> allows edit & emits toast
                await vm.TemporaryUnlockHostsAsync();
                Assert.False(vm.IsHostsLocked);
                Assert.True(vm.IsHostsTemporarilyUnlocked);
                Assert.False(vm.CanTemporaryUnlockHosts);
                Assert.True(vm.CanRelockHosts);
                Assert.NotEmpty(toasts);

                File.WriteAllText(fakeHosts, editedContent);
                await vm.RefreshHostsStatusAsync();
                Assert.False(vm.HostsMatchesBaseline);

                // Approve new baseline via ViewModel -> locks again & updates baseline
                int prevToasts = toasts.Count;
                await vm.ApproveHostsBaselineAsync();
                Assert.True(vm.IsHostsLocked);
                Assert.False(vm.IsHostsTemporarilyUnlocked);
                Assert.True(vm.HostsMatchesBaseline);
                Assert.True(toasts.Count > prevToasts);
                Assert.Equal(editedContent, File.ReadAllText(fakeHosts));
                Assert.Throws<IOException>(() => File.WriteAllText(fakeHosts, "127.0.0.1 blocked.local\r\n"));
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            KillProcessBestEffort(proc);
            DeleteTempDirBestEffort(tempDir);
        }
    }

    [Fact]
    public async Task MainViewModel_RefreshHostsStatus_SurfacesConflictHistoryAndDriftToast()
    {
        string exe = LocateFirewallServiceExe();
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-hosts-vm-conflict-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string fakeHosts = Path.Combine(tempDir, "hosts");
        string stateDir = Path.Combine(tempDir, "state");
        string dataDir = Path.Combine(tempDir, "data");
        Directory.CreateDirectory(dataDir);
        File.WriteAllText(fakeHosts, "127.0.0.1 localhost\r\n");

        Process? proc = null;
        try
        {
            string pipe = $"ProxyControlNext.Test.HostsVmConflict.{Guid.NewGuid():N}";
            proc = await StartServiceAsync(exe, pipe, fakeHosts, stateDir);

            using var coord = new PolicyCoordinator(
                new PolicyStore(dataDir),
                new NamedPipeIpcClient(pipe, "HostsVmConflictTest", "4.0.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
            await ((INetworkCoordinator)coord).InitializeAsync();

            var settingsSvc = new SettingsService(Path.Combine(dataDir, "settings.json"));
            settingsSvc.Save(new ProxyControl.Models.AppSettings
            {
                Config = new ProxyControl.Models.AppConfig
                {
                    HostsProtectionInitialized = true
                }
            });

            // Approve baseline under NotifyOnly
            await ((INetworkCoordinator)coord).ApproveHostsBaselineAsync();

            var vm = new MainViewModel(coord, settingsSvc, new StubHostsLifecycleOps(), skipStartupSideEffects: true);
            var toasts = new List<(string Title, string Message)>();
            vm.RequestShowNotification += (title, msg, _) => toasts.Add((title, msg));
            try
            {
                await vm.InitializeHostsProtectionOnStartupAsync();
                Assert.False(vm.HostsHasConflict);
                Assert.True(vm.HostsMatchesBaseline);

                // Trigger 3 rapid external edits (<10s) to provoke ExternalConflictDetected
                for (int i = 1; i <= 3; i++)
                {
                    File.WriteAllText(fakeHosts, $"127.0.0.1 localhost\r\n127.0.0.1 conflict-{i}.local\r\n");
                    await Task.Delay(180);
                }

                await vm.RefreshHostsStatusAsync();
                Assert.True(vm.HostsHasConflict);
                Assert.False(vm.HostsMatchesBaseline);
                Assert.Contains(vm.HostsHistory, h => h.Action == "Detected");
                Assert.Contains(vm.HostsHistory, h => h.Action == "ConflictDetected");
                Assert.NotEmpty(toasts);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            KillProcessBestEffort(proc);
            DeleteTempDirBestEffort(tempDir);
        }
    }

    [Fact]
    public async Task MainViewModel_WhenFirewallServiceOffline_DisablesUnlockRelockButtons_AndDoesNotLatchInitializedFlag()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-hosts-vm-offline-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            using var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient($"ProxyControlNext.Missing.{Guid.NewGuid():N}", "HostsVmOfflineTest", "4.0.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
            await ((INetworkCoordinator)coord).InitializeAsync();

            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new StubHostsLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                await vm.InitializeHostsProtectionOnStartupAsync();

                Assert.False(vm.IsHostsLocked);
                Assert.False(vm.IsHostsTemporarilyUnlocked);
                Assert.False(vm.CanTemporaryUnlockHosts);
                Assert.False(vm.CanRelockHosts);
                Assert.Contains("Firewall.Service", vm.HostsStatusText, StringComparison.OrdinalIgnoreCase);

                var saved = settingsSvc.Load();
                Assert.False(saved.Config.HostsProtectionInitialized);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            DeleteTempDirBestEffort(tempDir);
        }
    }
}
