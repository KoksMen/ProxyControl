using System;
using System.Diagnostics;
using System.IO;
using System.Threading.Tasks;
using System.Windows;

namespace ProxyControl.Services;

internal interface ILifecycleSystemOperations
{
    bool IsAdministrator { get; }
    void DisableSafetyNet();
    void RestoreSystemProxy();
    void RestoreSystemDnsIfManagedByProxyControl();
    void FlushSystemDnsCache();
    void StopOrphanedManagedProcesses();
    Task<int> RunScAsync(string args);
    Task<int> RunFirewallCleanupExeAsync(string exePath);
    MessageBoxResult ShowExitPrompt(string message, string title);
    void ShutdownApplication();
}

internal sealed class DefaultLifecycleSystemOperations : ILifecycleSystemOperations
{
    public bool IsAdministrator => SystemProxyHelper.IsAdministrator();

    public void DisableSafetyNet() => SystemProxyHelper.DisableSafetyNet();

    public void RestoreSystemProxy() => SystemProxyHelper.RestoreSystemProxy();

    public void RestoreSystemDnsIfManagedByProxyControl() => SystemProxyHelper.RestoreSystemDnsIfManagedByProxyControl();

    public void FlushSystemDnsCache() => SystemProxyHelper.FlushSystemDnsCache();

    public void StopOrphanedManagedProcesses() => TunService.StopOrphanedManagedProcesses();

    public async Task<int> RunScAsync(string args)
    {
        bool isAdmin = SystemProxyHelper.IsAdministrator();
        var psi = new ProcessStartInfo("sc.exe", args)
        {
            UseShellExecute = !isAdmin,
            Verb = isAdmin ? "" : "runas",
            CreateNoWindow = isAdmin,
            WindowStyle = ProcessWindowStyle.Hidden
        };
        using Process? proc = Process.Start(psi);
        if (proc == null) return -1;
        await proc.WaitForExitAsync().ConfigureAwait(false);
        return proc.ExitCode;
    }

    public async Task<int> RunFirewallCleanupExeAsync(string exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath) || !File.Exists(exePath)) return -1;
        bool isAdmin = SystemProxyHelper.IsAdministrator();
        var psi = new ProcessStartInfo(exePath, "--cleanup-wfp")
        {
            UseShellExecute = !isAdmin,
            Verb = isAdmin ? "" : "runas",
            CreateNoWindow = isAdmin,
            WindowStyle = ProcessWindowStyle.Hidden
        };
        using Process? proc = Process.Start(psi);
        if (proc == null) return -1;
        await proc.WaitForExitAsync().ConfigureAwait(false);
        return proc.ExitCode;
    }

    public MessageBoxResult ShowExitPrompt(string message, string title) =>
        MessageBox.Show(message, title, MessageBoxButton.YesNoCancel, MessageBoxImage.Question);

    public void ShutdownApplication() => Application.Current?.Shutdown();
}
