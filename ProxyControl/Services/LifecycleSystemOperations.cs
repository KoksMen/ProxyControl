using System;
using System.Diagnostics;
using System.IO;
using System.Threading;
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
    Task CleanupFirewallServiceAndWfpAsync();
    Task RemoveTunAdaptersAsync();
    bool RestoreHostsBaselineFallback();
    MessageBoxResult ShowExitPrompt(string message, string title);
    void ShutdownApplication();
    bool RestartAsAdmin();
    Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default);
    Task<int> UnregisterFirewallServiceAsync(CancellationToken cancellationToken = default) => Task.FromResult(0);
}

internal sealed class DefaultLifecycleSystemOperations : ILifecycleSystemOperations
{
    private const string LegacyFirewallServiceName = "ProxyControlNextFirewallService";

    public bool IsAdministrator => SystemProxyHelper.IsAdministrator();

    public void DisableSafetyNet() => SystemProxyHelper.DisableSafetyNet();

    public void RestoreSystemProxy() => SystemProxyHelper.RestoreSystemProxy();

    public void RestoreSystemDnsIfManagedByProxyControl() => SystemProxyHelper.RestoreSystemDnsIfManagedByProxyControl();

    public void FlushSystemDnsCache() => SystemProxyHelper.FlushSystemDnsCache();

    public void StopOrphanedManagedProcesses() => TunService.StopOrphanedManagedProcesses();

    public async Task CleanupFirewallServiceAndWfpAsync()
    {
        foreach (var svcName in new[] { FirewallServiceInstaller.ServiceName, LegacyFirewallServiceName })
        {
            await RunElevatedAsync("sc.exe", $"stop {svcName}").ConfigureAwait(false);
            await RunElevatedAsync("sc.exe", $"delete {svcName}").ConfigureAwait(false);
        }

        string serviceExe = FirewallServiceInstaller.ResolveServiceExecutablePath();
        if (File.Exists(serviceExe))
        {
            await RunElevatedAsync(serviceExe, "--cleanup-wfp").ConfigureAwait(false);
        }
    }

    public Task RemoveTunAdaptersAsync()
    {
        const string psCommand =
            "Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { " +
            "$_.Name -match 'ProxyControl|sing-tun|xray-tun|^tun0$' -or " +
            "$_.InterfaceDescription -match 'Wintun|sing-tun|ProxyControl' " +
            "} | ForEach-Object { " +
            "Disable-NetAdapter -Name $_.Name -Confirm:$false -ErrorAction SilentlyContinue; " +
            "if ($_.PnPDeviceID) { & pnputil.exe /remove-device $_.PnPDeviceID | Out-Null } }";

        return RunElevatedAsync("powershell.exe", $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{psCommand}\"");
    }

    internal static IReadOnlyList<string> GetHostsBaselineCandidates()
    {
        return new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ProxyControlNext", "hosts", "hosts.baseline.bak"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ProxyControlNext", "hosts", "hosts.baseline.bak"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "config", "systemprofile", "AppData", "Local", "ProxyControlNext", "hosts", "hosts.baseline.bak")
        };
    }

    public bool RestoreHostsBaselineFallback()
    {
        string hostsPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts");
        IReadOnlyList<string> baselineCandidates = GetHostsBaselineCandidates();

        foreach (string baseline in baselineCandidates)
        {
            if (!File.Exists(baseline) || IsReparsePoint(baseline) || IsReparsePoint(hostsPath))
            {
                continue;
            }

            string? dir = Path.GetDirectoryName(hostsPath);
            if (string.IsNullOrWhiteSpace(dir)) continue;

            string tmp = Path.Combine(dir, $".hosts.pcn.restore.{Guid.NewGuid():N}.tmp");
            try
            {
                File.Copy(baseline, tmp, overwrite: true);
                if (File.Exists(hostsPath))
                {
                    File.Replace(tmp, hostsPath, null, ignoreMetadataErrors: true);
                }
                else
                {
                    File.Move(tmp, hostsPath);
                }
                return true;
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Warning("Hosts", $"Offline hosts baseline restore failed: {ex.Message}");
            }
            finally
            {
                if (File.Exists(tmp))
                {
                    try { File.Delete(tmp); }
                    catch (Exception delEx) { AppLoggerService.Instance.Debug("Hosts", $"Temp file cleanup skipped: {delEx.Message}"); }
                }
            }
        }

        return false;
    }

    public MessageBoxResult ShowExitPrompt(string message, string title) =>
        MessageBox.Show(message, title, MessageBoxButton.YesNoCancel, MessageBoxImage.Question);

    public void ShutdownApplication() => Application.Current?.Shutdown();

    public bool RestartAsAdmin() => SystemProxyHelper.TryRestartAsAdmin();

    public Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        string serviceExe = FirewallServiceInstaller.ResolveServiceExecutablePath();
        return FirewallServiceInstaller.EnsureRunningAsync(
            new ProcessScRunner(),
            serviceExe,
            IsAdministrator,
            allowUacElevation: allowUacElevation);
    }

    public Task<int> UnregisterFirewallServiceAsync(CancellationToken cancellationToken = default) =>
        UnregisterFirewallServiceCoreAsync(
            RunElevatedAsync,
            () => FirewallServiceInstaller.ResolveServiceExecutablePath(),
            File.Exists,
            cancellationToken);

    internal static async Task<int> UnregisterFirewallServiceCoreAsync(
        Func<string, string, CancellationToken, Task<int>> commandRunner,
        Func<string> serviceExeResolver,
        Func<string, bool>? fileExists = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(commandRunner);
        ArgumentNullException.ThrowIfNull(serviceExeResolver);
        Func<string, bool> exists = fileExists ?? File.Exists;

        cancellationToken.ThrowIfCancellationRequested();
        await commandRunner("sc.exe", $"stop {FirewallServiceInstaller.ServiceName}", cancellationToken).ConfigureAwait(false);
        int deleteExitCode = await commandRunner("sc.exe", $"delete {FirewallServiceInstaller.ServiceName}", cancellationToken).ConfigureAwait(false);

        int cleanupExitCode = 0;
        string serviceExe = serviceExeResolver();
        if (!string.IsNullOrWhiteSpace(serviceExe) && exists(serviceExe))
        {
            cleanupExitCode = await commandRunner(serviceExe, "--cleanup-wfp", cancellationToken).ConfigureAwait(false);
        }

        return deleteExitCode != 0 ? deleteExitCode : cleanupExitCode;
    }

    private static bool IsReparsePoint(string path)
    {
        if (!File.Exists(path)) return false;
        try { return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0; }
        catch (Exception ex)
        {
            AppLoggerService.Instance.Debug("Hosts", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"Reparse check failed for '{path}': {ex.Message}"));
            return true;
        }
    }

    private static async Task<int> RunElevatedAsync(string fileName, string args, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        bool isAdmin = SystemProxyHelper.IsAdministrator();
        var psi = new ProcessStartInfo(fileName, args)
        {
            UseShellExecute = !isAdmin,
            Verb = isAdmin ? "" : "runas",
            CreateNoWindow = isAdmin,
            WindowStyle = ProcessWindowStyle.Hidden
        };
        using Process? proc = Process.Start(psi);
        if (proc == null) return -1;
        await proc.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
        return proc.ExitCode;
    }
}
