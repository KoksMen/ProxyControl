using System;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;

namespace ProxyControl.Services;

internal enum ExitWfpChoice
{
    KeepWfpAndExit,
    DisableWfpAndExit,
    CancelExit
}

internal sealed record ExitWfpPromptResult(ExitWfpChoice Choice, bool DontAskAgain = false);

internal interface ILifecycleWindowHost
{
    bool IsVisible { get; }
    WindowState WindowState { get; set; }
    bool Topmost { get; set; }
    void Show();
    bool Activate();
    void Focus();
}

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
    Task<ExitWfpPromptResult> ShowWfpExitPromptAsync(CancellationToken cancellationToken = default);
    Task<bool> ShowWfpCleanupFailurePromptAsync(string sanitizedError, CancellationToken cancellationToken = default);
    void ShutdownApplication();
    bool RestartAsAdmin();
    Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default);
    Task<int> UnregisterFirewallServiceAsync(CancellationToken cancellationToken = default) => Task.FromResult(0);
}

internal sealed class DefaultLifecycleSystemOperations : ILifecycleSystemOperations
{
    private const string LegacyFirewallServiceName = "ProxyControlNextFirewallService";

    private readonly Func<CancellationToken, Task<ExitWfpPromptResult>>? _wfpExitPromptHandler;
    private readonly Func<string, CancellationToken, Task<bool>>? _wfpCleanupFailureHandler;
    private readonly Func<ILifecycleWindowHost?> _windowHostProvider;

    public DefaultLifecycleSystemOperations()
        : this(null, null, null)
    {
    }

    internal DefaultLifecycleSystemOperations(
        Func<CancellationToken, Task<ExitWfpPromptResult>>? wfpExitPromptHandler,
        Func<string, CancellationToken, Task<bool>>? wfpCleanupFailureHandler,
        Func<ILifecycleWindowHost?>? windowHostProvider = null)
    {
        _wfpExitPromptHandler = wfpExitPromptHandler;
        _wfpCleanupFailureHandler = wfpCleanupFailureHandler;
        _windowHostProvider = windowHostProvider ?? CreateDefaultWindowHost;
    }

    public bool IsAdministrator => SystemProxyHelper.IsAdministrator();

    public void DisableSafetyNet() => SystemProxyHelper.DisableSafetyNet();

    public void RestoreSystemProxy() => SystemProxyHelper.RestoreSystemProxy();

    public void RestoreSystemDnsIfManagedByProxyControl() => SystemProxyHelper.RestoreSystemDnsIfManagedByProxyControl();

    public void FlushSystemDnsCache() => SystemProxyHelper.FlushSystemDnsCache();

    public void StopOrphanedManagedProcesses() => TunService.StopOrphanedManagedProcesses();

    public async Task CleanupFirewallServiceAndWfpAsync()
    {
        await RunElevatedAsync("sc.exe", $"stop {LegacyFirewallServiceName}").ConfigureAwait(false);
        await RunElevatedAsync("sc.exe", $"delete {LegacyFirewallServiceName}").ConfigureAwait(false);
        await UnregisterFirewallServiceAsync(CancellationToken.None).ConfigureAwait(false);
    }

    internal static string BuildTunAdapterCleanupCommand() =>
        "Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { " +
        "$_.Name -match 'ProxyControl|sing-tun|xray-tun' -or " +
        "$_.InterfaceDescription -match 'ProxyControl' " +
        "} | ForEach-Object { " +
        "Disable-NetAdapter -Name $_.Name -Confirm:$false -ErrorAction SilentlyContinue; " +
        "if ($_.PnPDeviceID) { & pnputil.exe /remove-device $_.PnPDeviceID | Out-Null } }";

    public Task RemoveTunAdaptersAsync()
    {
        string psCommand = BuildTunAdapterCleanupCommand();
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

    public Task<ExitWfpPromptResult> ShowWfpExitPromptAsync(CancellationToken cancellationToken = default) =>
        ShowOverlayOnForegroundAsync(
            _wfpExitPromptHandler,
            vm => vm.ShowWfpExitPromptOverlayAsync(cancellationToken),
            new ExitWfpPromptResult(ExitWfpChoice.CancelExit),
            cancellationToken);

    public Task<bool> ShowWfpCleanupFailurePromptAsync(string sanitizedError, CancellationToken cancellationToken = default) =>
        ShowOverlayOnForegroundAsync(
            _wfpCleanupFailureHandler is { } handler ? ct => handler(sanitizedError, ct) : null,
            vm => vm.ShowWfpCleanupFailurePromptOverlayAsync(sanitizedError, cancellationToken),
            false,
            cancellationToken);

    private async Task<T> ShowOverlayOnForegroundAsync<T>(
        Func<CancellationToken, Task<T>>? customHandler,
        Func<ViewModels.MainViewModel, Task<T>> overlayInvoker,
        T fallbackResult,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return await RunOnUiThreadAsync(async () =>
        {
            BringWindowToForeground(_windowHostProvider());
            if (customHandler != null)
            {
                return await customHandler(cancellationToken).ConfigureAwait(true);
            }

            if (Application.Current?.MainWindow?.DataContext is ViewModels.MainViewModel vm)
            {
                return await overlayInvoker(vm).ConfigureAwait(true);
            }

            return fallbackResult;
        }, cancellationToken).ConfigureAwait(false);
    }

    internal static void BringWindowToForeground(ILifecycleWindowHost? window)
    {
        if (window == null) return;
        if (!window.IsVisible)
        {
            window.Show();
        }
        if (window.WindowState == WindowState.Minimized)
        {
            window.WindowState = WindowState.Normal;
        }
        if (!window.Topmost)
        {
            window.Topmost = true;
            window.Topmost = false;
        }
        window.Activate();
        window.Focus();
    }

    private static ILifecycleWindowHost? CreateDefaultWindowHost()
    {
        var mainWindow = Application.Current?.MainWindow;
        return mainWindow != null ? new WpfLifecycleWindowHost(mainWindow) : null;
    }

    private static async Task<T> RunOnUiThreadAsync<T>(Func<Task<T>> action, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher == null || dispatcher.CheckAccess())
        {
            return await action().ConfigureAwait(false);
        }

        return await await dispatcher.InvokeAsync(action).Task.ConfigureAwait(false);
    }

    private sealed class WpfLifecycleWindowHost(Window window) : ILifecycleWindowHost
    {
        public bool IsVisible => window.IsVisible;
        public WindowState WindowState
        {
            get => window.WindowState;
            set => window.WindowState = value;
        }
        public bool Topmost
        {
            get => window.Topmost;
            set => window.Topmost = value;
        }
        public void Show() => window.Show();
        public bool Activate() => window.Activate();
        public void Focus() => window.Focus();
    }

    public void ShutdownApplication()
    {
        if (Application.Current?.MainWindow is Views.Hub.HubWindow hubWindow)
        {
            hubWindow.PlayExitAnimationAndShutdown();
            return;
        }

        Application.Current?.Shutdown();
    }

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

    public Task<int> UnregisterFirewallServiceAsync(CancellationToken cancellationToken = default)
    {
        var scRunner = new ProcessScRunner();
        return UnregisterFirewallServiceCoreAsync(
            RunElevatedAsync,
            () => FirewallServiceInstaller.ResolveServiceExecutablePath(),
            File.Exists,
            serviceName => QueryServiceStateAsync(scRunner, serviceName),
            cancellationToken);
    }

    internal static Task<int> UnregisterFirewallServiceCoreAsync(
        Func<string, string, CancellationToken, Task<int>> commandRunner,
        Func<string> serviceExeResolver,
        Func<string, bool>? fileExists = null,
        CancellationToken cancellationToken = default) =>
        UnregisterFirewallServiceCoreAsync(
            commandRunner,
            serviceExeResolver,
            fileExists,
            queryServiceState: null,
            cancellationToken);

    internal static async Task<int> UnregisterFirewallServiceCoreAsync(
        Func<string, string, CancellationToken, Task<int>> commandRunner,
        Func<string> serviceExeResolver,
        Func<string, bool>? fileExists,
        Func<string, Task<string>>? queryServiceState,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(commandRunner);
        ArgumentNullException.ThrowIfNull(serviceExeResolver);
        Func<string, bool> exists = fileExists ?? File.Exists;

        cancellationToken.ThrowIfCancellationRequested();
        await commandRunner("sc.exe", $"stop {FirewallServiceInstaller.ServiceName}", cancellationToken).ConfigureAwait(false);

        if (queryServiceState != null)
        {
            for (int attempt = 0; attempt < 25; attempt++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string state = await queryServiceState(FirewallServiceInstaller.ServiceName).ConfigureAwait(false);
                if (string.Equals(state, "STOPPED", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(state, "NOT_INSTALLED", StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }
                await Task.Delay(200, cancellationToken).ConfigureAwait(false);
            }
        }

        int deleteExitCode = await commandRunner("sc.exe", $"delete {FirewallServiceInstaller.ServiceName}", cancellationToken).ConfigureAwait(false);

        int cleanupExitCode = 0;
        string serviceExe = serviceExeResolver();
        if (!string.IsNullOrWhiteSpace(serviceExe) && exists(serviceExe))
        {
            cleanupExitCode = await commandRunner(serviceExe, "--cleanup-wfp", cancellationToken).ConfigureAwait(false);
        }

        return deleteExitCode != 0 ? deleteExitCode : cleanupExitCode;
    }

    private static async Task<string> QueryServiceStateAsync(IScRunner scRunner, string serviceName)
    {
        var (exitCode, output) = await scRunner.RunAsync($"query {serviceName}").ConfigureAwait(false);
        if (exitCode == 1060)
        {
            return "NOT_INSTALLED";
        }
        return FirewallServiceInstaller.ParseScQueryState(output);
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
