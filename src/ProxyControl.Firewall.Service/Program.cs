using System;
using System.Security.Principal;
using System.ServiceProcess;
using System.Threading;
using ProxyControl.Contracts;

namespace ProxyControl.Firewall.Service;

internal sealed class FirewallWindowsService : ServiceBase
{
    private readonly FirewallServiceHost _host;

    public FirewallWindowsService(string? pipeName, string? hostsPath, string? stateDir, bool dryRunWfp, string? logsDir = null)
    {
        ServiceName = WfpNextIds.ServiceName;
        CanStop = true;
        _host = new FirewallServiceHost(pipeName, hostsPath, stateDir, dryRunWfp, logsDirectory: logsDir);
    }

    protected override void OnStart(string[] args) => _host.Start();

    protected override void OnStop()
    {
        // Keep PERSISTENT and BOOTTIME WFP filters intact across normal service stop/restart/reboot.
        // Full cleanup is reserved for explicit --cleanup-wfp / uninstall.
        _host.StopAsync(cleanupWfpObjects: false).GetAwaiter().GetResult();
        _host.Dispose();
    }
}

internal static class Program
{
    public static int Main(string[] args)
    {
#if DEBUG
        const bool isDebugBuild = true;
#else
        const bool isDebugBuild = false;
#endif

        ServiceStartupMode mode = ServiceStartupModeResolver.ResolveMode(
            args,
            isUserInteractive: Environment.UserInteractive,
            isDebugBuild: isDebugBuild,
            allowWfpCleanup: true);

        if (mode == ServiceStartupMode.CleanupWfp)
        {
            return RunWfpCleanup();
        }

        if (mode == ServiceStartupMode.RejectInteractive)
        {
            Console.Error.WriteLine(ServiceStartupModeResolver.FormatInteractiveRejectionMessage(FirewallServiceHost.ComponentName));
            return 1;
        }

        string? pipeName = ServiceStartupModeResolver.GetArgValue(args, "--pipe");
        string? hostsPath = ServiceStartupModeResolver.GetArgValue(args, "--hosts-path");
        string? stateDir = ServiceStartupModeResolver.GetArgValue(args, "--state-dir");
        string? logsDir = ServiceStartupModeResolver.GetArgValue(args, "--logs-dir");
        bool dryRunWfp = !ServiceStartupModeResolver.HasFlag(args, "--enable-wfp");

#if DEBUG
        if (mode == ServiceStartupMode.DebugConsole)
        {
            return RunDebugConsole(pipeName, hostsPath, stateDir, dryRunWfp, logsDir);
        }
#endif

        ServiceBase.Run(new FirewallWindowsService(pipeName, hostsPath, stateDir, dryRunWfp, logsDir));
        return 0;
    }

    private static int RunWfpCleanup()
    {
        if (!IsAdministrator())
        {
            Console.Error.WriteLine($"[{FirewallServiceHost.ComponentName}] Administrator privileges are required for --cleanup-wfp.");
            return 1;
        }

        try
        {
            using (var enforcer = new RealWfpEnforcer(_ => { }))
            {
                enforcer.CleanupAllNextObjects();
            }
            Console.WriteLine($"[{FirewallServiceHost.ComponentName}] WFP cleanup complete for provider {WfpNextIds.ProviderKey}.");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[{FirewallServiceHost.ComponentName}] WFP cleanup failed: {ex.Message}");
            return 1;
        }
    }

    private static bool IsAdministrator()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

#if DEBUG
    private static int RunDebugConsole(string? pipeName, string? hostsPath, string? stateDir, bool dryRunWfp, string? logsDir)
    {
        using (var host = new FirewallServiceHost(pipeName, hostsPath, stateDir, dryRunWfp, logsDirectory: logsDir))
        using (var stopEvent = new ManualResetEventSlim(false))
        {
            Console.CancelKeyPress += (_, e) =>
            {
                e.Cancel = true;
                stopEvent.Set();
            };

            host.Start();
            Console.WriteLine($"[{FirewallServiceHost.ComponentName}] v{FirewallServiceHost.ComponentVersion} running in DEBUG console mode (net48, dryRunWfp={dryRunWfp}). Press Ctrl+C to exit.");
            stopEvent.Wait();
            host.StopAsync(cleanupWfpObjects: !dryRunWfp).GetAwaiter().GetResult();
        }

        return 0;
    }
#endif
}
