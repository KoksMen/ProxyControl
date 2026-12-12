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
        _host.StopAsync(cleanupWfpObjects: true).GetAwaiter().GetResult();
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

        ServiceStartupPlan plan = ServiceStartupModeResolver.Resolve(
            args,
            isUserInteractive: Environment.UserInteractive,
            isDebugBuild: isDebugBuild,
            allowWfpCleanup: true);

        switch (plan.Mode)
        {
            case ServiceStartupMode.CleanupWfp:
                return RunWfpCleanup();

#if DEBUG
            case ServiceStartupMode.DebugConsole:
                return RunDebugConsole(plan);
#endif

            case ServiceStartupMode.RunWindowsService:
                ServiceBase.Run(new FirewallWindowsService(plan.PipeName, plan.HostsPath, plan.StateDir, plan.DryRunWfp, plan.LogsDir));
                return 0;

            case ServiceStartupMode.RejectInteractive:
            default:
                Console.Error.WriteLine($"[{FirewallServiceHost.ComponentName}] Must be started by the Windows Service Control Manager (SCM).");
                return 1;
        }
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
    private static int RunDebugConsole(ServiceStartupPlan plan)
    {
        using (var host = new FirewallServiceHost(plan.PipeName, plan.HostsPath, plan.StateDir, plan.DryRunWfp, logsDirectory: plan.LogsDir))
        using (var stopEvent = new ManualResetEventSlim(false))
        {
            Console.CancelKeyPress += (_, e) =>
            {
                e.Cancel = true;
                stopEvent.Set();
            };

            host.Start();
            Console.WriteLine($"[{FirewallServiceHost.ComponentName}] Running in DEBUG console mode (net48, dryRunWfp={plan.DryRunWfp}). Press Ctrl+C to exit.");
            stopEvent.Wait();
            host.StopAsync(cleanupWfpObjects: !plan.DryRunWfp).GetAwaiter().GetResult();
        }

        return 0;
    }
#endif
}
