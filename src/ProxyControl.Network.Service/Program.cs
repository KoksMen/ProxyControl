using System.ServiceProcess;
using ProxyControl.Contracts;

namespace ProxyControl.Network.Service;

internal sealed class NetworkWindowsService : ServiceBase
{
    private readonly NetworkServiceHost _host;

    public NetworkWindowsService(string? networkPipe, string? firewallPipe, string? dataDir)
    {
        ServiceName = "ProxyControlNextNetworkService";
        CanStop = true;
        _host = new NetworkServiceHost(networkPipe, firewallPipe, dataDir);
    }

    protected override void OnStart(string[] args) => _host.Start();

    protected override void OnStop()
    {
        _host.StopAsync().GetAwaiter().GetResult();
        _host.Dispose();
    }
}

internal static class Program
{
    public static async Task<int> Main(string[] args)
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
            allowWfpCleanup: false);

        switch (plan.Mode)
        {
#if DEBUG
            case ServiceStartupMode.DebugConsole:
                return await RunDebugConsoleAsync(plan).ConfigureAwait(false);
#endif

            case ServiceStartupMode.RunWindowsService:
                ServiceBase.Run(new NetworkWindowsService(plan.PipeName, plan.FirewallPipeName, plan.DataDir));
                return 0;

            case ServiceStartupMode.RejectInteractive:
            default:
                Console.Error.WriteLine($"[{NetworkServiceHost.ComponentName}] Must be started by the Windows Service Control Manager (SCM).");
                return 1;
        }
    }

#if DEBUG
    private static async Task<int> RunDebugConsoleAsync(ServiceStartupPlan plan)
    {
        using var host = new NetworkServiceHost(plan.PipeName, plan.FirewallPipeName, plan.DataDir);
        using var stopEvent = new ManualResetEventSlim(false);
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            stopEvent.Set();
        };

        host.Start();
        Console.WriteLine($"[{NetworkServiceHost.ComponentName}] Running in DEBUG console mode. Press Ctrl+C to exit.");
        await Task.Run(() => stopEvent.Wait()).ConfigureAwait(false);
        await host.StopAsync().ConfigureAwait(false);
        return 0;
    }
#endif
}
