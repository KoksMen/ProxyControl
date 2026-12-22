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

        ServiceStartupMode mode = ServiceStartupModeResolver.ResolveMode(
            args,
            isUserInteractive: Environment.UserInteractive,
            isDebugBuild: isDebugBuild,
            allowWfpCleanup: false);

        if (mode == ServiceStartupMode.RejectInteractive)
        {
            Console.Error.WriteLine(ServiceStartupModeResolver.FormatInteractiveRejectionMessage(NetworkServiceHost.ComponentName));
            return 1;
        }

        string? networkPipe = ServiceStartupModeResolver.GetArgValue(args, "--pipe");
        string? firewallPipe = ServiceStartupModeResolver.GetArgValue(args, "--firewall-pipe");
        string? dataDir = ServiceStartupModeResolver.GetArgValue(args, "--data-dir");

#if DEBUG
        if (mode == ServiceStartupMode.DebugConsole)
        {
            return await RunDebugConsoleAsync(networkPipe, firewallPipe, dataDir).ConfigureAwait(false);
        }
#endif

        ServiceBase.Run(new NetworkWindowsService(networkPipe, firewallPipe, dataDir));
        return 0;
    }

#if DEBUG
    private static async Task<int> RunDebugConsoleAsync(string? networkPipe, string? firewallPipe, string? dataDir)
    {
        using var host = new NetworkServiceHost(networkPipe, firewallPipe, dataDir);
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
