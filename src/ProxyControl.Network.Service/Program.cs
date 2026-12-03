using System.ServiceProcess;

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
        string? networkPipe = GetArgValue(args, "--pipe");
        string? firewallPipe = GetArgValue(args, "--firewall-pipe");
        string? dataDir = GetArgValue(args, "--data-dir");
        bool consoleMode = args.Contains("--console", StringComparer.OrdinalIgnoreCase) || Environment.UserInteractive;

        if (consoleMode)
        {
            using var host = new NetworkServiceHost(networkPipe, firewallPipe, dataDir);
            using var stopEvent = new ManualResetEventSlim(false);
            Console.CancelKeyPress += (_, e) =>
            {
                e.Cancel = true;
                stopEvent.Set();
            };

            host.Start();
            Console.WriteLine($"[{NetworkServiceHost.ComponentName}] Running in console mode. Press Ctrl+C to exit.");
            await Task.Run(() => stopEvent.Wait()).ConfigureAwait(false);
            await host.StopAsync().ConfigureAwait(false);
            return 0;
        }

        ServiceBase.Run(new NetworkWindowsService(networkPipe, firewallPipe, dataDir));
        return 0;
    }

    private static string? GetArgValue(string[] args, string key)
    {
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], key, StringComparison.OrdinalIgnoreCase))
            {
                return args[i + 1];
            }
        }

        return null;
    }
}
