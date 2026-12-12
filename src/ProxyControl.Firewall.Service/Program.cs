using System;
using System.Linq;
using System.ServiceProcess;
using System.Threading;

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
        if (args.Any(a => string.Equals(a, "--cleanup-wfp", StringComparison.OrdinalIgnoreCase)))
        {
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

        string? pipeName = GetArgValue(args, "--pipe");
        string? hostsPath = GetArgValue(args, "--hosts-path");
        string? stateDir = GetArgValue(args, "--state-dir");
        string? logsDir = GetArgValue(args, "--logs-dir");
        bool dryRunWfp = !args.Any(a => string.Equals(a, "--enable-wfp", StringComparison.OrdinalIgnoreCase));
        bool consoleMode = args.Any(a => string.Equals(a, "--console", StringComparison.OrdinalIgnoreCase)) || Environment.UserInteractive;

        if (consoleMode)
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
                Console.WriteLine($"[{FirewallServiceHost.ComponentName}] Running in console mode (net48, dryRunWfp={dryRunWfp}). Press Ctrl+C to exit.");
                stopEvent.Wait();
                host.StopAsync(cleanupWfpObjects: !dryRunWfp).GetAwaiter().GetResult();
            }

            return 0;
        }

        ServiceBase.Run(new FirewallWindowsService(pipeName, hostsPath, stateDir, dryRunWfp, logsDir));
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
