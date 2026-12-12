using System;

namespace ProxyControl.Contracts;

/// <summary>
/// Resolved execution mode for Windows service executables.
/// </summary>
public enum ServiceStartupMode
{
    RunWindowsService = 0,
    CleanupWfp = 1,
    DebugConsole = 2,
    RejectInteractive = 3
}

/// <summary>
/// Parsed CLI options and resolved startup mode for a service binary.
/// </summary>
public sealed class ServiceStartupPlan
{
    public ServiceStartupPlan(
        ServiceStartupMode mode,
        bool dryRunWfp,
        string? pipeName,
        string? firewallPipeName,
        string? hostsPath,
        string? stateDir,
        string? logsDir,
        string? dataDir)
    {
        Mode = mode;
        DryRunWfp = dryRunWfp;
        PipeName = pipeName;
        FirewallPipeName = firewallPipeName;
        HostsPath = hostsPath;
        StateDir = stateDir;
        LogsDir = logsDir;
        DataDir = dataDir;
    }

    public ServiceStartupMode Mode { get; }
    public bool DryRunWfp { get; }
    public string? PipeName { get; }
    public string? FirewallPipeName { get; }
    public string? HostsPath { get; }
    public string? StateDir { get; }
    public string? LogsDir { get; }
    public string? DataDir { get; }
}

/// <summary>
/// Pure startup mode resolver that enforces SCM-only execution for release service binaries
/// and prevents automatic interactive pipe hosting via Environment.UserInteractive.
/// </summary>
public static class ServiceStartupModeResolver
{
    public static ServiceStartupPlan Resolve(
        string[] args,
        bool isUserInteractive,
        bool isDebugBuild,
        bool allowWfpCleanup)
    {
        if (args == null) throw new ArgumentNullException(nameof(args));

        bool dryRunWfp = !HasFlag(args, "--enable-wfp");
        string? pipeName = GetArgValue(args, "--pipe");
        string? firewallPipeName = GetArgValue(args, "--firewall-pipe");
        string? hostsPath = GetArgValue(args, "--hosts-path");
        string? stateDir = GetArgValue(args, "--state-dir");
        string? logsDir = GetArgValue(args, "--logs-dir");
        string? dataDir = GetArgValue(args, "--data-dir");

        ServiceStartupMode mode;
        if (allowWfpCleanup && HasFlag(args, "--cleanup-wfp"))
        {
            mode = ServiceStartupMode.CleanupWfp;
        }
        else if (isDebugBuild && HasFlag(args, "--console"))
        {
            mode = ServiceStartupMode.DebugConsole;
        }
        else if (isUserInteractive)
        {
            mode = ServiceStartupMode.RejectInteractive;
        }
        else
        {
            mode = ServiceStartupMode.RunWindowsService;
        }

        return new ServiceStartupPlan(
            mode,
            dryRunWfp,
            pipeName,
            firewallPipeName,
            hostsPath,
            stateDir,
            logsDir,
            dataDir);
    }

    private static bool HasFlag(string[] args, string flag)
    {
        for (int i = 0; i < args.Length; i++)
        {
            if (string.Equals(args[i], flag, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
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
