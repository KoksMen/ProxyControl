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
/// Pure startup mode and CLI argument helpers that enforce SCM-only execution
/// for release service binaries without automatic Environment.UserInteractive hosting.
/// </summary>
public static class ServiceStartupModeResolver
{
    public static ServiceStartupMode ResolveMode(
        string[] args,
        bool isUserInteractive,
        bool isDebugBuild,
        bool allowWfpCleanup)
    {
        if (args == null) throw new ArgumentNullException(nameof(args));

        if (allowWfpCleanup && HasFlag(args, "--cleanup-wfp"))
        {
            return ServiceStartupMode.CleanupWfp;
        }

        if (isDebugBuild && HasFlag(args, "--console"))
        {
            return ServiceStartupMode.DebugConsole;
        }

        return isUserInteractive
            ? ServiceStartupMode.RejectInteractive
            : ServiceStartupMode.RunWindowsService;
    }

    public static bool HasFlag(string[] args, string flag)
    {
        if (args == null) throw new ArgumentNullException(nameof(args));

        for (int i = 0; i < args.Length; i++)
        {
            if (string.Equals(args[i], flag, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static string? GetArgValue(string[] args, string key)
    {
        if (args == null) throw new ArgumentNullException(nameof(args));

        for (int i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], key, StringComparison.OrdinalIgnoreCase))
            {
                return args[i + 1];
            }
        }

        return null;
    }

    public static string FormatInteractiveRejectionMessage(string componentName) =>
        $"[{componentName}] Must be started by the Windows Service Control Manager (SCM).";
}
