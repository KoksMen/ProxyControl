using System;
using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Threading.Tasks;
using ProxyControl.Contracts;

namespace ProxyControl.Services;

public interface IScRunner
{
    Task<(int ExitCode, string Output)> RunAsync(string args);
}

public sealed class ProcessScRunner : IScRunner
{
    public async Task<(int ExitCode, string Output)> RunAsync(string args)
    {
        var isAdmin = SystemProxyHelper.IsAdministrator();
        var psi = new ProcessStartInfo("sc.exe", args)
        {
            UseShellExecute = !isAdmin,
            Verb = isAdmin ? "" : "runas",
            RedirectStandardOutput = isAdmin,
            CreateNoWindow = isAdmin,
            WindowStyle = ProcessWindowStyle.Hidden
        };
        using var proc = Process.Start(psi);
        if (proc == null)
        {
            return (-1, string.Empty);
        }

        var output = isAdmin
            ? await proc.StandardOutput.ReadToEndAsync().ConfigureAwait(false)
            : string.Empty;
        await proc.WaitForExitAsync().ConfigureAwait(false);
        return (proc.ExitCode, output);
    }
}

public static class FirewallServiceInstaller
{
    public const string ServiceName = "ProxyControl.Firewall.Service";
    public const string AdminRequiredStatus = "WFP disabled (Administrator required)";

    public static string ResolveServiceExecutablePath(string? baseDirectory = null)
    {
        var rawBaseDir = string.IsNullOrWhiteSpace(baseDirectory)
            ? AppDomain.CurrentDomain.BaseDirectory
            : baseDirectory;

        var baseDir = Path.GetFullPath(rawBaseDir);
        if (TryResolveServiceExeInDirectory(baseDir, out var resolved))
        {
            return resolved;
        }

        if (string.IsNullOrWhiteSpace(baseDirectory) && !string.IsNullOrWhiteSpace(Environment.ProcessPath))
        {
            var processDir = Path.GetDirectoryName(Environment.ProcessPath);
            if (!string.IsNullOrWhiteSpace(processDir) && TryResolveServiceExeInDirectory(Path.GetFullPath(processDir), out var procResolved))
            {
                return procResolved;
            }
        }

        return Path.GetFullPath(Path.Combine(baseDir, "ProxyControl.Firewall.Service.exe"));
    }

    private static bool TryResolveServiceExeInDirectory(string directory, out string resolvedPath)
    {
        var isolatedPath = Path.GetFullPath(Path.Combine(directory, "firewall-service", "ProxyControl.Firewall.Service.exe"));
        if (File.Exists(isolatedPath))
        {
            resolvedPath = isolatedPath;
            return true;
        }

        var rootPath = Path.GetFullPath(Path.Combine(directory, "ProxyControl.Firewall.Service.exe"));
        if (File.Exists(rootPath))
        {
            resolvedPath = rootPath;
            return true;
        }

        resolvedPath = string.Empty;
        return false;
    }

    public static string? ParseBinaryPathName(string qcOutput)
    {
        if (string.IsNullOrWhiteSpace(qcOutput))
        {
            return null;
        }

        foreach (var rawLine in qcOutput.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var idx = rawLine.IndexOf("BINARY_PATH_NAME", StringComparison.OrdinalIgnoreCase);
            if (idx < 0)
            {
                continue;
            }

            var colonIdx = rawLine.IndexOf(':', idx);
            if (colonIdx < 0)
            {
                continue;
            }

            var value = rawLine.Substring(colonIdx + 1).Trim();
            if (value.StartsWith("\"", StringComparison.Ordinal))
            {
                var closeQuoteIdx = value.IndexOf('"', 1);
                if (closeQuoteIdx > 1)
                {
                    return value.Substring(1, closeQuoteIdx - 1);
                }
            }

            var spaceIdx = value.IndexOf(' ');
            if (spaceIdx > 0 && value.Substring(spaceIdx + 1).TrimStart().StartsWith("--", StringComparison.Ordinal))
            {
                return value.Substring(0, spaceIdx);
            }

            return value;
        }

        return null;
    }

    public static bool PathsEqual(string? registeredPath, string expectedPath)
    {
        if (string.IsNullOrWhiteSpace(registeredPath))
        {
            return false;
        }

        try
        {
            var normA = Path.GetFullPath(registeredPath.Trim().Trim('"'));
            var normB = Path.GetFullPath(expectedPath.Trim().Trim('"'));
            return string.Equals(normA, normB, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return string.Equals(registeredPath.Trim(), expectedPath.Trim(), StringComparison.OrdinalIgnoreCase);
        }
    }

    public static bool ValidateServiceBinaryPath(string path, out string? error)
    {
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathRooted(path))
        {
            error = "Invalid service executable path";
            return false;
        }

        try
        {
            if (File.Exists(path))
            {
                var attrs = File.GetAttributes(path);
                if ((attrs & FileAttributes.ReparsePoint) != 0)
                {
                    error = "Service EXE path cannot be a reparse point";
                    return false;
                }
            }
        }
        catch
        {
            error = "Unable to verify service EXE attributes";
            return false;
        }

        error = null;
        return true;
    }

    public static async Task<string> EnsureRunningAsync(
        IScRunner sc,
        string serviceExePath,
        bool isAdmin,
        Func<string, bool>? fileExists = null,
        bool allowUacElevation = false,
        Func<Task<bool>>? healthCheck = null)
    {
        if (!isAdmin && !allowUacElevation)
        {
            return AdminRequiredStatus;
        }

        if (!ValidateServiceBinaryPath(serviceExePath, out var pathError))
        {
            return pathError!;
        }

        bool isAlreadyHealthy = healthCheck != null
            ? await healthCheck().ConfigureAwait(false)
            : sc is ProcessScRunner && await IsServiceHealthyOverPipeAsync(
                AppVersionInfo.GetAssemblyVersion(typeof(FirewallServiceInstaller).Assembly)).ConfigureAwait(false);
        if (isAlreadyHealthy)
        {
            return "Running";
        }

        fileExists ??= File.Exists;
        var query = await sc.RunAsync($"query {ServiceName}").ConfigureAwait(false);

        var binPath = BuildBinPath(serviceExePath);

        if (query.ExitCode != 0)
        {
            if (!fileExists(serviceExePath))
            {
                return "Service EXE not found";
            }

            var create = await sc.RunAsync($"create {ServiceName} binPath= \"{binPath}\" start= auto").ConfigureAwait(false);
            if (create.ExitCode == 1073)
            {
                var configError = await UpdateServiceConfigAsync(sc, binPath).ConfigureAwait(false);
                if (configError != null)
                {
                    return configError;
                }
            }
            else if (create.ExitCode != 0)
            {
                return $"Auto-register failed (code {create.ExitCode})";
            }

            var start = await StartServiceWithRetryAsync(sc).ConfigureAwait(false);
            return FormatStartOutcome(start.ExitCode, "Registered");
        }

        var qc = await sc.RunAsync($"qc {ServiceName}").ConfigureAwait(false);
        var registeredPath = ParseBinaryPathName(qc.Output);
        var hasEnableWfp = qc.Output.Contains("--enable-wfp", StringComparison.OrdinalIgnoreCase);
        var hasNonAutoStart = qc.Output.Contains("START_TYPE", StringComparison.OrdinalIgnoreCase)
            && !qc.Output.Contains("AUTO_START", StringComparison.OrdinalIgnoreCase);
        var hasNonLocalSystem = qc.Output.Contains("SERVICE_START_NAME", StringComparison.OrdinalIgnoreCase)
            && !qc.Output.Contains("LocalSystem", StringComparison.OrdinalIgnoreCase);
        if (registeredPath == null || !PathsEqual(registeredPath, serviceExePath) || !hasEnableWfp || hasNonAutoStart || hasNonLocalSystem)
        {
            if (!fileExists(serviceExePath))
            {
                return "Service EXE not found";
            }

            if (query.Output.Contains("RUNNING", StringComparison.OrdinalIgnoreCase))
            {
                await sc.RunAsync($"stop {ServiceName}").ConfigureAwait(false);
                await WaitForServiceStateAsync(sc, "STOPPED", maxAttempts: 40, delayMs: 250).ConfigureAwait(false);
            }
            else if (query.Output.Contains("STOP_PENDING", StringComparison.OrdinalIgnoreCase))
            {
                await WaitForServiceStateAsync(sc, "STOPPED", maxAttempts: 40, delayMs: 250).ConfigureAwait(false);
            }

            var configError = await UpdateServiceConfigAsync(sc, binPath, enforceLocalSystem: hasNonLocalSystem).ConfigureAwait(false);
            if (configError != null)
            {
                return configError;
            }
            var start = await StartServiceWithRetryAsync(sc).ConfigureAwait(false);
            return FormatStartOutcome(start.ExitCode, "Registered");
        }

        if (query.Output.Contains("STOP_PENDING", StringComparison.OrdinalIgnoreCase))
        {
            await WaitForServiceStateAsync(sc, "STOPPED", maxAttempts: 40, delayMs: 250).ConfigureAwait(false);
            var start = await StartServiceWithRetryAsync(sc).ConfigureAwait(false);
            return FormatStartOutcome(start.ExitCode, "Stopped");
        }

        if (query.Output.Contains("START_PENDING", StringComparison.OrdinalIgnoreCase))
        {
            bool started = await WaitForServiceStateAsync(sc, "RUNNING", maxAttempts: 20, delayMs: 250).ConfigureAwait(false);
            return started ? "Running" : "Start pending";
        }

        if (query.Output.Contains("STOPPED", StringComparison.OrdinalIgnoreCase))
        {
            var start = await StartServiceWithRetryAsync(sc).ConfigureAwait(false);
            return FormatStartOutcome(start.ExitCode, "Stopped");
        }

        if (query.Output.Contains("RUNNING", StringComparison.OrdinalIgnoreCase))
        {
            return "Running";
        }

        return "Unknown";
    }

    private static async Task<bool> IsServiceHealthyOverPipeAsync(string? expectedVersion = null, int timeoutMs = 150)
    {
        try
        {
            var timeout = TimeSpan.FromMilliseconds(timeoutMs);
            var callerVersion = expectedVersion ?? AppVersionInfo.GetAssemblyVersion(typeof(FirewallServiceInstaller).Assembly);
            var client = new NamedPipeIpcClient(IpcConstants.FirewallServicePipeName, "ProxyControl", callerVersion);
            var response = await client.SendAsync(
                IpcCommands.GetHealth,
                connectTimeout: timeout,
                requestTimeout: timeout).ConfigureAwait(false);
            if (!response.Success || string.IsNullOrWhiteSpace(response.PayloadJson))
            {
                return false;
            }

            var health = JsonSerializer.Deserialize<ComponentHealthDto>(response.PayloadJson, IpcFraming.JsonOptions);
            if (health == null || !health.IsHealthy)
            {
                return false;
            }

            if (!string.Equals(health.ProtocolVersion, IpcConstants.ProtocolVersion, StringComparison.Ordinal))
            {
                return false;
            }

            if (!string.IsNullOrWhiteSpace(expectedVersion)
                && !string.Equals(health.ComponentVersion, expectedVersion, StringComparison.Ordinal))
            {
                return false;
            }

            return true;
        }
        catch
        {
            return false;
        }
    }

    private static string FormatStartOutcome(int exitCode, string failurePrefix) =>
        exitCode == 0 || exitCode == 1056
            ? "Running"
            : $"{failurePrefix} (start code {exitCode})";

    private static async Task<(int ExitCode, string Output)> StartServiceWithRetryAsync(IScRunner sc)
    {
        (int ExitCode, string Output) start = (0, string.Empty);
        for (int attempt = 0; attempt < 6; attempt++)
        {
            start = await sc.RunAsync($"start {ServiceName}").ConfigureAwait(false);
            if (start.ExitCode == 0 || start.ExitCode == 1056)
            {
                if (start.Output.Contains("START_PENDING", StringComparison.OrdinalIgnoreCase))
                {
                    for (int poll = 0; poll < 20; poll++)
                    {
                        var state = await sc.RunAsync($"query {ServiceName}").ConfigureAwait(false);
                        if (!state.Output.Contains("START_PENDING", StringComparison.OrdinalIgnoreCase))
                        {
                            break;
                        }
                        await Task.Delay(250).ConfigureAwait(false);
                    }
                }
                return start;
            }

            // 1061 = service cannot accept control messages (e.g. still stopping/starting)
            if (start.ExitCode != 1061 || attempt == 5)
            {
                return start;
            }

            await WaitForServiceStateAsync(sc, "STOPPED", maxAttempts: 8, delayMs: 250).ConfigureAwait(false);
        }

        return start;
    }

    private static async Task<bool> WaitForServiceStateAsync(IScRunner sc, string targetState, int maxAttempts, int delayMs)
    {
        for (var i = 0; i < maxAttempts; i++)
        {
            var poll = await sc.RunAsync($"query {ServiceName}").ConfigureAwait(false);
            if (poll.Output.Contains(targetState, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            await Task.Delay(delayMs).ConfigureAwait(false);
        }

        return false;
    }

    private static async Task<string?> UpdateServiceConfigAsync(IScRunner sc, string binPath, bool enforceLocalSystem = false)
    {
        var objArg = enforceLocalSystem ? " obj= LocalSystem" : string.Empty;
        var config = await sc.RunAsync($"config {ServiceName} binPath= \"{binPath}\" start= auto{objArg}").ConfigureAwait(false);
        return config.ExitCode != 0
            ? $"Config update failed (code {config.ExitCode})"
            : null;
    }

    private static string BuildBinPath(string serviceExePath) => $"\\\"{serviceExePath}\\\" --enable-wfp";

    internal static string ParseScQueryState(string output)
    {
        if (string.IsNullOrWhiteSpace(output)) return "UNKNOWN";
        if (output.Contains("STOPPED", StringComparison.OrdinalIgnoreCase)) return "STOPPED";
        if (output.Contains("STOP_PENDING", StringComparison.OrdinalIgnoreCase)) return "STOP_PENDING";
        if (output.Contains("START_PENDING", StringComparison.OrdinalIgnoreCase)) return "START_PENDING";
        if (output.Contains("RUNNING", StringComparison.OrdinalIgnoreCase)) return "RUNNING";
        return "UNKNOWN";
    }
}
