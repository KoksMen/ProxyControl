using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;

namespace ProxyControl.Cores;

public sealed record CliConfigValidationResult(
    bool IsValid,
    int ExitCode,
    string SanitizedOutput);

public sealed record CoreConnectionLogEntry(
    long Sequence,
    DateTimeOffset TimestampUtc,
    string CoreName,
    string Protocol,
    string DestinationHost,
    int DestinationPort,
    string Action,
    string RawLine);

public interface ICoreLifecycleCleanup
{
    int StopOrphanedManagedProcesses(IEnumerable<string> managedExecutablePaths, int? excludePid = null);
    int CleanupResidualTunAdapters(IEnumerable<string> adapterNames);
}

internal sealed class DefaultCoreLifecycleCleanup : ICoreLifecycleCleanup
{
    private readonly InMemoryDiagnosticSink? _diagnostics;

    public DefaultCoreLifecycleCleanup(InMemoryDiagnosticSink? diagnostics = null)
    {
        _diagnostics = diagnostics;
    }

    public int StopOrphanedManagedProcesses(IEnumerable<string> managedExecutablePaths, int? excludePid = null) =>
        CoreProcessManager.StopOrphanedManagedProcesses(managedExecutablePaths, excludePid, _diagnostics);

    public int CleanupResidualTunAdapters(IEnumerable<string> adapterNames) =>
        CoreProcessManager.CleanupResidualTunAdapters(adapterNames, _diagnostics);
}

public sealed class CoreProcessManager : IDisposable
{
    public const int MaxConnectionLogEntries = 2000;

    private static readonly Regex SingBoxConnIdRegex = new(
        @"\[(?<cid>\d+)\s+[^\]]+\]",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex SingBoxOutboundRegex = new(
        @"outbound/(?<kind>[^\[\]:\s]+)(?:\[(?<tag>[^\]]+)\])?:\s+outbound\s+(?<pkt>packet\s+)?connection\s+to\s+(?<dest>\S+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex SingBoxInboundRegex = new(
        @"inbound/(?<kind>[^\[\]:\s]+)(?:\[(?<tag>[^\]]+)\])?:\s+inbound\s+(?<pkt>packet\s+)?connection(?:\s+from\s+\S+)?\s+to\s+(?<dest>\S+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex SingBoxRejectedRegex = new(
        @"(?:rejected|blocked)(?:\s+(?<pkt>packet))?(?:\s+connection)?\s+to\s+(?<dest>\S+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex XrayAcceptedRegex = new(
        @"accepted\s+(?<proto>tcp|udp):(?<dest>\S+)\s+\[(?<route>[^\]]+)\]",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex XrayDetourRegex = new(
        @"taking\s+detour\s+\[(?<tag>[^\]]+)\]\s+for\s+\[(?<proto>tcp|udp):(?<dest>[^\]]+)\]",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex XrayDefaultRouteRegex = new(
        @"default\s+route\s+for\s+(?<proto>tcp|udp):(?<dest>\S+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex XrayRejectedRegex = new(
        @"rejected\s+(?<proto>tcp|udp):(?<dest>\S+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly string[] DefaultTunAdapterNames =
    {
        "ProxyControlNextTUN",
        "ProxyControlTUN",
        "sing-tun",
        "xray-tun"
    };

    private static readonly ConcurrentDictionary<int, byte> ActiveManagedPids = new();
    private static readonly ConcurrentDictionary<int, byte> ActiveValidationPids = new();
    private static readonly object ProcessLifecycleGate = new();
    private static readonly object ValidationCacheSync = new();
    private static readonly JsonSerializerOptions ValidationCacheJsonOptions = new() { WriteIndented = true };
    private static readonly Dictionary<string, CliValidationCacheEntry> ValidationCacheMemory = new(StringComparer.OrdinalIgnoreCase);
    private static bool _validationCacheLoaded;

    private readonly string _validationCacheFilePath;

    private readonly InMemoryDiagnosticSink _diagnostics;
    private readonly ICoreLifecycleCleanup _cleanup;
    private readonly SafeJobHandle? _jobHandle;
    private readonly HashSet<string> _knownExecutablePaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _knownTunAdapterNames = new(DefaultTunAdapterNames, StringComparer.OrdinalIgnoreCase);
    private readonly object _sync = new();
    private readonly object _connectionLogSync = new();
    private readonly LinkedList<(CoreConnectionLogEntry Entry, string? ConnId)> _connectionLogs = new();
    private readonly Dictionary<string, LinkedListNode<(CoreConnectionLogEntry Entry, string? ConnId)>> _pendingSingBoxInboundByConnId = new(StringComparer.Ordinal);
    private long _nextConnectionLogSequence;
    private Process? _activeProcess;
    private int _activeProcessId;
    private bool _disposed;

    public CoreProcessManager(InMemoryDiagnosticSink diagnostics, ICoreLifecycleCleanup? cleanup = null)
    {
        _diagnostics = diagnostics ?? throw new ArgumentNullException(nameof(diagnostics));
        _cleanup = cleanup ?? new DefaultCoreLifecycleCleanup(_diagnostics);
        _jobHandle = CreateKillOnCloseJob();
        _validationCacheFilePath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "ProxyControlNext",
            "generated",
            "cli-validation-cache.json");
    }

    public bool IsRunning => _activeProcess is { HasExited: false };

    public static IReadOnlyList<string> GetManagedCoreExecutablePaths(IEnumerable<string>? extraManagedPaths = null)
    {
        var managedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void TryAddPath(string? path)
        {
            if (string.IsNullOrWhiteSpace(path)) return;
            string normalized = AppPathMatcher.NormalizeFullPath(path);
            if (!string.IsNullOrWhiteSpace(normalized))
            {
                managedPaths.Add(normalized);
            }
        }

        if (extraManagedPaths != null)
        {
            foreach (string p in extraManagedPaths) TryAddPath(p);
        }

        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        foreach (string exeName in new[] { "sing-box.exe", "xray.exe" })
        {
            TryAddPath(Path.Combine(AppContext.BaseDirectory, "cores", exeName));
            TryAddPath(Path.Combine(AppContext.BaseDirectory, "artifacts", "cores", exeName));
            TryAddPath(EssentialRuleConventions.FindCoreExecutable(exeName));
            TryAddPath(Path.Combine(localAppData, "ProxyControlNext", "cores", exeName));
            TryAddPath(Path.Combine(localAppData, "ProxyControl", "cores", exeName));

            // Also collect any sibling/parent cores or artifacts\cores binaries (e.g. when both exist)
            string? dir = AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar);
            for (int i = 0; i < 6 && !string.IsNullOrEmpty(dir); i++)
            {
                string? parent = Directory.GetParent(dir)?.FullName;
                if (string.IsNullOrEmpty(parent)) break;

                string sibling = Path.Combine(parent, "cores", exeName);
                if (File.Exists(sibling)) TryAddPath(sibling);

                string artifactsCore = Path.Combine(parent, "artifacts", "cores", exeName);
                if (File.Exists(artifactsCore)) TryAddPath(artifactsCore);

                dir = parent;
            }
        }

        TryAddPath(Path.Combine(localAppData, "ProxyControl", "tun", "sing-box.exe"));
        return managedPaths.ToList();
    }

    public static int StopOrphanedManagedProcesses(
        IEnumerable<string>? extraManagedPaths = null,
        int? excludePid = null,
        InMemoryDiagnosticSink? diagnostics = null)
    {
        var managedPaths = new HashSet<string>(
            GetManagedCoreExecutablePaths(extraManagedPaths),
            StringComparer.OrdinalIgnoreCase);

        if (managedPaths.Count == 0) return 0;

        int stopped = 0;
        lock (ProcessLifecycleGate)
        {
            foreach (string procName in new[] { "sing-box", "xray" })
            {
                foreach (Process proc in Process.GetProcessesByName(procName))
                {
                    try
                    {
                        if ((excludePid.HasValue && proc.Id == excludePid.Value)
                            || ActiveManagedPids.ContainsKey(proc.Id)
                            || ActiveValidationPids.ContainsKey(proc.Id))
                        {
                            continue;
                        }

                        string? exePath = proc.MainModule?.FileName;
                        if (string.IsNullOrWhiteSpace(exePath))
                        {
                            continue;
                        }

                        string normalizedProcPath = AppPathMatcher.NormalizeFullPath(exePath);
                        if (!managedPaths.Contains(normalizedProcPath))
                        {
                            continue;
                        }

                        proc.Kill(entireProcessTree: true);
                        proc.WaitForExit(3000);
                        stopped++;
                    }
                    catch (Exception ex)
                    {
                        LogCleanupWarning(diagnostics, $"Orphaned {procName} PID cleanup skipped: {ex.Message}");
                    }
                    finally
                    {
                        proc.Dispose();
                    }
                }
            }
        }

        return stopped;
    }

    public static int CleanupResidualTunAdapters(
        IEnumerable<string>? adapterNames = null,
        InMemoryDiagnosticSink? diagnostics = null)
    {
        var targets = new HashSet<string>(DefaultTunAdapterNames, StringComparer.OrdinalIgnoreCase);
        if (adapterNames != null)
        {
            foreach (string name in adapterNames)
            {
                if (!string.IsNullOrWhiteSpace(name))
                {
                    targets.Add(name.Trim());
                }
            }
        }

        List<string> presentAdapters = FindMatchingTunAdapters(targets, diagnostics);
        if (presentAdapters.Count == 0)
        {
            return 0;
        }

        int cleaned = 0;
        foreach (string adapterName in presentAdapters)
        {
            if (TryDeleteInterfaceViaNetsh(adapterName, diagnostics))
            {
                cleaned++;
            }
        }

        if (cleaned > 0)
        {
            Thread.Sleep(250);
        }

        List<string> remainingAdapters = FindMatchingTunAdapters(targets, diagnostics);
        if (remainingAdapters.Count > 0)
        {
            cleaned += TryRemoveTunPnpDevices(remainingAdapters, diagnostics);
        }

        return cleaned;
    }

    public static bool IsProxyControlTunAdapter(string? adapterName, string? interfaceDescription)
    {
        string name = adapterName?.Trim() ?? string.Empty;
        string desc = interfaceDescription?.Trim() ?? string.Empty;

        if (name.Contains("ProxyControl", StringComparison.OrdinalIgnoreCase)
            || name.Equals("sing-tun", StringComparison.OrdinalIgnoreCase)
            || name.Equals("xray-tun", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return desc.Contains("ProxyControl", StringComparison.OrdinalIgnoreCase);
    }

    private static List<string> FindMatchingTunAdapters(
        HashSet<string> targets,
        InMemoryDiagnosticSink? diagnostics)
    {
        try
        {
            return NetworkInterface.GetAllNetworkInterfaces()
                .Where(ni =>
                    targets.Contains(ni.Name)
                    || IsProxyControlTunAdapter(ni.Name, ni.Description))
                .Select(ni => ni.Name)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
        }
        catch (Exception ex)
        {
            LogCleanupWarning(diagnostics, $"Failed to enumerate network adapters during TUN cleanup: {ex.Message}");
            return [];
        }
    }

    private static bool TryDeleteInterfaceViaNetsh(string adapterName, InMemoryDiagnosticSink? diagnostics)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "netsh.exe",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            psi.ArgumentList.Add("interface");
            psi.ArgumentList.Add("delete");
            psi.ArgumentList.Add("interface");
            psi.ArgumentList.Add($"name={adapterName}");

            using Process? proc = Process.Start(psi);
            if (proc == null) return false;
            proc.WaitForExit(5000);
            return proc.ExitCode == 0;
        }
        catch (Exception ex)
        {
            LogCleanupWarning(diagnostics, $"netsh delete interface '{adapterName}' failed: {ex.Message}");
            return false;
        }
    }

    private static int TryRemoveTunPnpDevices(
        IReadOnlyCollection<string> remainingAdapters,
        InMemoryDiagnosticSink? diagnostics)
    {
        if (remainingAdapters.Count == 0)
        {
            return 0;
        }

        try
        {
            const string script =
                "$targets = ($env:PCN_TARGET_ADAPTERS -split '\\|' | Where-Object { $_ }); " +
                "$removed = 0; " +
                "foreach ($a in Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue) { " +
                "  if (($targets -contains $a.Name) -or ($a.Name -match 'ProxyControl|sing-tun|xray-tun') -or ($a.InterfaceDescription -match 'ProxyControl')) { " +
                "    Disable-NetAdapter -Name $a.Name -Confirm:$false -ErrorAction SilentlyContinue | Out-Null; " +
                "    if ($a.PnPDeviceID) { " +
                "      & pnputil.exe /remove-device $a.PnPDeviceID | Out-Null; " +
                "      if ($LASTEXITCODE -eq 0) { $removed++ } " +
                "    } " +
                "  } " +
                "}; " +
                "Write-Output $removed";

            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            psi.Environment["PCN_TARGET_ADAPTERS"] = string.Join("|", remainingAdapters);
            psi.ArgumentList.Add("-NoProfile");
            psi.ArgumentList.Add("-NonInteractive");
            psi.ArgumentList.Add("-Command");
            psi.ArgumentList.Add(script);

            using Process? proc = Process.Start(psi);
            if (proc == null) return 0;
            string output = proc.StandardOutput.ReadToEnd();
            proc.WaitForExit(5000);
            return int.TryParse(output.Trim(), out int count) ? count : 0;
        }
        catch (Exception ex)
        {
            LogCleanupWarning(diagnostics, $"Wintun PnP fallback removal failed: {ex.Message}");
            return 0;
        }
    }

    private static void LogCleanupWarning(InMemoryDiagnosticSink? diagnostics, string message)
    {
        Trace.TraceWarning(message);
        diagnostics?.Record("Warning", "CoreProcessManager", "cleanup", message);
    }

    public async Task<CliConfigValidationResult> ValidateConfigViaCliAsync(
        CoreEngineKind core,
        string executablePath,
        string configJson,
        string correlationId,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(configJson);

        if (!File.Exists(executablePath))
        {
            return new(false, -1, $"Core executable not found: '{executablePath}'.");
        }

        CliValidationCacheEntry? cacheKey = TryBuildValidationCacheEntry(core, executablePath, configJson);
        if (cacheKey != null && IsValidationCacheHit(cacheKey))
        {
            _diagnostics.Record(
                "Info",
                $"CoreValidator:{core}",
                correlationId,
                "CLI config validation cache hit; skipping core check process.");
            return new(true, 0, string.Empty);
        }

        string tempFile = Path.Combine(Path.GetTempPath(), $"pcn-validate-{Guid.NewGuid():N}.json");
        try
        {
            await File.WriteAllTextAsync(tempFile, configJson, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), cancellationToken).ConfigureAwait(false);

            var psi = new ProcessStartInfo
            {
                FileName = executablePath,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };

            if (core == CoreEngineKind.Xray)
            {
                psi.ArgumentList.Add("run");
                psi.ArgumentList.Add("-test");
                psi.ArgumentList.Add("-c");
                psi.ArgumentList.Add(tempFile);
            }
            else
            {
                psi.ArgumentList.Add("check");
                psi.ArgumentList.Add("-c");
                psi.ArgumentList.Add(tempFile);
            }

            Process proc;
            int validationPid;
            lock (ProcessLifecycleGate)
            {
                proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start core validation process.");
                validationPid = proc.Id;
                ActiveValidationPids[validationPid] = 0;
            }
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(15));
            using (proc)
            try
            {
                Task<string> stdoutTask = proc.StandardOutput.ReadToEndAsync(timeoutCts.Token);
                Task<string> stderrTask = proc.StandardError.ReadToEndAsync(timeoutCts.Token);

                await proc.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
                string combined = SecretSanitizer.Sanitize((await stdoutTask.ConfigureAwait(false)) + "\n" + (await stderrTask.ConfigureAwait(false))).Trim();

                _diagnostics.Record(
                    proc.ExitCode == 0 ? "Info" : "Warning",
                    $"CoreValidator:{core}",
                    correlationId,
                    $"CLI config validation exited with code {proc.ExitCode}.");

                if (proc.ExitCode == 0 && cacheKey != null)
                {
                    StoreValidationCacheEntry(cacheKey, correlationId);
                }
                else
                {
                    InvalidateValidationCache(core, correlationId);
                }

                return new(proc.ExitCode == 0, proc.ExitCode, combined);
            }
            catch (OperationCanceledException)
            {
                try
                {
                    if (!proc.HasExited)
                    {
                        proc.Kill(entireProcessTree: true);
                    }
                }
                catch
                {
                    // Process may have exited concurrently.
                }

                if (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }

                _diagnostics.Record(
                    "Warning",
                    $"CoreValidator:{core}",
                    correlationId,
                    "CLI config validation timed out after 15s and process tree was killed.");

                InvalidateValidationCache(core, correlationId);

                return new(false, -1, "Core CLI config validation timed out after 15s.");
            }
            finally
            {
                ActiveValidationPids.TryRemove(validationPid, out _);
            }
        }
        finally
        {
            try
            {
                if (File.Exists(tempFile)) File.Delete(tempFile);
            }
            catch (Exception ex)
            {
                _diagnostics.Record("Warning", "CoreValidator", correlationId, $"Failed to delete temp validation config '{tempFile}': {ex.Message}");
            }
        }
    }

    public async Task StartAsync(
        CoreEngineKind core,
        string executablePath,
        string configFilePath,
        string correlationId,
        CancellationToken cancellationToken = default,
        string? tunInterfaceName = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        lock (_sync)
        {
            if (!string.IsNullOrWhiteSpace(executablePath))
            {
                _knownExecutablePaths.Add(AppPathMatcher.NormalizeFullPath(executablePath));
            }
            if (!string.IsNullOrWhiteSpace(tunInterfaceName))
            {
                _knownTunAdapterNames.Add(tunInterfaceName!.Trim());
            }
        }

        Stop();

        var psi = new ProcessStartInfo
        {
            FileName = executablePath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };

        psi.ArgumentList.Add("run");
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add(configFilePath);
        if (core == CoreEngineKind.SingBox)
        {
            psi.ArgumentList.Add("--disable-color");
        }

        var startupErrors = new List<string>();
        var proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
        proc.OutputDataReceived += (_, e) =>
        {
            if (!string.IsNullOrWhiteSpace(e.Data))
            {
                RecordStartupLine(startupErrors, e.Data);
                RecordCoreOutputLine(core, e.Data);
                _diagnostics.Record("Info", $"Core:{core}", correlationId, e.Data);
            }
        };
        proc.ErrorDataReceived += (_, e) =>
        {
            if (!string.IsNullOrWhiteSpace(e.Data))
            {
                RecordStartupLine(startupErrors, e.Data);
                RecordCoreOutputLine(core, e.Data);
                _diagnostics.Record("Warning", $"Core:{core}", correlationId, e.Data);
            }
        };

        int startedPid = 0;
        bool failedToStart = false;
        lock (ProcessLifecycleGate)
        {
            if (!proc.Start())
            {
                failedToStart = true;
            }
            else
            {
                if (_jobHandle is { IsInvalid: false })
                {
                    AssignProcessToJobObject(_jobHandle, proc.Handle);
                }

                startedPid = proc.Id;
                ActiveManagedPids[startedPid] = 0;
                Volatile.Write(ref _activeProcessId, startedPid);
            }
        }
        if (failedToStart)
        {
            proc.Dispose();
            InvalidateValidationCache(core, correlationId);
            string? validationDetail = await TryRevalidateConfigAfterStartFailureAsync(
                core, executablePath, configFilePath, correlationId, cancellationToken).ConfigureAwait(false);
            throw new InvalidOperationException(
                string.IsNullOrWhiteSpace(validationDetail)
                    ? $"Failed to start {core} process."
                    : $"Failed to start {core} process. {validationDetail}");
        }
        proc.BeginOutputReadLine();
        proc.BeginErrorReadLine();
        _activeProcess = proc;

        // Verify the core stays alive past initial config/TUN/port binding (250ms)
        for (int i = 0; i < 5; i++)
        {
            if (proc.HasExited) break;
            await Task.Delay(50, cancellationToken).ConfigureAwait(false);
        }

        if (proc.HasExited)
        {
            Interlocked.CompareExchange(ref _activeProcess, null, proc);
            Interlocked.CompareExchange(ref _activeProcessId, 0, startedPid);
            ActiveManagedPids.TryRemove(startedPid, out _);
            string detail;
            lock (startupErrors)
            {
                detail = startupErrors.Count > 0
                    ? SecretSanitizer.Sanitize(string.Join(" | ", startupErrors))
                    : $"exit code {proc.ExitCode}";
            }
            int exitCode = proc.ExitCode;
            proc.Dispose();

            InvalidateValidationCache(core, correlationId);
            string? validationDetail = await TryRevalidateConfigAfterStartFailureAsync(
                core, executablePath, configFilePath, correlationId, cancellationToken).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(validationDetail))
            {
                detail = $"{detail} | {validationDetail}";
            }

            throw new InvalidOperationException($"{core} failed during startup (exit {exitCode}): {detail}");
        }
    }

    private sealed record CliValidationCacheEntry(
        string CoreKind,
        string CoreExePath,
        long CoreExeLength,
        long CoreExeLastWriteUtcTicks,
        string ConfigSha256);

    private static CliValidationCacheEntry? TryBuildValidationCacheEntry(
        CoreEngineKind core,
        string executablePath,
        string configJson)
    {
        try
        {
            var fileInfo = new FileInfo(executablePath);
            if (!fileInfo.Exists)
            {
                return null;
            }

            string normalizedExePath = AppPathMatcher.NormalizeFullPath(executablePath);
            byte[] hashBytes = SHA256.HashData(Encoding.UTF8.GetBytes(configJson));
            string configSha256 = Convert.ToHexString(hashBytes).ToLowerInvariant();

            return new CliValidationCacheEntry(
                core.ToString(),
                normalizedExePath,
                fileInfo.Length,
                fileInfo.LastWriteTimeUtc.Ticks,
                configSha256);
        }
        catch
        {
            return null;
        }
    }

    private void EnsureValidationCacheLoadedNoLock()
    {
        if (_validationCacheLoaded)
        {
            return;
        }

        _validationCacheLoaded = true;
        try
        {
            if (!File.Exists(_validationCacheFilePath))
            {
                return;
            }

            string json = File.ReadAllText(_validationCacheFilePath, Encoding.UTF8);
            Dictionary<string, CliValidationCacheEntry>? loaded =
                JsonSerializer.Deserialize<Dictionary<string, CliValidationCacheEntry>>(json, ValidationCacheJsonOptions);
            if (loaded == null)
            {
                return;
            }

            foreach ((string key, CliValidationCacheEntry entry) in loaded)
            {
                if (!string.IsNullOrWhiteSpace(key) && entry != null)
                {
                    ValidationCacheMemory[key] = entry;
                }
            }
        }
        catch (Exception ex)
        {
            _diagnostics.Record("Warning", "CoreValidator", "cache", $"Failed to load CLI validation cache: {ex.Message}");
        }
    }

    private bool IsValidationCacheHit(CliValidationCacheEntry expected)
    {
        lock (ValidationCacheSync)
        {
            EnsureValidationCacheLoadedNoLock();
            if (!ValidationCacheMemory.TryGetValue(expected.CoreKind, out CliValidationCacheEntry? cached))
            {
                return false;
            }

            return string.Equals(cached.CoreKind, expected.CoreKind, StringComparison.OrdinalIgnoreCase)
                && string.Equals(cached.CoreExePath, expected.CoreExePath, StringComparison.OrdinalIgnoreCase)
                && cached.CoreExeLength == expected.CoreExeLength
                && cached.CoreExeLastWriteUtcTicks == expected.CoreExeLastWriteUtcTicks
                && string.Equals(cached.ConfigSha256, expected.ConfigSha256, StringComparison.OrdinalIgnoreCase);
        }
    }

    private void StoreValidationCacheEntry(CliValidationCacheEntry entry, string correlationId)
    {
        try
        {
            lock (ValidationCacheSync)
            {
                EnsureValidationCacheLoadedNoLock();
                ValidationCacheMemory[entry.CoreKind] = entry;
                PersistValidationCacheNoLock(correlationId);
            }
        }
        catch (Exception ex)
        {
            _diagnostics.Record("Warning", "CoreValidator", correlationId, $"Failed to update CLI validation cache: {ex.Message}");
        }
    }

    private void InvalidateValidationCache(CoreEngineKind core, string correlationId)
    {
        try
        {
            lock (ValidationCacheSync)
            {
                EnsureValidationCacheLoadedNoLock();
                if (ValidationCacheMemory.Remove(core.ToString()))
                {
                    PersistValidationCacheNoLock(correlationId);
                }
            }
        }
        catch (Exception ex)
        {
            _diagnostics.Record("Warning", "CoreValidator", correlationId, $"Failed to invalidate CLI validation cache: {ex.Message}");
        }
    }

    private void PersistValidationCacheNoLock(string correlationId)
    {
        try
        {
            string? dir = Path.GetDirectoryName(_validationCacheFilePath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            string json = JsonSerializer.Serialize(ValidationCacheMemory, ValidationCacheJsonOptions);
            string tempPath = _validationCacheFilePath + ".tmp";
            File.WriteAllText(tempPath, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            File.Move(tempPath, _validationCacheFilePath, overwrite: true);
        }
        catch (Exception ex)
        {
            _diagnostics.Record("Warning", "CoreValidator", correlationId, $"Failed to persist CLI validation cache: {ex.Message}");
        }
    }

    private async Task<string?> TryRevalidateConfigAfterStartFailureAsync(
        CoreEngineKind core,
        string executablePath,
        string configFilePath,
        string correlationId,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(configFilePath) || !File.Exists(configFilePath))
        {
            return null;
        }

        try
        {
            string configJson = await File.ReadAllTextAsync(configFilePath, Encoding.UTF8, cancellationToken).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(configJson))
            {
                return null;
            }

            CliConfigValidationResult validation = await ValidateConfigViaCliAsync(
                core, executablePath, configJson, correlationId, cancellationToken).ConfigureAwait(false);
            if (!validation.IsValid)
            {
                return $"{core} check failed (exit {validation.ExitCode}): {validation.SanitizedOutput}";
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _diagnostics.Record("Warning", $"CoreValidator:{core}", correlationId, $"Fallback CLI validation after start failure failed: {ex.Message}");
        }

        return null;
    }

    public bool RecordCoreOutputLine(CoreEngineKind core, string? line, DateTimeOffset? timestampUtc = null)
    {
        if (!TryParseConnectionLogLineInternal(core, line, timestampUtc ?? DateTimeOffset.UtcNow, out CoreConnectionLogEntry? parsed, out string? connId, out bool isInbound)
            || parsed == null)
        {
            return false;
        }

        lock (_connectionLogSync)
        {
            if (!isInbound && !string.IsNullOrEmpty(connId) && _pendingSingBoxInboundByConnId.TryGetValue(connId, out var inboundNode))
            {
                if (inboundNode.List == _connectionLogs)
                {
                    _connectionLogs.Remove(inboundNode);
                }
                _pendingSingBoxInboundByConnId.Remove(connId);
            }

            long sequence = ++_nextConnectionLogSequence;
            CoreConnectionLogEntry entry = parsed with { Sequence = sequence };

            while (_connectionLogs.Count >= MaxConnectionLogEntries && _connectionLogs.First != null)
            {
                var oldest = _connectionLogs.First;
                string? oldConnId = oldest.Value.ConnId;
                _connectionLogs.RemoveFirst();
                if (!string.IsNullOrEmpty(oldConnId)
                    && _pendingSingBoxInboundByConnId.TryGetValue(oldConnId, out var mapped)
                    && ReferenceEquals(mapped, oldest))
                {
                    _pendingSingBoxInboundByConnId.Remove(oldConnId);
                }
            }

            var added = _connectionLogs.AddLast((entry, isInbound ? connId : null));
            if (isInbound && !string.IsNullOrEmpty(connId))
            {
                _pendingSingBoxInboundByConnId[connId] = added;
            }
        }

        return true;
    }

    public IReadOnlyList<CoreConnectionLogEntry> GetRecentConnectionLogs(long afterSequence = 0, DateTimeOffset? sinceUtc = null)
    {
        lock (_connectionLogSync)
        {
            if (_connectionLogs.Count == 0)
            {
                return Array.Empty<CoreConnectionLogEntry>();
            }

            // If the client's cursor is ahead of this instance's sequence counter
            // (e.g. after Network.Service / CoreProcessManager restart), reset it
            // so new entries are not dropped until the sequence catches up.
            if (afterSequence > _nextConnectionLogSequence)
            {
                afterSequence = 0;
            }

            var result = new List<CoreConnectionLogEntry>();
            foreach (var node in _connectionLogs)
            {
                CoreConnectionLogEntry entry = node.Entry;
                if (entry.Sequence <= afterSequence)
                {
                    continue;
                }
                if (sinceUtc.HasValue && entry.TimestampUtc < sinceUtc.Value)
                {
                    continue;
                }
                result.Add(entry);
            }
            return result;
        }
    }

    public static bool TryParseConnectionLogLine(
        CoreEngineKind core,
        string? line,
        out CoreConnectionLogEntry? entry,
        DateTimeOffset? timestampUtc = null) =>
        TryParseConnectionLogLineInternal(core, line, timestampUtc ?? DateTimeOffset.UtcNow, out entry, out _, out _);

    private static bool TryParseConnectionLogLineInternal(
        CoreEngineKind core,
        string? line,
        DateTimeOffset timestampUtc,
        out CoreConnectionLogEntry? entry,
        out string? connectionId,
        out bool isInbound)
    {
        entry = null;
        connectionId = null;
        isInbound = false;

        if (string.IsNullOrWhiteSpace(line))
        {
            return false;
        }

        string trimmed = line!.Trim();
        string safeRaw = SecretSanitizer.Sanitize(trimmed);

        if (core == CoreEngineKind.SingBox)
        {
            Match cidMatch = SingBoxConnIdRegex.Match(trimmed);
            if (cidMatch.Success)
            {
                connectionId = cidMatch.Groups["cid"].Value;
            }

            Match outMatch = SingBoxOutboundRegex.Match(trimmed);
            if (outMatch.Success && TrySplitHostPort(outMatch.Groups["dest"].Value, out string outHost, out int outPort))
            {
                string protocol = outMatch.Groups["pkt"].Success ? "UDP" : "TCP";
                string action = NormalizeCoreAction(outMatch.Groups["kind"].Value, outMatch.Groups["tag"].Value);
                entry = new CoreConnectionLogEntry(0, timestampUtc, core.ToString(), protocol, outHost, outPort, action, safeRaw);
                return true;
            }

            Match rejMatch = SingBoxRejectedRegex.Match(trimmed);
            if (rejMatch.Success && TrySplitHostPort(rejMatch.Groups["dest"].Value, out string rejHost, out int rejPort))
            {
                string protocol = rejMatch.Groups["pkt"].Success
                    || trimmed.Contains("packet", StringComparison.OrdinalIgnoreCase)
                    ? "UDP"
                    : "TCP";
                entry = new CoreConnectionLogEntry(0, timestampUtc, core.ToString(), protocol, rejHost, rejPort, "Block", safeRaw);
                return true;
            }

            Match inMatch = SingBoxInboundRegex.Match(trimmed);
            if (inMatch.Success && TrySplitHostPort(inMatch.Groups["dest"].Value, out string inHost, out int inPort))
            {
                string protocol = inMatch.Groups["pkt"].Success ? "UDP" : "TCP";
                isInbound = true;
                entry = new CoreConnectionLogEntry(0, timestampUtc, core.ToString(), protocol, inHost, inPort, "Inbound", safeRaw);
                return true;
            }

            return false;
        }

        if (core == CoreEngineKind.Xray)
        {
            Match accMatch = XrayAcceptedRegex.Match(trimmed);
            if (accMatch.Success && TrySplitHostPort(accMatch.Groups["dest"].Value, out string accHost, out int accPort))
            {
                string protocol = accMatch.Groups["proto"].Value.ToUpperInvariant();
                string route = accMatch.Groups["route"].Value;
                string outboundTag = ExtractXrayRouteOutboundTag(route);
                string action = NormalizeCoreAction(outboundTag, outboundTag);
                entry = new CoreConnectionLogEntry(0, timestampUtc, core.ToString(), protocol, accHost, accPort, action, safeRaw);
                return true;
            }

            Match detourMatch = XrayDetourRegex.Match(trimmed);
            if (detourMatch.Success && TrySplitHostPort(detourMatch.Groups["dest"].Value, out string detHost, out int detPort))
            {
                string protocol = detourMatch.Groups["proto"].Value.ToUpperInvariant();
                string tag = detourMatch.Groups["tag"].Value;
                string action = NormalizeCoreAction(tag, tag);
                entry = new CoreConnectionLogEntry(0, timestampUtc, core.ToString(), protocol, detHost, detPort, action, safeRaw);
                return true;
            }

            Match defMatch = XrayDefaultRouteRegex.Match(trimmed);
            if (defMatch.Success && TrySplitHostPort(defMatch.Groups["dest"].Value, out string defHost, out int defPort))
            {
                string protocol = defMatch.Groups["proto"].Value.ToUpperInvariant();
                entry = new CoreConnectionLogEntry(0, timestampUtc, core.ToString(), protocol, defHost, defPort, "Direct", safeRaw);
                return true;
            }

            Match rejMatch = XrayRejectedRegex.Match(trimmed);
            if (rejMatch.Success && TrySplitHostPort(rejMatch.Groups["dest"].Value, out string rejHost, out int rejPort))
            {
                string protocol = rejMatch.Groups["proto"].Value.ToUpperInvariant();
                entry = new CoreConnectionLogEntry(0, timestampUtc, core.ToString(), protocol, rejHost, rejPort, "Block", safeRaw);
                return true;
            }
        }

        return false;
    }

    private static string ExtractXrayRouteOutboundTag(string route)
    {
        if (string.IsNullOrWhiteSpace(route))
        {
            return string.Empty;
        }

        int arrow = route.LastIndexOf("->", StringComparison.Ordinal);
        if (arrow < 0)
        {
            arrow = route.LastIndexOf(">>", StringComparison.Ordinal);
        }

        return arrow >= 0
            ? route[(arrow + 2)..].Trim()
            : route.Trim();
    }

    private static string NormalizeCoreAction(string? kind, string? tag)
    {
        string k = (kind ?? string.Empty).Trim();
        string t = (tag ?? string.Empty).Trim();

        if (k.Equals("block", StringComparison.OrdinalIgnoreCase)
            || k.Equals("blackhole", StringComparison.OrdinalIgnoreCase)
            || k.Equals("reject", StringComparison.OrdinalIgnoreCase)
            || t.Equals("block", StringComparison.OrdinalIgnoreCase)
            || t.Equals("blackhole", StringComparison.OrdinalIgnoreCase)
            || t.Equals("reject", StringComparison.OrdinalIgnoreCase))
        {
            return "Block";
        }

        if (k.Equals("direct", StringComparison.OrdinalIgnoreCase)
            || k.Equals("freedom", StringComparison.OrdinalIgnoreCase)
            || t.Equals("direct", StringComparison.OrdinalIgnoreCase)
            || t.Equals("freedom", StringComparison.OrdinalIgnoreCase))
        {
            return "Direct";
        }

        return "Proxy";
    }

    private static bool TrySplitHostPort(string endpoint, out string host, out int port)
    {
        host = string.Empty;
        port = 0;

        if (string.IsNullOrWhiteSpace(endpoint))
        {
            return false;
        }

        string cleaned = endpoint.Trim().TrimEnd(',', ';', '.');
        if (cleaned.StartsWith("[", StringComparison.Ordinal))
        {
            int closeBracket = cleaned.IndexOf(']');
            if (closeBracket <= 1 || closeBracket + 2 >= cleaned.Length || cleaned[closeBracket + 1] != ':')
            {
                return false;
            }

            string innerHost = cleaned[1..closeBracket].Trim();
            string portPart = cleaned[(closeBracket + 2)..];
            if (string.IsNullOrEmpty(innerHost) || !int.TryParse(portPart, out int parsedV6Port) || parsedV6Port is < 1 or > 65535)
            {
                return false;
            }

            host = innerHost;
            port = parsedV6Port;
            return true;
        }

        int colon = cleaned.LastIndexOf(':');
        if (colon <= 0 || colon >= cleaned.Length - 1)
        {
            return false;
        }

        string hostPart = cleaned[..colon].Trim();
        string portText = cleaned[(colon + 1)..];
        if (string.IsNullOrEmpty(hostPart) || !int.TryParse(portText, out int parsedPort) || parsedPort is < 1 or > 65535)
        {
            return false;
        }

        host = hostPart;
        port = parsedPort;
        return true;
    }

    private static void RecordStartupLine(List<string> startupErrors, string line)
    {
        lock (startupErrors)
        {
            if (startupErrors.Count < 10) startupErrors.Add(line);
        }
    }

    public void Stop()
    {
        Process? proc = Interlocked.Exchange(ref _activeProcess, null);
        int prevPid = Interlocked.Exchange(ref _activeProcessId, 0);
        if (proc != null)
        {
            try
            {
                if (!proc.HasExited)
                {
                    proc.Kill(entireProcessTree: true);
                    proc.WaitForExit(3000);
                    // Allow Windows Wintun driver a brief moment to release the TUN interface and IPv4 address
                    Thread.Sleep(300);
                }
            }
            catch (Exception ex)
            {
                _diagnostics.Record("Warning", "CoreProcessManager", "stop", $"Failed while terminating core process (PID {prevPid}): {ex.Message}");
            }
            finally
            {
                if (prevPid > 0)
                {
                    ActiveManagedPids.TryRemove(prevPid, out _);
                }
                proc.Dispose();
            }
        }
        else if (prevPid > 0)
        {
            ActiveManagedPids.TryRemove(prevPid, out _);
        }

        List<string> pathsSnapshot;
        List<string> adaptersSnapshot;
        lock (_sync)
        {
            pathsSnapshot = _knownExecutablePaths.ToList();
            adaptersSnapshot = _knownTunAdapterNames.ToList();
        }

        int orphansStopped = _cleanup.StopOrphanedManagedProcesses(pathsSnapshot);
        int tunCleaned = _cleanup.CleanupResidualTunAdapters(adaptersSnapshot);
        if (orphansStopped > 0 || tunCleaned > 0)
        {
            _diagnostics.Record(
                "Info",
                "CoreProcessManager",
                "cleanup",
                $"Cleaned up {orphansStopped} orphaned core process(es) and {tunCleaned} residual TUN adapter(s).");
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        Stop();
        _jobHandle?.Dispose();
    }

    private static SafeJobHandle? CreateKillOnCloseJob()
    {
        SafeJobHandle job = CreateJobObjectW(IntPtr.Zero, null);
        if (job.IsInvalid)
        {
            job.Dispose();
            return null;
        }

        var info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            BasicLimitInformation = new JOBOBJECT_BASIC_LIMIT_INFORMATION
            {
                LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            }
        };

        int length = Marshal.SizeOf<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>();
        IntPtr ptr = Marshal.AllocHGlobal(length);
        try
        {
            Marshal.StructureToPtr(info, ptr, false);
            if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, ptr, (uint)length))
            {
                job.Dispose();
                return null;
            }
        }
        finally
        {
            Marshal.FreeHGlobal(ptr);
        }

        return job;
    }

    private const int JobObjectExtendedLimitInformation = 9;
    private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;

    private sealed class SafeJobHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        private SafeJobHandle() : base(true) { }
        protected override bool ReleaseHandle() => CloseHandle(handle);
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeJobHandle CreateJobObjectW(IntPtr lpJobAttributes, string? lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(SafeJobHandle hJob, int infoType, IntPtr lpJobObjectInfo, uint cbJobObjectInfoLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(SafeJobHandle hJob, IntPtr hProcess);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_COUNTERS
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }
}
