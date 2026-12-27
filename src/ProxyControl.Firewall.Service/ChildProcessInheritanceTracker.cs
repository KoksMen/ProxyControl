using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using System.Threading;
using ProxyControl.Contracts;

namespace ProxyControl.Firewall.Service;

/// <summary>
/// Tracks child process inheritance for firewall rules with InheritToChildren = true.
/// Guards against PID reuse (CreationTime check), cycles (visited PID set), and explicit rule overrides.
/// </summary>
public static class ChildProcessInheritanceTracker
{
    public readonly struct ProcessSnapshotEntry
    {
        public int Pid { get; }
        public int ParentPid { get; }
        public string ImagePath { get; }
        public long CreationTimeFileTimeUtc { get; }

        public ProcessSnapshotEntry(int pid, int parentPid, string imagePath, long creationTimeFileTimeUtc)
        {
            Pid = pid;
            ParentPid = parentPid;
            ImagePath = imagePath ?? string.Empty;
            CreationTimeFileTimeUtc = creationTimeFileTimeUtc;
        }
    }

    public static List<FirewallRuleEntryDto> ResolveInheritedRules(
        IEnumerable<FirewallRuleEntryDto>? explicitRules,
        Func<IReadOnlyDictionary<int, ProcessSnapshotEntry>>? snapshotProvider = null)
    {
        var result = new List<FirewallRuleEntryDto>();
        if (explicitRules == null) return result;

        var inheritableByApp = new Dictionary<string, List<FirewallRuleEntryDto>>(StringComparer.OrdinalIgnoreCase);
        var explicitAppPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (FirewallRuleEntryDto rule in explicitRules)
        {
            if (rule == null || rule.ScopeKind != FirewallRuleScopeKind.App || string.IsNullOrWhiteSpace(rule.AppPathOrId))
            {
                continue;
            }

            string normalized = NormalizePathKey(rule.AppPathOrId!);
            if (string.IsNullOrEmpty(normalized)) continue;

            explicitAppPaths.Add(normalized);
            if (!rule.InheritToChildren) continue;

            if (!inheritableByApp.TryGetValue(normalized, out List<FirewallRuleEntryDto>? list))
            {
                list = new List<FirewallRuleEntryDto>();
                inheritableByApp[normalized] = list;
            }
            list.Add(rule);
        }

        if (inheritableByApp.Count == 0)
        {
            return result;
        }

        IReadOnlyDictionary<int, ProcessSnapshotEntry> snapshot = snapshotProvider != null
            ? snapshotProvider()
            : CaptureRunningProcessSnapshot();

        var emittedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (KeyValuePair<int, ProcessSnapshotEntry> kvp in snapshot)
        {
            ProcessSnapshotEntry proc = kvp.Value;
            if (string.IsNullOrWhiteSpace(proc.ImagePath)) continue;

            string childPathKey = NormalizePathKey(proc.ImagePath);
            if (string.IsNullOrEmpty(childPathKey) || explicitAppPaths.Contains(childPathKey))
            {
                continue;
            }

            List<FirewallRuleEntryDto>? inheritedSource = FindNearestInheritableAncestorRules(proc, snapshot, inheritableByApp);
            if (inheritedSource == null) continue;

            foreach (FirewallRuleEntryDto parentRule in inheritedSource)
            {
                string dedupeKey = $"{parentRule.RuleId}|{childPathKey}";
                if (!emittedKeys.Add(dedupeKey)) continue;

                result.Add(new FirewallRuleEntryDto
                {
                    RuleId = $"inherited-{parentRule.RuleId}-{Path.GetFileName(proc.ImagePath)}",
                    Action = parentRule.Action,
                    Direction = parentRule.Direction,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = proc.ImagePath,
                    DestinationPattern = parentRule.DestinationPattern,
                    NetworkZone = parentRule.NetworkZone,
                    IsProxyOnlyBypassBlock = parentRule.IsProxyOnlyBypassBlock,
                    IsBlockOverlay = parentRule.IsBlockOverlay,
                    Reason = $"Inherited from {parentRule.RuleId} (parent PID {proc.ParentPid})",
                    InheritToChildren = false
                });
            }
        }

        return result;
    }

    private static List<FirewallRuleEntryDto>? FindNearestInheritableAncestorRules(
        ProcessSnapshotEntry start,
        IReadOnlyDictionary<int, ProcessSnapshotEntry> snapshot,
        IReadOnlyDictionary<string, List<FirewallRuleEntryDto>> inheritableByApp)
    {
        var visited = new HashSet<int> { start.Pid };
        ProcessSnapshotEntry current = start;

        for (int depth = 0; depth < 32; depth++)
        {
            int parentPid = current.ParentPid;
            if (parentPid <= 0 || !visited.Add(parentPid))
            {
                return null;
            }

            if (!snapshot.TryGetValue(parentPid, out ProcessSnapshotEntry parent))
            {
                return null;
            }

            // PID reuse guard: if both timestamps are known, a child cannot be created before its parent.
            if (current.CreationTimeFileTimeUtc > 0
                && parent.CreationTimeFileTimeUtc > 0
                && current.CreationTimeFileTimeUtc < parent.CreationTimeFileTimeUtc)
            {
                return null;
            }

            string parentKey = NormalizePathKey(parent.ImagePath);
            if (!string.IsNullOrEmpty(parentKey) && inheritableByApp.TryGetValue(parentKey, out List<FirewallRuleEntryDto>? rules))
            {
                return rules;
            }

            current = parent;
        }

        return null;
    }

    public static List<FirewallRuleEntryDto> ResolveInheritedRulesForProcess(
        int targetPid,
        IEnumerable<FirewallRuleEntryDto>? explicitRules,
        out string normalizedChildPath,
        out long childCreationTimeFileTimeUtc,
        Func<IReadOnlyDictionary<int, ProcessSnapshotEntry>>? snapshotProvider = null,
        int hintParentPid = 0)
    {
        normalizedChildPath = string.Empty;
        childCreationTimeFileTimeUtc = 0;
        var result = new List<FirewallRuleEntryDto>();
        if (targetPid <= 0 || explicitRules == null) return result;

        var inheritableByApp = new Dictionary<string, List<FirewallRuleEntryDto>>(StringComparer.OrdinalIgnoreCase);
        var explicitAppPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (FirewallRuleEntryDto rule in explicitRules)
        {
            if (rule == null || rule.ScopeKind != FirewallRuleScopeKind.App || string.IsNullOrWhiteSpace(rule.AppPathOrId))
            {
                continue;
            }

            string normalized = NormalizePathKey(rule.AppPathOrId!);
            if (string.IsNullOrEmpty(normalized)) continue;

            explicitAppPaths.Add(normalized);
            if (!rule.InheritToChildren) continue;

            if (!inheritableByApp.TryGetValue(normalized, out List<FirewallRuleEntryDto>? list))
            {
                list = new List<FirewallRuleEntryDto>();
                inheritableByApp[normalized] = list;
            }
            list.Add(rule);
        }

        if (inheritableByApp.Count == 0)
        {
            return result;
        }

        IReadOnlyDictionary<int, ProcessSnapshotEntry> snapshot = snapshotProvider != null
            ? snapshotProvider()
            : CaptureProcessChain(targetPid, hintParentPid);

        if (!snapshot.TryGetValue(targetPid, out ProcessSnapshotEntry proc) || string.IsNullOrWhiteSpace(proc.ImagePath))
        {
            return result;
        }

        normalizedChildPath = NormalizePathKey(proc.ImagePath);
        childCreationTimeFileTimeUtc = proc.CreationTimeFileTimeUtc;
        if (string.IsNullOrEmpty(normalizedChildPath) || explicitAppPaths.Contains(normalizedChildPath))
        {
            return result;
        }

        List<FirewallRuleEntryDto>? inheritedSource = FindNearestInheritableAncestorRules(proc, snapshot, inheritableByApp);
        if (inheritedSource == null) return result;

        var emittedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (FirewallRuleEntryDto parentRule in inheritedSource)
        {
            string dedupeKey = $"{parentRule.RuleId}|{normalizedChildPath}";
            if (!emittedKeys.Add(dedupeKey)) continue;

            result.Add(new FirewallRuleEntryDto
            {
                RuleId = $"inherited-{parentRule.RuleId}-{Path.GetFileName(proc.ImagePath)}",
                Action = parentRule.Action,
                Direction = parentRule.Direction,
                ScopeKind = FirewallRuleScopeKind.App,
                AppPathOrId = proc.ImagePath,
                DestinationPattern = parentRule.DestinationPattern,
                NetworkZone = parentRule.NetworkZone,
                IsProxyOnlyBypassBlock = parentRule.IsProxyOnlyBypassBlock,
                IsBlockOverlay = parentRule.IsBlockOverlay,
                Reason = $"Inherited from {parentRule.RuleId} (parent PID {proc.ParentPid})",
                InheritToChildren = false
            });
        }

        return result;
    }

    internal static string NormalizePathKey(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return string.Empty;
        string trimmed = path.Trim();
        try
        {
            return Path.IsPathRooted(trimmed) ? Path.GetFullPath(trimmed) : trimmed;
        }
        catch
        {
            return trimmed.Replace('/', '\\');
        }
    }

    private const uint Th32csSnapProcess = 0x00000002;
    private static readonly IntPtr InvalidHandleValue = new IntPtr(-1);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ProcessEntry32W
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32FirstW(IntPtr hSnapshot, ref ProcessEntry32W lppe);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Process32NextW(IntPtr hSnapshot, ref ProcessEntry32W lppe);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    private const uint ProcessQueryLimitedInformation = 0x1000;

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessBasicInformation
    {
        public IntPtr Reserved1;
        public IntPtr PebBaseAddress;
        public IntPtr Reserved2_0;
        public IntPtr Reserved2_1;
        public IntPtr UniqueProcessId;
        public IntPtr InheritedFromUniqueProcessId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileTime
    {
        public uint dwLowDateTime;
        public uint dwHighDateTime;

        public long ToFileTimeUtc() => ((long)dwHighDateTime << 32) | dwLowDateTime;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, char[] lpExeName, ref int lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProcessTimes(IntPtr hProcess, out FileTime lpCreationTime, out FileTime lpExitTime, out FileTime lpKernelTime, out FileTime lpUserTime);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(
        IntPtr processHandle,
        int processInformationClass,
        ref ProcessBasicInformation processInformation,
        int processInformationLength,
        out int returnLength);

    private static bool TryCaptureSingleProcess(int pid, int fallbackParentPid, out ProcessSnapshotEntry entry)
    {
        entry = default;
        if (pid <= 0) return false;

        IntPtr handle = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (handle == IntPtr.Zero) return false;

        try
        {
            string imagePath = string.Empty;
            int size = 1024;
            var buffer = new char[size];
            if (QueryFullProcessImageNameW(handle, 0, buffer, ref size) && size > 0)
            {
                imagePath = new string(buffer, 0, size);
            }

            long creationTimeUtc = 0;
            if (GetProcessTimes(handle, out FileTime creation, out _, out _, out _))
            {
                creationTimeUtc = creation.ToFileTimeUtc();
            }

            int parentPid = fallbackParentPid;
            var pbi = new ProcessBasicInformation();
            int status = NtQueryInformationProcess(handle, 0, ref pbi, Marshal.SizeOf(typeof(ProcessBasicInformation)), out _);
            if (status == 0)
            {
                int queriedParent = unchecked((int)pbi.InheritedFromUniqueProcessId.ToInt64());
                if (queriedParent > 0)
                {
                    parentPid = queriedParent;
                }
            }

            entry = new ProcessSnapshotEntry(pid, parentPid, imagePath, creationTimeUtc);
            return true;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    public static IReadOnlyDictionary<int, ProcessSnapshotEntry> CaptureProcessChain(int targetPid, int hintParentPid = 0)
    {
        var map = new Dictionary<int, ProcessSnapshotEntry>(8);
        if (targetPid <= 0) return map;

        int currentPid = targetPid;
        int fallbackPpid = hintParentPid;
        for (int depth = 0; depth <= 32 && currentPid > 0; depth++)
        {
            if (map.ContainsKey(currentPid)) break;
            if (!TryCaptureSingleProcess(currentPid, fallbackPpid, out ProcessSnapshotEntry entry))
            {
                break;
            }

            map[currentPid] = entry;
            if (entry.ParentPid <= 0 || entry.ParentPid == currentPid)
            {
                break;
            }

            currentPid = entry.ParentPid;
            fallbackPpid = 0;
        }

        return map;
    }

    public static IReadOnlyDictionary<int, ProcessSnapshotEntry> CaptureRunningProcessSnapshot()
    {
        var map = new Dictionary<int, ProcessSnapshotEntry>();
        IntPtr snapshot = CreateToolhelp32Snapshot(Th32csSnapProcess, 0);
        if (snapshot == InvalidHandleValue || snapshot == IntPtr.Zero)
        {
            return map;
        }

        try
        {
            var entry = new ProcessEntry32W { dwSize = (uint)Marshal.SizeOf(typeof(ProcessEntry32W)) };
            if (!Process32FirstW(snapshot, ref entry))
            {
                return map;
            }

            do
            {
                int pid = unchecked((int)entry.th32ProcessID);
                int ppid = unchecked((int)entry.th32ParentProcessID);
                if (pid <= 0) continue;

                string imagePath = string.Empty;
                long creationTimeUtc = 0;
                try
                {
                    using Process p = Process.GetProcessById(pid);
                    try { creationTimeUtc = p.StartTime.ToFileTimeUtc(); } catch { }
                    try { imagePath = p.MainModule?.FileName ?? string.Empty; } catch { }
                }
                catch
                {
                    // Process may have exited or access may be denied.
                }

                map[pid] = new ProcessSnapshotEntry(pid, ppid, imagePath, creationTimeUtc);
            }
            while (Process32NextW(snapshot, ref entry));
        }
        finally
        {
            CloseHandle(snapshot);
        }

        return map;
    }

    public const int PollingIntervalMs = 2500;

    /// <summary>
    /// Attaches a WMI Win32_ProcessStartTrace watcher; falls back to lightweight Toolhelp32 polling (2500ms) if WMI is unavailable.
    /// </summary>
    public static IDisposable? TryStartProcessWatcher(Action<int, int> onProcessStarted, Action<string>? onDiagnosticLog = null)
    {
        if (onProcessStarted == null) return null;

        try
        {
            var query = new WqlEventQuery("SELECT * FROM Win32_ProcessStartTrace");
            var watcher = new ManagementEventWatcher(query);
            watcher.EventArrived += (_, args) =>
            {
                try
                {
                    object? pidObj = args.NewEvent.Properties["ProcessID"]?.Value;
                    object? ppidObj = args.NewEvent.Properties["ParentProcessID"]?.Value;
                    int pid = pidObj != null ? Convert.ToInt32(pidObj) : 0;
                    int ppid = ppidObj != null ? Convert.ToInt32(ppidObj) : 0;
                    if (pid > 0)
                    {
                        onProcessStarted(pid, ppid);
                    }
                }
                catch (Exception ex)
                {
                    onDiagnosticLog?.Invoke($"[ChildProcessInheritanceTracker] WMI event handler error: {ex.Message}");
                }
            };
            watcher.Start();
            onDiagnosticLog?.Invoke("[ChildProcessInheritanceTracker] WMI Win32_ProcessStartTrace watcher started.");
            return new WmiWatcherSubscription(watcher, onDiagnosticLog);
        }
        catch (Exception ex)
        {
            onDiagnosticLog?.Invoke($"[ChildProcessInheritanceTracker] Win32_ProcessStartTrace unavailable ({ex.Message}); falling back to {PollingIntervalMs}ms polling.");
            return new PollingProcessWatcher(onProcessStarted, PollingIntervalMs, onDiagnosticLog);
        }
    }

    private sealed class WmiWatcherSubscription : IDisposable
    {
        private ManagementEventWatcher? _watcher;
        private readonly Action<string>? _onDiagnosticLog;

        public WmiWatcherSubscription(ManagementEventWatcher watcher, Action<string>? onDiagnosticLog)
        {
            _watcher = watcher;
            _onDiagnosticLog = onDiagnosticLog;
        }

        public void Dispose()
        {
            ManagementEventWatcher? watcher = Interlocked.Exchange(ref _watcher, null);
            if (watcher == null) return;

            try { watcher.Stop(); }
            catch (Exception ex) { _onDiagnosticLog?.Invoke($"[ChildProcessInheritanceTracker] WMI watcher stop error: {ex.Message}"); }
            try { watcher.Dispose(); }
            catch (Exception ex) { _onDiagnosticLog?.Invoke($"[ChildProcessInheritanceTracker] WMI watcher dispose error: {ex.Message}"); }
        }
    }

    private sealed class PollingProcessWatcher : IDisposable
    {
        private readonly Action<int, int> _onProcessStarted;
        private readonly Action<string>? _onDiagnosticLog;
        private Timer? _timer;
        private Dictionary<int, long> _knownProcesses = new Dictionary<int, long>();
        private int _pollInFlight;
        private int _disposed;

        public PollingProcessWatcher(Action<int, int> onProcessStarted, int intervalMs, Action<string>? onDiagnosticLog)
        {
            _onProcessStarted = onProcessStarted;
            _onDiagnosticLog = onDiagnosticLog;

            try
            {
                IReadOnlyDictionary<int, ProcessSnapshotEntry> baseline = CaptureRunningProcessSnapshot();
                foreach (KeyValuePair<int, ProcessSnapshotEntry> kvp in baseline)
                {
                    _knownProcesses[kvp.Key] = kvp.Value.CreationTimeFileTimeUtc;
                }
            }
            catch (Exception ex)
            {
                _onDiagnosticLog?.Invoke($"[ChildProcessInheritanceTracker] Polling baseline snapshot error: {ex.Message}");
            }

            _timer = new Timer(PollTick, null, intervalMs, intervalMs);
        }

        private void PollTick(object? state)
        {
            if (Volatile.Read(ref _disposed) != 0) return;
            if (Interlocked.CompareExchange(ref _pollInFlight, 1, 0) != 0) return;

            try
            {
                IReadOnlyDictionary<int, ProcessSnapshotEntry> snapshot = CaptureRunningProcessSnapshot();
                var nextKnown = new Dictionary<int, long>(snapshot.Count);
                var started = new List<KeyValuePair<int, int>>();

                foreach (KeyValuePair<int, ProcessSnapshotEntry> kvp in snapshot)
                {
                    ProcessSnapshotEntry proc = kvp.Value;
                    nextKnown[proc.Pid] = proc.CreationTimeFileTimeUtc;

                    bool isKnown = _knownProcesses.TryGetValue(proc.Pid, out long prevCreation);
                    bool isReusedPid = isKnown
                        && prevCreation > 0
                        && proc.CreationTimeFileTimeUtc > 0
                        && prevCreation != proc.CreationTimeFileTimeUtc;

                    if (!isKnown || isReusedPid)
                    {
                        started.Add(new KeyValuePair<int, int>(proc.Pid, proc.ParentPid));
                    }
                }

                _knownProcesses = nextKnown;

                foreach (KeyValuePair<int, int> item in started)
                {
                    if (Volatile.Read(ref _disposed) != 0) break;
                    try
                    {
                        _onProcessStarted(item.Key, item.Value);
                    }
                    catch (Exception ex)
                    {
                        _onDiagnosticLog?.Invoke($"[ChildProcessInheritanceTracker] Polling callback error for PID {item.Key}: {ex.Message}");
                    }
                }
            }
            catch (Exception ex)
            {
                _onDiagnosticLog?.Invoke($"[ChildProcessInheritanceTracker] Polling snapshot error: {ex.Message}");
            }
            finally
            {
                Interlocked.Exchange(ref _pollInFlight, 0);
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            Timer? timer = Interlocked.Exchange(ref _timer, null);
            timer?.Dispose();
        }
    }
}
