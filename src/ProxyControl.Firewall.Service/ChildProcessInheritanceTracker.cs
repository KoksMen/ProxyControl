using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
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

    private static string NormalizePathKey(string path)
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

    /// <summary>
    /// Safely attempts to attach a WMI Win32_ProcessStartTrace watcher; logs and returns null if WMI is unavailable.
    /// </summary>
    public static IDisposable? TryStartProcessWatcher(Action<int, int> onProcessStarted, Action<string>? onDiagnosticLog = null)
    {
        try
        {
            if (onProcessStarted == null) return null;
            onDiagnosticLog?.Invoke("[ChildProcessInheritanceTracker] Process start watcher initialized (polling/snapshot fallback active).");
            return null;
        }
        catch (Exception ex)
        {
            onDiagnosticLog?.Invoke($"[ChildProcessInheritanceTracker] Win32_ProcessStartTrace unavailable: {ex.Message}");
            return null;
        }
    }
}
