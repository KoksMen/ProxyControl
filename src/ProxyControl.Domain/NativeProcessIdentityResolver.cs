using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using ProxyControl.Contracts;

namespace ProxyControl.Domain;

public readonly record struct ProcessIdentityResult(
    string Name,
    string FullPath,
    string? FailureReason);

/// <summary>
/// Resolves process executable name and normalized DOS path for a PID using:
/// 1) OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) + QueryFullProcessImageName
/// 2) Handle-less NtQuerySystemInformation(SystemProcessIdInformation = 88)
/// 3) Handle-less NtQuerySystemInformation(SystemProcessInformation = 5)
/// 4) Managed Process.GetProcessById fallback
/// </summary>
public static class NativeProcessIdentityResolver
{
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const int QueryFullProcessImageNameWin32 = 0;
    private const int QueryFullProcessImageNameNative = 1;
    private const int SystemProcessInformationClass = 5;
    private const int SystemProcessIdInformationClass = 88;
    private const int StatusInfoLengthMismatch = unchecked((int)0xC0000004);
    private const int StatusBufferTooSmall = unchecked((int)0xC0000023);

    [StructLayout(LayoutKind.Sequential)]
    private struct UnicodeString
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SystemProcessIdInformation
    {
        public IntPtr ProcessId;
        public UnicodeString ImageName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SystemProcessInformationHeader
    {
        public uint NextEntryOffset;
        public uint NumberOfThreads;
        public long WorkingSetPrivateSize;
        public uint HardFaultCount;
        public uint NumberOfThreadsHighWatermark;
        public ulong CycleTime;
        public long CreateTime;
        public long UserTime;
        public long KernelTime;
        public UnicodeString ImageName;
        public int BasePriority;
        public IntPtr UniqueProcessId;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint processAccess, bool bInheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(
        SafeProcessHandle hProcess,
        int dwFlags,
        StringBuilder lpExeName,
        ref int lpdwSize);

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(
        int systemInformationClass,
        ref SystemProcessIdInformation systemInformation,
        int systemInformationLength,
        out int returnLength);

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(
        int systemInformationClass,
        IntPtr systemInformation,
        int systemInformationLength,
        out int returnLength);

    public static ProcessIdentityResult ResolveByPid(int pid, bool allowOpenProcessHandle = true)
    {
        if (pid <= 0)
        {
            return new ProcessIdentityResult("Unknown", string.Empty, $"InvalidOrZeroPid(pid={pid})");
        }

        if (pid == 4)
        {
            return new ProcessIdentityResult("System", string.Empty, null);
        }

        int openErr = 0;
        int queryErr = 0;
        if (allowOpenProcessHandle)
        {
            string openPath = TryGetPathViaOpenProcess(pid, out openErr, out queryErr);
            if (!string.IsNullOrEmpty(openPath))
            {
                return BuildResultFromPath(openPath);
            }
        }

        // 2. Native handle-less lookup via SystemProcessIdInformation (class 88).
        // Works for protected/PPL processes and elevated processes without opening a process handle.
        if (TryGetPathViaSystemProcessIdInfo(pid, out string kernelImagePath, out int nt88Status))
        {
            return BuildResultFromPath(kernelImagePath);
        }

        // 3. Native handle-less enumeration via SystemProcessInformation (class 5).
        // Captures kernel/pico processes (Registry, Memory Compression, Secure System) or protected processes.
        if (TryGetImageNameViaProcessSnapshot(pid, out string snapshotImageName, out int nt5Status))
        {
            string normalizedName = NormalizeProcessDisplayName(snapshotImageName);
            return new ProcessIdentityResult(normalizedName, string.Empty, null);
        }

        // 4. Managed Process API fallback.
        string managedExceptionReason = string.Empty;
        try
        {
            using var proc = Process.GetProcessById(pid);
            string managedPath = string.Empty;
            try
            {
                string? rawModulePath = proc.MainModule?.FileName;
                if (!string.IsNullOrWhiteSpace(rawModulePath))
                {
                    managedPath = NormalizeResolvedPath(rawModulePath);
                }
            }
            catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or NotSupportedException)
            {
                managedExceptionReason = ex.Message;
            }

            if (!string.IsNullOrEmpty(managedPath))
            {
                return BuildResultFromPath(managedPath);
            }

            if (!string.IsNullOrWhiteSpace(proc.ProcessName))
            {
                return new ProcessIdentityResult(NormalizeProcessDisplayName(proc.ProcessName), string.Empty, null);
            }
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception)
        {
            managedExceptionReason = ex.GetType().Name;
        }

        string detail = $"ProcessIdentityUnavailable(pid={pid},openErr={openErr},queryErr={queryErr},nt88=0x{nt88Status:X8},nt5=0x{nt5Status:X8}";
        if (!string.IsNullOrEmpty(managedExceptionReason))
        {
            detail += $",managed={managedExceptionReason}";
        }
        detail += ")";

        return new ProcessIdentityResult("Unknown", string.Empty, detail);
    }

    private static ProcessIdentityResult BuildResultFromPath(string path)
    {
        string normalizedPath = NormalizeResolvedPath(path);
        string fileName = Path.GetFileName(normalizedPath);
        if (string.IsNullOrWhiteSpace(fileName))
        {
            fileName = normalizedPath;
        }
        return new ProcessIdentityResult(fileName, normalizedPath, null);
    }

    private static string NormalizeProcessDisplayName(string rawName)
    {
        string trimmed = rawName.Trim();
        if (string.Equals(trimmed, "System", StringComparison.OrdinalIgnoreCase))
            return "System";
        if (string.Equals(trimmed, "Registry", StringComparison.OrdinalIgnoreCase))
            return "Registry";
        if (string.Equals(trimmed, "Memory Compression", StringComparison.OrdinalIgnoreCase))
            return "Memory Compression";
        if (string.Equals(trimmed, "Secure System", StringComparison.OrdinalIgnoreCase))
            return "Secure System";
        if (string.Equals(trimmed, "Idle", StringComparison.OrdinalIgnoreCase))
            return "Idle";

        return trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            ? trimmed
            : trimmed + ".exe";
    }

    private static string NormalizeResolvedPath(string rawPath)
    {
        string? mapped = WindowsKernelPathResolver.ResolveKernelDevicePathToDosPath(rawPath);
        string candidate = !string.IsNullOrWhiteSpace(mapped) ? mapped! : rawPath.Trim();
        if (candidate.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)
            || candidate.StartsWith(@"\SystemRoot", StringComparison.OrdinalIgnoreCase))
        {
            // Never call Path.GetFullPath on an unresolved NT kernel path, or .NET will
            // prepend the current drive letter (turning "\Device\..." into "D:\Device\...").
            return candidate;
        }
        return AppPathMatcher.NormalizeFullPath(candidate);
    }

    private static string TryGetPathViaOpenProcess(int pid, out int openErr, out int queryErr)
    {
        openErr = 0;
        queryErr = 0;
        using SafeProcessHandle hProcess = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (hProcess.IsInvalid)
        {
            openErr = Marshal.GetLastWin32Error();
            return string.Empty;
        }

        int cap = 1024;
        var sb = new StringBuilder(cap);
        int size = cap;
        if (QueryFullProcessImageName(hProcess, QueryFullProcessImageNameWin32, sb, ref size) && size > 0)
        {
            return sb.ToString(0, size);
        }

        size = cap;
        sb.Clear();
        if (QueryFullProcessImageName(hProcess, QueryFullProcessImageNameNative, sb, ref size) && size > 0)
        {
            return sb.ToString(0, size);
        }

        queryErr = Marshal.GetLastWin32Error();
        return string.Empty;
    }

    private static bool TryGetPathViaSystemProcessIdInfo(int pid, out string path, out int ntStatus)
    {
        path = string.Empty;
        int structSize = Marshal.SizeOf<SystemProcessIdInformation>();
        ushort bufBytes = 1024;

        for (int attempt = 0; attempt < 3; attempt++)
        {
            IntPtr strBuf = Marshal.AllocHGlobal(bufBytes);
            try
            {
                var info = new SystemProcessIdInformation
                {
                    ProcessId = new IntPtr(pid),
                    ImageName = new UnicodeString
                    {
                        Length = 0,
                        MaximumLength = bufBytes,
                        Buffer = strBuf
                    }
                };

                ntStatus = NtQuerySystemInformation(SystemProcessIdInformationClass, ref info, structSize, out _);
                if (ntStatus == StatusInfoLengthMismatch || ntStatus == StatusBufferTooSmall)
                {
                    ushort needed = info.ImageName.MaximumLength;
                    bufBytes = needed > bufBytes ? needed : (ushort)Math.Min(ushort.MaxValue, bufBytes * 2);
                    continue;
                }

                if (ntStatus >= 0 && info.ImageName.Length > 0 && info.ImageName.Buffer != IntPtr.Zero)
                {
                    string raw = Marshal.PtrToStringUni(info.ImageName.Buffer, info.ImageName.Length / 2);
                    if (!string.IsNullOrWhiteSpace(raw))
                    {
                        path = NormalizeResolvedPath(raw);
                        return true;
                    }
                }

                return false;
            }
            finally
            {
                Marshal.FreeHGlobal(strBuf);
            }
        }

        ntStatus = StatusInfoLengthMismatch;
        return false;
    }

    private static bool TryGetImageNameViaProcessSnapshot(int pid, out string imageName, out int ntStatus)
    {
        imageName = string.Empty;
        ntStatus = 0;
        int bufSize = 256 * 1024;
        IntPtr targetPid = new IntPtr(pid);

        for (int attempt = 0; attempt < 6; attempt++)
        {
            IntPtr buf = Marshal.AllocHGlobal(bufSize);
            try
            {
                ntStatus = NtQuerySystemInformation(SystemProcessInformationClass, buf, bufSize, out int requiredSize);
                if (ntStatus == StatusInfoLengthMismatch || ntStatus == StatusBufferTooSmall)
                {
                    bufSize = requiredSize > bufSize ? requiredSize + 65536 : bufSize * 2;
                    continue;
                }

                if (ntStatus < 0)
                {
                    return false;
                }

                int offset = 0;
                while (true)
                {
                    IntPtr entryPtr = IntPtr.Add(buf, offset);
                    var entry = Marshal.PtrToStructure<SystemProcessInformationHeader>(entryPtr);
                    if (entry.UniqueProcessId == targetPid
                        && entry.ImageName.Length > 0
                        && entry.ImageName.Buffer != IntPtr.Zero)
                    {
                        string raw = Marshal.PtrToStringUni(entry.ImageName.Buffer, entry.ImageName.Length / 2);
                        if (!string.IsNullOrWhiteSpace(raw))
                        {
                            imageName = raw.Trim();
                            return true;
                        }
                    }

                    if (entry.NextEntryOffset == 0)
                    {
                        break;
                    }

                    offset += checked((int)entry.NextEntryOffset);
                }

                return false;
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }

        return false;
    }
}
