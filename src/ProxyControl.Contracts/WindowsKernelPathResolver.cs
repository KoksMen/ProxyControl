using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace ProxyControl.Contracts;

/// <summary>
/// Resolves Windows NT kernel device paths, Volume GUID paths, SystemRoot paths,
/// folder mount points, and MUP/UNC paths to Win32 DOS paths, plus AppContainer SIDs.
/// Shared across netstandard2.0 consumers (Firewall.Service net48 and ProxyControl net10).
/// </summary>
public static class WindowsKernelPathResolver
{
    private const int CacheTtlMs = 10_000;
    private const int MissRefreshCooldownMs = 1_000;
    private static readonly IntPtr InvalidHandleValue = new IntPtr(-1);

    private sealed class VolumeMappingCache
    {
        public VolumeMappingCache(
            List<(string DevicePrefix, string DosPrefix)> deviceMappings,
            List<(string VolumePrefix, string DosPrefix)> volumeMappings,
            long createdTickMs)
        {
            DeviceMappings = deviceMappings;
            VolumeMappings = volumeMappings;
            CreatedTickMs = createdTickMs;
        }

        public List<(string DevicePrefix, string DosPrefix)> DeviceMappings { get; }
        public List<(string VolumePrefix, string DosPrefix)> VolumeMappings { get; }
        public long CreatedTickMs { get; }
    }

    private static readonly object CacheLock = new object();
    private static VolumeMappingCache? _cache;
    private static long _lastMissRefreshTickMs;

    private const uint FileShareReadWriteDelete = 0x00000001 | 0x00000002 | 0x00000004;
    private const uint OpenExisting = 3;
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const uint VolumeNameNt = 0x2;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(
        IntPtr hFile,
        StringBuilder lpszFilePath,
        uint cchFilePath,
        uint dwFlags);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr FindFirstVolumeW(StringBuilder lpszVolumeName, uint cchBufferLength);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FindNextVolumeW(IntPtr hFindVolume, StringBuilder lpszVolumeName, uint cchBufferLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FindVolumeClose(IntPtr hFindVolume);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumePathNamesForVolumeNameW(
        string lpszVolumeName,
        [Out] char[] lpszVolumePathNames,
        uint cchBufferLength,
        out uint lpcchReturnLength);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertStringSidToSid(string stringSid, out IntPtr ptrSid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);

    [DllImport("userenv.dll", CharSet = CharSet.Unicode, SetLastError = false)]
    private static extern int AppContainerLookupMoniker(IntPtr sid, out IntPtr packageFamilyName);

    [DllImport("userenv.dll", CharSet = CharSet.Unicode, SetLastError = false)]
    private static extern void AppContainerFreeMemory(IntPtr ptr);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDevice(string lpDeviceName, StringBuilder lpTargetPath, int ucchMax);

    public static string? ResolveKernelDevicePathToDosPath(string? rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return null;
        }

        string candidate = rawPath!.Trim().TrimEnd('\0');
        if (candidate.Length == 0)
        {
            return null;
        }

        candidate = StripKnownLeadingPrefixes(candidate);

        if (candidate.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)
            || string.Equals(candidate, @"\SystemRoot", StringComparison.OrdinalIgnoreCase))
        {
            string? winDir = GetWindowsDirectory();
            if (!string.IsNullOrWhiteSpace(winDir))
            {
                string suffix = candidate.Length > @"\SystemRoot".Length
                    ? candidate.Substring(@"\SystemRoot".Length)
                    : string.Empty;
                return winDir!.TrimEnd('\\') + suffix;
            }
        }

        if (TryConvertNetworkDevicePath(candidate, out string uncPath))
        {
            return uncPath;
        }

        if (candidate.Length >= 2 && char.IsLetter(candidate[0]) && candidate[1] == ':')
        {
            return candidate;
        }

        bool isVolumeGuidPath = candidate.StartsWith(@"Volume{", StringComparison.OrdinalIgnoreCase);
        bool isDevicePath = candidate.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase);
        if (!isVolumeGuidPath && !isDevicePath)
        {
            return null;
        }

        VolumeMappingCache cache = GetOrBuildCache(forceRefresh: false);
        string? resolved = TryMatchFromCache(cache, candidate, isVolumeGuidPath);
        if (resolved != null)
        {
            return resolved;
        }

        long now = Environment.TickCount & 0x7FFFFFFF;
        bool allowMissRefresh;
        lock (CacheLock)
        {
            allowMissRefresh = unchecked((uint)(now - _lastMissRefreshTickMs)) >= MissRefreshCooldownMs;
            if (allowMissRefresh)
            {
                _lastMissRefreshTickMs = now;
            }
        }

        if (allowMissRefresh)
        {
            cache = GetOrBuildCache(forceRefresh: true);
            return TryMatchFromCache(cache, candidate, isVolumeGuidPath);
        }

        return null;
    }

    public static string? TryResolveAppContainerPackageName(string? packageSid)
    {
        if (string.IsNullOrWhiteSpace(packageSid))
        {
            return null;
        }

        string trimmed = packageSid!.Trim();
        IntPtr pSid = IntPtr.Zero;
        IntPtr pMoniker = IntPtr.Zero;
        try
        {
            if (!ConvertStringSidToSid(trimmed, out pSid) || pSid == IntPtr.Zero)
            {
                return null;
            }

            int hr = AppContainerLookupMoniker(pSid, out pMoniker);
            if (hr == 0 && pMoniker != IntPtr.Zero)
            {
                string? moniker = Marshal.PtrToStringUni(pMoniker);
                if (!string.IsNullOrWhiteSpace(moniker))
                {
                    return moniker!.Trim();
                }
            }
        }
        catch (Exception ex) when (ex is ExternalException or EntryPointNotFoundException or DllNotFoundException or UnauthorizedAccessException)
        {
            System.Diagnostics.Trace.TraceWarning($"[WindowsKernelPathResolver] AppContainer lookup skipped for '{trimmed}': {ex.Message}");
        }
        finally
        {
            if (pMoniker != IntPtr.Zero)
            {
                try
                {
                    AppContainerFreeMemory(pMoniker);
                }
                catch (Exception ex) when (ex is ExternalException or EntryPointNotFoundException or DllNotFoundException)
                {
                    System.Diagnostics.Trace.TraceWarning($"[WindowsKernelPathResolver] AppContainerFreeMemory failed: {ex.Message}");
                }
            }
            if (pSid != IntPtr.Zero)
            {
                LocalFree(pSid);
            }
        }

        return null;
    }

    internal static string StripKnownLeadingPrefixes(string path)
    {
        string current = path;
        bool changed = true;
        while (changed)
        {
            changed = false;
            if (current.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
            {
                current = @"\\" + current.Substring(8);
                changed = true;
            }
            else if (current.StartsWith(@"\\.\UNC\", StringComparison.OrdinalIgnoreCase))
            {
                current = @"\\" + current.Substring(8);
                changed = true;
            }
            else if (current.StartsWith(@"\??\UNC\", StringComparison.OrdinalIgnoreCase))
            {
                current = @"\\" + current.Substring(8);
                changed = true;
            }
            else if (current.StartsWith(@"\\?\", StringComparison.Ordinal))
            {
                current = current.Substring(4);
                changed = true;
            }
            else if (current.StartsWith(@"\\.\", StringComparison.Ordinal))
            {
                current = current.Substring(4);
                changed = true;
            }
            else if (current.StartsWith(@"\??\", StringComparison.Ordinal))
            {
                current = current.Substring(4);
                changed = true;
            }
            else if (current.StartsWith(@"GLOBALROOT\", StringComparison.OrdinalIgnoreCase))
            {
                current = @"\" + current.Substring(@"GLOBALROOT\".Length).TrimStart('\\');
                changed = true;
            }
        }

        return current;
    }

    private static bool TryConvertNetworkDevicePath(string candidate, out string uncPath)
    {
        uncPath = string.Empty;
        if (candidate.StartsWith(@"\\", StringComparison.Ordinal) && !candidate.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            uncPath = candidate;
            return true;
        }

        if (candidate.StartsWith(@"\Device\Mup\", StringComparison.OrdinalIgnoreCase))
        {
            string rest = candidate.Substring(@"\Device\Mup\".Length);
            if (rest.StartsWith(@";LanmanRedirector\", StringComparison.OrdinalIgnoreCase))
            {
                rest = StripRedirectorDrivePrefix(rest.Substring(@";LanmanRedirector\".Length));
            }
            uncPath = @"\\" + rest.TrimStart('\\');
            return true;
        }

        if (candidate.StartsWith(@"\Device\LanmanRedirector\", StringComparison.OrdinalIgnoreCase))
        {
            string rest = StripRedirectorDrivePrefix(candidate.Substring(@"\Device\LanmanRedirector\".Length));
            uncPath = @"\\" + rest.TrimStart('\\');
            return true;
        }

        return false;
    }

    private static string StripRedirectorDrivePrefix(string rest)
    {
        if (rest.StartsWith(";", StringComparison.Ordinal))
        {
            int nextSlash = rest.IndexOf('\\');
            if (nextSlash >= 0 && nextSlash + 1 < rest.Length)
            {
                return rest.Substring(nextSlash + 1);
            }
        }
        return rest;
    }

    private static string? GetWindowsDirectory()
    {
        string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!string.IsNullOrWhiteSpace(winDir))
        {
            return winDir;
        }

        string? envRoot = Environment.GetEnvironmentVariable("SystemRoot");
        return string.IsNullOrWhiteSpace(envRoot) ? null : envRoot;
    }

    private static string? TryMatchFromCache(VolumeMappingCache cache, string candidate, bool isVolumeGuidPath)
    {
        if (isVolumeGuidPath)
        {
            foreach (var entry in cache.VolumeMappings)
            {
                if (MatchesPrefix(candidate, entry.VolumePrefix))
                {
                    return CombineMountPrefix(entry.DosPrefix, candidate.Substring(entry.VolumePrefix.Length));
                }
            }
            return null;
        }

        foreach (var entry in cache.DeviceMappings)
        {
            if (MatchesPrefix(candidate, entry.DevicePrefix))
            {
                return CombineMountPrefix(entry.DosPrefix, candidate.Substring(entry.DevicePrefix.Length));
            }
        }

        return null;
    }

    private static bool MatchesPrefix(string path, string prefix)
    {
        if (string.Equals(path, prefix, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return path.Length > prefix.Length
            && path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
            && path[prefix.Length] == '\\';
    }

    private static string CombineMountPrefix(string dosPrefix, string trailing)
    {
        string cleanPrefix = dosPrefix.TrimEnd('\\');
        if (string.IsNullOrEmpty(trailing))
        {
            return cleanPrefix.Length == 2 ? cleanPrefix + @"\" : cleanPrefix;
        }

        return cleanPrefix + trailing;
    }

    private static VolumeMappingCache GetOrBuildCache(bool forceRefresh)
    {
        long now = Environment.TickCount & 0x7FFFFFFF;
        lock (CacheLock)
        {
            if (!forceRefresh
                && _cache != null
                && unchecked((uint)(now - _cache.CreatedTickMs)) < CacheTtlMs)
            {
                return _cache;
            }

            _cache = BuildMappingCache(now);
            return _cache;
        }
    }

    private static VolumeMappingCache BuildMappingCache(long now)
    {
        var deviceMappings = new List<(string DevicePrefix, string DosPrefix)>();
        var volumeMappings = new List<(string VolumePrefix, string DosPrefix)>();

        // 1. Enumerate mounted volumes (captures drive letters AND folder mount points like C:\Mounts\Data\).
        try
        {
            var volSb = new StringBuilder(512);
            var targetSb = new StringBuilder(512);
            var mountBuf = new char[1024];

            IntPtr findHandle = FindFirstVolumeW(volSb, (uint)volSb.Capacity);
            if (findHandle != InvalidHandleValue && findHandle != IntPtr.Zero)
            {
                try
                {
                    do
                    {
                        string volName = volSb.ToString();
                        string? firstMountPoint = GetFirstVolumeMountPoint(volName, mountBuf);
                        if (string.IsNullOrWhiteSpace(firstMountPoint))
                        {
                            continue;
                        }

                        string cleanVolumePrefix = StripKnownLeadingPrefixes(volName).TrimEnd('\\');
                        if (!string.IsNullOrEmpty(cleanVolumePrefix))
                        {
                            volumeMappings.Add((cleanVolumePrefix, firstMountPoint!));
                        }

                        string? deviceTarget = null;
                        if (volName.StartsWith(@"\\?\", StringComparison.Ordinal))
                        {
                            string qddInput = volName.Substring(4).TrimEnd('\\');
                            if (QueryDosDevice(qddInput, targetSb, targetSb.Capacity) > 0)
                            {
                                string candidateTarget = ReadFirstNullTerminated(targetSb).TrimEnd('\\');
                                if (candidateTarget.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
                                {
                                    deviceTarget = candidateTarget;
                                }
                            }
                        }

                        if (deviceTarget == null)
                        {
                            deviceTarget = TryGetDevicePrefixByHandle(firstMountPoint!);
                        }

                        if (!string.IsNullOrEmpty(deviceTarget))
                        {
                            deviceMappings.Add((deviceTarget!, firstMountPoint!));
                        }
                    }
                    while (FindNextVolumeW(findHandle, volSb, (uint)volSb.Capacity));
                }
                finally
                {
                    FindVolumeClose(findHandle);
                }
            }
        }
        catch (Exception ex) when (ex is ExternalException or UnauthorizedAccessException or IOException)
        {
            System.Diagnostics.Trace.TraceWarning($"[WindowsKernelPathResolver] Volume enumeration failed: {ex.Message}");
        }

        // 2. Enumerate logical drives (captures subst drives, RAM/ImDisk drives, and fallback drive letters).
        try
        {
            var targetSb = new StringBuilder(512);
            foreach (string logicalDrive in Environment.GetLogicalDrives())
            {
                string drive = logicalDrive.TrimEnd('\\');
                if (drive.Length != 2 || drive[1] != ':')
                {
                    continue;
                }

                if (QueryDosDevice(drive, targetSb, targetSb.Capacity) == 0)
                {
                    string? handleDevice = TryGetDevicePrefixByHandle(logicalDrive);
                    if (!string.IsNullOrEmpty(handleDevice))
                    {
                        deviceMappings.Add((handleDevice!, drive));
                    }
                    continue;
                }

                string target = ReadFirstNullTerminated(targetSb).TrimEnd('\\');
                if (target.StartsWith(@"\??\", StringComparison.Ordinal))
                {
                    string substDos = target.Substring(4);
                    if (substDos.Length >= 2 && char.IsLetter(substDos[0]) && substDos[1] == ':')
                    {
                        if (QueryDosDevice(substDos.Substring(0, 2), targetSb, targetSb.Capacity) > 0)
                        {
                            string baseDevice = ReadFirstNullTerminated(targetSb).TrimEnd('\\');
                            if (baseDevice.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
                            {
                                string substDevice = baseDevice + substDos.Substring(2);
                                deviceMappings.Add((substDevice, drive));
                            }
                        }
                    }
                }
                else if (target.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
                {
                    deviceMappings.Add((target, drive));
                }
            }
        }
        catch (Exception ex) when (ex is ExternalException or UnauthorizedAccessException or IOException)
        {
            System.Diagnostics.Trace.TraceWarning($"[WindowsKernelPathResolver] Logical drive enumeration failed: {ex.Message}");
        }

        // Prefer longest prefix match (e.g., folder mount points or subst paths before root volume).
        deviceMappings.Sort((a, b) => b.DevicePrefix.Length.CompareTo(a.DevicePrefix.Length));
        volumeMappings.Sort((a, b) => b.VolumePrefix.Length.CompareTo(a.VolumePrefix.Length));
        return new VolumeMappingCache(deviceMappings, volumeMappings, now);
    }

    private static string? GetFirstVolumeMountPoint(string volumeName, char[] mountBuf)
    {
        if (!GetVolumePathNamesForVolumeNameW(volumeName, mountBuf, (uint)mountBuf.Length, out uint requiredChars))
        {
            if (requiredChars <= mountBuf.Length)
            {
                return null;
            }
            mountBuf = new char[requiredChars];
            if (!GetVolumePathNamesForVolumeNameW(volumeName, mountBuf, (uint)mountBuf.Length, out requiredChars))
            {
                return null;
            }
        }

        int start = 0;
        for (int i = 0; i < requiredChars && i < mountBuf.Length; i++)
        {
            if (mountBuf[i] == '\0')
            {
                if (i > start)
                {
                    return new string(mountBuf, start, i - start);
                }
                break;
            }
        }

        return null;
    }

    private static string? TryGetDevicePrefixByHandle(string dosRootPath)
    {
        if (string.IsNullOrWhiteSpace(dosRootPath))
        {
            return null;
        }

        string normalized = dosRootPath.EndsWith("\\", StringComparison.Ordinal)
            ? dosRootPath
            : dosRootPath + "\\";

        IntPtr handle = CreateFileW(
            normalized,
            0,
            FileShareReadWriteDelete,
            IntPtr.Zero,
            OpenExisting,
            FileFlagBackupSemantics,
            IntPtr.Zero);

        if (handle == InvalidHandleValue || handle == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            var sb = new StringBuilder(512);
            uint len = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, VolumeNameNt);
            if (len == 0)
            {
                return null;
            }
            if (len >= sb.Capacity)
            {
                sb = new StringBuilder((int)len + 1);
                len = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, VolumeNameNt);
                if (len == 0 || len >= sb.Capacity)
                {
                    return null;
                }
            }

            string ntRoot = sb.ToString().TrimEnd('\\');
            return ntRoot.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)
                ? ntRoot
                : null;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    private static string ReadFirstNullTerminated(StringBuilder sb)
    {
        string raw = sb.ToString();
        int nullIdx = raw.IndexOf('\0');
        return nullIdx >= 0 ? raw.Substring(0, nullIdx) : raw;
    }
}
