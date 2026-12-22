using System.Collections.Concurrent;
using System.Runtime.InteropServices;

namespace ProxyControl.Domain;

/// <summary>
/// Shared executable path normalization and matching helpers.
/// Enforces exact normalized full-path matching when a policy rule specifies a rooted path,
/// while preserving filename-only matching for legacy rules without a path.
/// </summary>
public static class AppPathMatcher
{
    private static readonly ConcurrentDictionary<string, string> DiskCaseCache = new(StringComparer.OrdinalIgnoreCase);

    public static bool IsRootedPath(string? value) =>
        !string.IsNullOrWhiteSpace(value) && Path.IsPathFullyQualified(value.Trim());

    public static string NormalizeFullPath(string appPath)
    {
        if (string.IsNullOrWhiteSpace(appPath)) return string.Empty;

        string trimmed = appPath.Trim();
        if (trimmed.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = @"\\" + trimmed[8..];
        }
        else if (trimmed.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            trimmed = trimmed[4..];
        }

        try
        {
            return Path.TrimEndingDirectorySeparator(Path.GetFullPath(trimmed));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException or System.Security.SecurityException)
        {
            return trimmed.Replace('/', '\\');
        }
    }

    public static string NormalizeLegacyName(string? appId)
    {
        if (string.IsNullOrWhiteSpace(appId)) return string.Empty;
        string name = Path.GetFileName(appId.Trim());
        return name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? name[..^4] : name;
    }

    public static bool Matches(string? policyScopeId, string? queryAppId)
    {
        if (string.IsNullOrWhiteSpace(policyScopeId) || string.IsNullOrWhiteSpace(queryAppId))
        {
            return false;
        }

        if (IsRootedPath(policyScopeId))
        {
            if (!IsRootedPath(queryAppId)) return false;
            return string.Equals(
                NormalizeFullPath(policyScopeId),
                NormalizeFullPath(queryAppId),
                StringComparison.OrdinalIgnoreCase);
        }

        return string.Equals(
            NormalizeLegacyName(policyScopeId),
            NormalizeLegacyName(queryAppId),
            StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Normalizes a rooted path and, on Windows, restores the exact on-disk casing segment by segment
    /// without dereferencing junctions/symlinks (matching QueryFullProcessImageName used by sing-box).
    /// UNC paths (<c>\\server\share\...</c>, including <c>\\?\UNC\...</c> normalized to <c>\\...</c>)
    /// are returned as normalized by <see cref="NormalizeFullPath"/> without probing SMB shares via <c>FindFirstFileW</c>.
    /// Falls back safely to <see cref="NormalizeFullPath"/> if the path does not exist or is inaccessible.
    /// </summary>
    public static string NormalizeFullPathWithDiskCase(string appPath)
    {
        string normalized = NormalizeFullPath(appPath);
        if (string.IsNullOrEmpty(normalized) || !OperatingSystem.IsWindows())
        {
            return normalized;
        }

        if (DiskCaseCache.TryGetValue(normalized, out string? cached))
        {
            return cached;
        }

        string resolved = ResolveWindowsDiskPathCase(normalized);
        if (!string.Equals(resolved, normalized, StringComparison.Ordinal) || File.Exists(resolved))
        {
            DiskCaseCache.TryAdd(normalized, resolved);
        }

        return resolved;
    }

    private static string ResolveWindowsDiskPathCase(string fullPath)
    {
        // Intentionally skip FindFirstFileW probing on UNC paths (\\server\share\...)
        // to avoid blocking SMB calls and share-root enumeration quirks; keep normalized form.
        if (fullPath.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return fullPath;
        }

        if (fullPath.Length < 3 || !char.IsLetter(fullPath[0]) || fullPath[1] != ':' || fullPath[2] != '\\')
        {
            return fullPath;
        }

        string current = $"{char.ToUpperInvariant(fullPath[0])}:\\";
        string[] segments = fullPath[3..].Split('\\', StringSplitOptions.RemoveEmptyEntries);
        foreach (string segment in segments)
        {
            string candidate = Path.Combine(current, segment);
            string resolvedSegment = TryGetExactSegmentName(candidate) ?? segment;
            current = Path.Combine(current, resolvedSegment);
        }

        return current;
    }

    private static string? TryGetExactSegmentName(string candidatePath)
    {
        if (candidatePath.IndexOfAny(new[] { '*', '?' }) >= 0)
        {
            return null;
        }

        IntPtr handle = FindFirstFileW(candidatePath, out WIN32_FIND_DATA findData);
        if (handle == IntPtr.Zero || handle == new IntPtr(-1))
        {
            return null;
        }

        try
        {
            return string.IsNullOrEmpty(findData.cFileName) ? null : findData.cFileName;
        }
        finally
        {
            FindClose(handle);
        }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr FindFirstFileW(string lpFileName, out WIN32_FIND_DATA lpFindFileData);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FindClose(IntPtr hFindFile);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WIN32_FIND_DATA
    {
        public uint dwFileAttributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftCreationTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftLastAccessTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftLastWriteTime;
        public uint nFileSizeHigh;
        public uint nFileSizeLow;
        public uint dwReserved0;
        public uint dwReserved1;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string cFileName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)]
        public string cAlternateFileName;
    }
}
