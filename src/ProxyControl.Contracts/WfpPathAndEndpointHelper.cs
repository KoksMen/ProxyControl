using System;
using System.IO;
using System.Net;

namespace ProxyControl.Contracts;

public static class WfpPathAndEndpointHelper
{
    private static readonly string[] CanonicalSystemProcessNames =
    {
        "System",
        "Registry",
        "Memory Compression",
        "Secure System",
        "Idle"
    };

    public static bool TryNormalizeSystemProcessName(string? rawName, out string canonicalName)
    {
        string trimmed = (rawName ?? string.Empty).Trim().TrimEnd('\0');
        foreach (string candidate in CanonicalSystemProcessNames)
        {
            if (string.Equals(trimmed, candidate, StringComparison.OrdinalIgnoreCase))
            {
                canonicalName = candidate;
                return true;
            }
        }

        canonicalName = string.Empty;
        return false;
    }

    public static string NormalizeBlockedAppId(
        string? rawAppId,
        Func<string, string?>? kernelDevicePathResolver = null,
        string? packageId = null,
        Func<string, string?>? packageNameResolver = null)
    {
        string trimmed = (rawAppId ?? string.Empty).Trim().TrimEnd('\0');
        if (string.IsNullOrWhiteSpace(trimmed))
        {
            if (!string.IsNullOrWhiteSpace(packageId))
            {
                string trimmedPkg = packageId!.Trim();
                string? resolvedPkg = packageNameResolver?.Invoke(trimmedPkg)
                    ?? WindowsKernelPathResolver.TryResolveAppContainerPackageName(trimmedPkg);
                return !string.IsNullOrWhiteSpace(resolvedPkg) ? resolvedPkg!.Trim() : trimmedPkg;
            }

            return "System";
        }

        if (TryNormalizeSystemProcessName(trimmed, out string systemName))
        {
            return systemName;
        }

        if (kernelDevicePathResolver != null)
        {
            string? customResolved = kernelDevicePathResolver(trimmed);
            if (!string.IsNullOrWhiteSpace(customResolved))
            {
                return NormalizeDosPathSafe(customResolved!.Trim());
            }
        }

        string? kernelResolved = WindowsKernelPathResolver.ResolveKernelDevicePathToDosPath(trimmed);
        if (!string.IsNullOrWhiteSpace(kernelResolved))
        {
            return NormalizeDosPathSafe(kernelResolved!.Trim());
        }

        return NormalizeDosPathSafe(trimmed);
    }

    private static string NormalizeDosPathSafe(string value)
    {
        if (string.IsNullOrWhiteSpace(value)) return string.Empty;
        string trimmed = value.Trim();
        if (trimmed.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith(@"\SystemRoot", StringComparison.OrdinalIgnoreCase))
        {
            return trimmed;
        }

        if (!Path.IsPathRooted(trimmed))
        {
            return trimmed;
        }

        try
        {
            string fullPath = Path.GetFullPath(trimmed);
            return File.Exists(fullPath) ? TryGetExactPathCase(fullPath) : fullPath;
        }
        catch
        {
            return trimmed.Replace('/', '\\');
        }
    }

    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private struct WIN32_FIND_DATAW
    {
        public uint dwFileAttributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftCreationTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftLastAccessTime;
        public System.Runtime.InteropServices.ComTypes.FILETIME ftLastWriteTime;
        public uint nFileSizeHigh;
        public uint nFileSizeLow;
        public uint dwReserved0;
        public uint dwReserved1;
        [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.ByValTStr, SizeConst = 260)]
        public string cFileName;
        [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.ByValTStr, SizeConst = 14)]
        public string cAlternateFileName;
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr FindFirstFileW(string lpFileName, out WIN32_FIND_DATAW lpFindFileData);

    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FindClose(IntPtr hFindFile);

    private static readonly IntPtr InvalidHandleValue = new(-1);

    private static string TryGetExactPathCase(string fullPath)
    {
        try
        {
            string? root = Path.GetPathRoot(fullPath);
            if (string.IsNullOrEmpty(root))
            {
                return fullPath;
            }

            string normalizedRoot = root!.ToUpperInvariant();
            string relative = fullPath.Substring(root.Length);
            if (string.IsNullOrEmpty(relative))
            {
                return normalizedRoot;
            }

            string[] parts = relative.Split(new[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries);
            string current = normalizedRoot.TrimEnd('\\');
            foreach (string part in parts)
            {
                string candidate = current + "\\" + part;
                IntPtr handle = FindFirstFileW(candidate, out WIN32_FIND_DATAW data);
                if (handle == InvalidHandleValue)
                {
                    return fullPath;
                }

                try
                {
                    current = current + "\\" + data.cFileName;
                }
                finally
                {
                    FindClose(handle);
                }
            }

            return current;
        }
        catch
        {
            return fullPath;
        }
    }

    public static (string ProcessName, string ProcessPath) SplitProcessDisplayAndPath(string? appId)
    {
        if (string.IsNullOrWhiteSpace(appId))
        {
            return ("System", string.Empty);
        }

        string trimmed = appId!.Trim();
        if (string.Equals(trimmed, "unknown", StringComparison.OrdinalIgnoreCase))
        {
            return ("unknown", string.Empty);
        }

        if (string.Equals(trimmed, "System", StringComparison.OrdinalIgnoreCase))
        {
            return ("System", string.Empty);
        }

        bool isRooted = Path.IsPathRooted(trimmed)
            || trimmed.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase);

        if (!isRooted)
        {
            return (trimmed, string.Empty);
        }

        string normalized = NormalizeDosPathSafe(trimmed);
        string fileName = Path.GetFileName(normalized);
        return (string.IsNullOrWhiteSpace(fileName) ? normalized : fileName, normalized);
    }

    public static string FormatEndpoint(string? destination, int port)
    {
        string dest = (destination ?? string.Empty).Trim();
        if (port <= 0)
        {
            return dest;
        }

        if (string.IsNullOrWhiteSpace(dest))
        {
            return port.ToString();
        }

        if (dest.IndexOf(':') >= 0 && !dest.StartsWith("[", StringComparison.Ordinal))
        {
            return $"[{dest}]:{port}";
        }

        return $"{dest}:{port}";
    }

    public static (string Destination, int Port) SplitEndpoint(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return (string.Empty, 0);
        }

        string trimmed = host!.Trim();
        if (trimmed.StartsWith("[", StringComparison.Ordinal))
        {
            int closeBracket = trimmed.IndexOf(']');
            if (closeBracket > 1)
            {
                string addr = trimmed.Substring(1, closeBracket - 1);
                if (closeBracket + 1 < trimmed.Length
                    && trimmed[closeBracket + 1] == ':'
                    && int.TryParse(trimmed.Substring(closeBracket + 2), out int bracketPort)
                    && bracketPort > 0)
                {
                    return (addr, bracketPort);
                }

                return (addr, 0);
            }
        }

        if (IPAddress.TryParse(trimmed, out _))
        {
            return (trimmed, 0);
        }

        int lastColon = trimmed.LastIndexOf(':');
        if (lastColon > 0
            && trimmed.IndexOf(':') == lastColon
            && int.TryParse(trimmed.Substring(lastColon + 1), out int parsedPort)
            && parsedPort > 0)
        {
            return (trimmed.Substring(0, lastColon), parsedPort);
        }

        return (trimmed, 0);
    }

    public static bool TryParseDohEndpoint(string? endpoint, out string host, out int port, out string path)
    {
        host = string.Empty;
        port = 443;
        path = "/dns-query";
        if (string.IsNullOrWhiteSpace(endpoint)) return false;

        if (!Uri.TryCreate(endpoint!.Trim(), UriKind.Absolute, out Uri? uri)
            || !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
            || string.IsNullOrWhiteSpace(uri.Host))
        {
            return false;
        }

        host = uri.Host;
        port = uri.Port > 0 ? uri.Port : 443;
        path = string.IsNullOrWhiteSpace(uri.AbsolutePath) ? "/dns-query" : uri.AbsolutePath;
        if (!string.IsNullOrEmpty(uri.Query))
        {
            path += uri.Query;
        }
        return true;
    }

    /// <summary>
    /// Resolves WFP traffic direction ("Inbound" or "Outbound") from native FwpmDirection
    /// (FWP_DIRECTION_IN = 0x00003900, FWP_DIRECTION_OUT = 0x00003901) with fallback to the
    /// filter's ALE layer (ALE_AUTH_RECV_ACCEPT vs ALE_AUTH_CONNECT).
    /// </summary>
    public static string ResolveWfpDirection(uint? fwpmDirection, WfpLayerKind? fallbackLayer = null)
    {
        const uint FwpDirectionIn = 0x00003900;
        const uint FwpDirectionOut = 0x00003901;

        if (fwpmDirection == FwpDirectionIn)
        {
            return nameof(TrafficDirection.Inbound);
        }

        if (fwpmDirection == FwpDirectionOut)
        {
            return nameof(TrafficDirection.Outbound);
        }

        if (fallbackLayer.HasValue)
        {
            return ResolveLayerDirection(fallbackLayer.Value).ToString();
        }

        return nameof(TrafficDirection.Outbound);
    }

    public static TrafficDirection ResolveLayerDirection(WfpLayerKind layer) => layer switch
    {
        WfpLayerKind.AleAuthRecvAcceptV4 or
        WfpLayerKind.AleAuthRecvAcceptV6 or
        WfpLayerKind.BlockOverlayInboundV4 or
        WfpLayerKind.BlockOverlayInboundV6 or
        WfpLayerKind.InboundIcmpErrorV4 or
        WfpLayerKind.InboundIcmpErrorV6 or
        WfpLayerKind.InboundTransportDiscardV4 or
        WfpLayerKind.InboundTransportDiscardV6 => TrafficDirection.Inbound,
        _ => TrafficDirection.Outbound
    };

    public static TrafficDirection ParseTrafficDirection(string? rawDirection, TrafficDirection fallback = TrafficDirection.Outbound)
    {
        if (string.IsNullOrWhiteSpace(rawDirection))
        {
            return fallback;
        }

        return Enum.TryParse(rawDirection!.Trim(), ignoreCase: true, out TrafficDirection parsed)
            ? parsed
            : fallback;
    }

    private static readonly string[] DirectionFilterChoices = { "All", nameof(TrafficDirection.Outbound), nameof(TrafficDirection.Inbound) };

    public static System.Collections.Generic.IReadOnlyList<string> TrafficDirectionFilterOptions => DirectionFilterChoices;

    public static string NormalizeDirectionFilter(string? selectedFilter) =>
        string.IsNullOrWhiteSpace(selectedFilter) ? "All" : selectedFilter!.Trim();

    public static bool MatchesDirectionFilter(TrafficDirection direction, string? selectedFilter) =>
        string.IsNullOrWhiteSpace(selectedFilter)
        || string.Equals(selectedFilter!.Trim(), "All", StringComparison.OrdinalIgnoreCase)
        || string.Equals(direction.ToString(), selectedFilter.Trim(), StringComparison.OrdinalIgnoreCase);

    public static string AppendDirectionToReason(string? baseReason, TrafficDirection direction)
    {
        string trimmed = (baseReason ?? string.Empty).Trim();
        string dirToken = direction.ToString();
        if (string.IsNullOrEmpty(trimmed))
        {
            return dirToken;
        }

        if (HasTrailingDirectionMarker(trimmed))
        {
            return trimmed;
        }

        return $"{trimmed} ({dirToken})";
    }

    private static bool HasTrailingDirectionMarker(string text)
    {
        foreach (string dir in new[] { nameof(TrafficDirection.Inbound), nameof(TrafficDirection.Outbound), nameof(TrafficDirection.Both) })
        {
            if (text.EndsWith($"({dir})", StringComparison.OrdinalIgnoreCase)
                || text.EndsWith($", {dir})", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>
    /// Strips UTF-16 surrogate pairs (e.g. flag/emoji characters) and control characters from
    /// WFP display strings so Windows BFE FwpmFilterAdd0 never fails with FWP_E_INVALID_PARAMETER.
    /// </summary>
    public static string SanitizeWfpDisplayText(string? value, string fallback = "")
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return fallback;
        }

        var sb = new System.Text.StringBuilder(value!.Length);
        foreach (char c in value)
        {
            if (char.IsSurrogate(c) || char.IsControl(c))
            {
                continue;
            }
            sb.Append(c);
        }

        string cleaned = sb.ToString().Trim();
        return string.IsNullOrEmpty(cleaned) ? fallback : cleaned;
    }
}
