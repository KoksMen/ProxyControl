using System;
using System.IO;
using System.Net;

namespace ProxyControl.Contracts;

public static class WfpPathAndEndpointHelper
{
    public static string NormalizeBlockedAppId(
        string? rawAppId,
        Func<string, string?>? kernelDevicePathResolver = null)
    {
        if (string.IsNullOrWhiteSpace(rawAppId))
        {
            return "unknown";
        }

        string trimmed = rawAppId!.Trim().TrimEnd('\0');
        if (string.IsNullOrWhiteSpace(trimmed))
        {
            return "unknown";
        }

        if (string.Equals(trimmed, "System", StringComparison.OrdinalIgnoreCase))
        {
            return "System";
        }

        if (trimmed.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase) && kernelDevicePathResolver != null)
        {
            string? resolved = kernelDevicePathResolver(trimmed);
            if (!string.IsNullOrWhiteSpace(resolved))
            {
                return resolved!.Trim();
            }
        }

        return trimmed;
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

        string fileName = Path.GetFileName(trimmed);
        return (string.IsNullOrWhiteSpace(fileName) ? trimmed : fileName, trimmed);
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
}
