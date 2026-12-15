using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using ProxyControl.Diagnostics;

namespace ProxyControl.Services;

public sealed record LiveOsConnectionInfo(
    int ProcessId,
    string ProcessName,
    string ProcessPath,
    string RemoteIp,
    int RemotePort);

public static class LiveOsConnectionScanner
{
    private const uint MibTcpStateEstablished = 5;
    private const uint MibTcpStateSynSent = 3;

    private static readonly ConcurrentDictionary<int, (string Name, string Path, long Ticks)> ProcessCache = new();
    private static readonly ProcessMonitorService ProcessResolver = new();

    public static IReadOnlyList<LiveOsConnectionInfo> GetActiveTcpConnections()
    {
        var results = new List<LiveOsConnectionInfo>();
        try
        {
            IReadOnlyList<SystemProxyHelper.TcpSocketRow> rows = SystemProxyHelper.ReadAllTcpSocketRows();
            foreach (SystemProxyHelper.TcpSocketRow row in rows)
            {
                if (row.State != MibTcpStateEstablished && row.State != MibTcpStateSynSent)
                    continue;

                IPAddress remoteIpObj = row.RemoteAddress.IsIPv4MappedToIPv6
                    ? row.RemoteAddress.MapToIPv4()
                    : row.RemoteAddress;

                if (IPAddress.IsLoopback(remoteIpObj)
                    || remoteIpObj.Equals(IPAddress.Any)
                    || remoteIpObj.Equals(IPAddress.IPv6Any)
                    || remoteIpObj.Equals(IPAddress.IPv6None))
                {
                    continue;
                }

                if (row.RemotePort <= 0)
                    continue;

                int pid = row.OwningPid;
                var (procName, procPath) = ResolveProcess(pid);
                results.Add(new LiveOsConnectionInfo(pid, procName, procPath, remoteIpObj.ToString(), row.RemotePort));
            }
        }
        catch (Exception ex)
        {
            AppLoggerService.Instance.Debug("LiveOsScanner", SecretSanitizer.Sanitize($"TCP table scan failed: {ex.Message}"));
        }

        return results;
    }

    private static (string Name, string Path) ResolveProcess(int pid)
    {
        if (pid == 4)
            return ("System", string.Empty);
        if (pid <= 0)
            return ("Unknown", string.Empty);

        long nowTicks = Environment.TickCount64;
        if (ProcessCache.TryGetValue(pid, out var cached) && nowTicks - cached.Ticks < 5_000)
            return (cached.Name, cached.Path);

        var (name, path) = ProcessResolver.GetProcessIdentity(pid);
        if (string.Equals(name, "Unknown", StringComparison.OrdinalIgnoreCase))
        {
            name = $"pid:{pid}";
        }

        ProcessCache[pid] = (name, path, nowTicks);
        return (name, path);
    }
}
