using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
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
    private const int AfInet = 2;
    private const int TcpTableOwnerPidAll = 5;
    private const uint MibTcpStateEstablished = 5;
    private const uint MibTcpStateSynSent = 3;

    private static readonly ConcurrentDictionary<int, (string Name, string Path, long Ticks)> ProcessCache = new();

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable,
        ref int pdwSize,
        bool bOrder,
        int ulAf,
        int tableClass,
        uint reserved);

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcpRowOwnerPid
    {
        public uint dwState;
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwRemoteAddr;
        public uint dwRemotePort;
        public uint dwOwningPid;
    }

    public static IReadOnlyList<LiveOsConnectionInfo> GetActiveTcpConnections()
    {
        var results = new List<LiveOsConnectionInfo>();
        int bufferSize = 0;

        GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, false, AfInet, TcpTableOwnerPidAll, 0);
        if (bufferSize <= 0)
            return results;

        IntPtr tcpTablePtr = Marshal.AllocHGlobal(bufferSize);
        try
        {
            uint ret = GetExtendedTcpTable(tcpTablePtr, ref bufferSize, false, AfInet, TcpTableOwnerPidAll, 0);
            if (ret != 0)
                return results;

            int numEntries = Marshal.ReadInt32(tcpTablePtr);
            IntPtr rowPtr = IntPtr.Add(tcpTablePtr, sizeof(int));
            int rowSize = Marshal.SizeOf<MibTcpRowOwnerPid>();

            for (int i = 0; i < numEntries; i++)
            {
                var row = Marshal.PtrToStructure<MibTcpRowOwnerPid>(rowPtr);
                rowPtr = IntPtr.Add(rowPtr, rowSize);

                if (row.dwState != MibTcpStateEstablished && row.dwState != MibTcpStateSynSent)
                    continue;

                var remoteIpObj = new IPAddress(row.dwRemoteAddr);
                if (IPAddress.IsLoopback(remoteIpObj) || remoteIpObj.Equals(IPAddress.Any))
                    continue;

                int remotePort = ((int)(row.dwRemotePort & 0xFF) << 8) | ((int)(row.dwRemotePort >> 8) & 0xFF);
                if (remotePort <= 0)
                    continue;

                int pid = (int)row.dwOwningPid;
                var (procName, procPath) = ResolveProcess(pid);
                results.Add(new LiveOsConnectionInfo(pid, procName, procPath, remoteIpObj.ToString(), remotePort));
            }
        }
        catch (Exception ex)
        {
            AppLoggerService.Instance.Debug("LiveOsScanner", SecretSanitizer.Sanitize($"TCP table scan failed: {ex.Message}"));
        }
        finally
        {
            Marshal.FreeHGlobal(tcpTablePtr);
        }

        return results;
    }

    private static (string Name, string Path) ResolveProcess(int pid)
    {
        if (pid <= 4)
            return ("System", string.Empty);

        long nowTicks = Environment.TickCount64;
        if (ProcessCache.TryGetValue(pid, out var cached) && nowTicks - cached.Ticks < 30_000)
            return (cached.Name, cached.Path);

        string name = $"pid:{pid}";
        string path = string.Empty;
        try
        {
            using var proc = Process.GetProcessById(pid);
            name = proc.ProcessName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                ? proc.ProcessName
                : proc.ProcessName + ".exe";
            try
            {
                path = proc.MainModule?.FileName ?? string.Empty;
            }
            catch (Exception ex)
            {
                Trace.WriteLine(SecretSanitizer.Sanitize($"[LiveOsScanner] MainModule inaccessible for PID {pid}: {ex.Message}"));
            }
        }
        catch (Exception ex)
        {
            Trace.WriteLine(SecretSanitizer.Sanitize($"[LiveOsScanner] Process exited or unavailable for PID {pid}: {ex.Message}"));
        }

        ProcessCache[pid] = (name, path, nowTicks);
        return (name, path);
    }
}
