using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace ProxyControl.Network.Service;

/// <summary>
/// Real Windows per-process attribution via iphlpapi.dll!GetExtendedTcpTable (TCP_TABLE_OWNER_PID_ALL)
/// and kernel32.dll!QueryFullProcessImageName with 100ms cached table snapshot.
/// </summary>
public sealed class ProcessAttributionHelper
{
    private readonly object _sync = new();
    private Dictionary<int, int> _portToPid = new();
    private long _lastRefreshTicks;

    public string ResolveProcessNameByLocalPort(int clientLocalPort)
    {
        int pid = GetPidByLocalPort(clientLocalPort);
        if (pid <= 0) return "unknown.exe";
        return GetProcessExeName(pid);
    }

    public int GetPidByLocalPort(int clientLocalPort)
    {
        lock (_sync)
        {
            long now = Environment.TickCount64;
            if (now - _lastRefreshTicks > 100 || !_portToPid.ContainsKey(clientLocalPort))
            {
                _portToPid = ReadTcpTableSnapshot();
                _lastRefreshTicks = now;
            }

            return _portToPid.TryGetValue(clientLocalPort, out int pid) ? pid : -1;
        }
    }

    private static string GetProcessExeName(int pid)
    {
        if (pid == 4) return "System";
        IntPtr hProc = OpenProcess(0x1000, false, (uint)pid); // PROCESS_QUERY_LIMITED_INFORMATION
        if (hProc != IntPtr.Zero)
        {
            try
            {
                var sb = new StringBuilder(1024);
                int size = sb.Capacity;
                if (QueryFullProcessImageNameW(hProc, 0, sb, ref size))
                {
                    return Path.GetFileName(sb.ToString());
                }
            }
            finally
            {
                CloseHandle(hProc);
            }
        }

        try
        {
            using Process p = Process.GetProcessById(pid);
            return p.ProcessName + ".exe";
        }
        catch
        {
            return $"pid-{pid}.exe";
        }
    }

    private static Dictionary<int, int> ReadTcpTableSnapshot()
    {
        var map = new Dictionary<int, int>();
        int buffSize = 0;
        _ = GetExtendedTcpTable(IntPtr.Zero, ref buffSize, false, 2 /* AF_INET */, 5 /* TCP_TABLE_OWNER_PID_ALL */, 0);
        if (buffSize <= 0) return map;

        IntPtr buffer = Marshal.AllocHGlobal(buffSize);
        try
        {
            uint ret = GetExtendedTcpTable(buffer, ref buffSize, false, 2, 5, 0);
            if (ret != 0) return map;

            int numEntries = Marshal.ReadInt32(buffer);
            IntPtr rowPtr = IntPtr.Add(buffer, 4);
            int rowSize = Marshal.SizeOf<MibTcpRowOwnerPid>();

            for (int i = 0; i < numEntries; i++)
            {
                MibTcpRowOwnerPid row = Marshal.PtrToStructure<MibTcpRowOwnerPid>(rowPtr);
                int localPort = ((row.LocalPort & 0xFF) << 8) | ((row.LocalPort >> 8) & 0xFF);
                map[localPort] = (int)row.OwningPid;
                rowPtr = IntPtr.Add(rowPtr, rowSize);
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }

        return map;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcpRowOwnerPid
    {
        public uint State;
        public uint LocalAddr;
        public int LocalPort;
        public uint RemoteAddr;
        public int RemotePort;
        public uint OwningPid;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int dwOutBufLen, bool sort, int ipVersion, int tblClass, uint reserved);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint desiredAccess, bool inheritHandle, uint processId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, int flags, StringBuilder exeName, ref int size);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);
}
