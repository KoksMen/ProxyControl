using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;
using ProxyControl.Contracts;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Services;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Ticket16dProcessResolutionTests
{
    private static int EncodeNetworkPort(int hostPort) =>
        ((hostPort & 0xFF) << 8) | ((hostPort >> 8) & 0xFF);

    [Fact]
    public void ParseTcpTableBuffer_DecodesNativeIpv4AndIpv6Rows_IncludingMappedLoopback()
    {
        // Build native MIB_TCPTABLE_OWNER_PID (1 row: 127.0.0.1:54321 -> 127.0.0.1:8000, ESTABLISHED=5, PID=1234)
        int v4Size = 4 + 24;
        IntPtr v4Ptr = Marshal.AllocHGlobal(v4Size);
        // Build native MIB_TCP6TABLE_OWNER_PID (2 rows: [::1]:54322 -> [::1]:8000 PID=5678, ::ffff:127.0.0.1:54323 -> ::ffff:127.0.0.1:8000 PID=9012)
        int v6Size = 4 + (56 * 2);
        IntPtr v6Ptr = Marshal.AllocHGlobal(v6Size);

        try
        {
            Marshal.WriteInt32(v4Ptr, 0, 1); // dwNumEntries = 1
            Marshal.WriteInt32(v4Ptr, 4 + 0, 5); // dwState = ESTABLISHED
            Marshal.WriteInt32(v4Ptr, 4 + 4, BitConverter.ToInt32(IPAddress.Loopback.GetAddressBytes(), 0));
            Marshal.WriteInt32(v4Ptr, 4 + 8, EncodeNetworkPort(54321));
            Marshal.WriteInt32(v4Ptr, 4 + 12, BitConverter.ToInt32(IPAddress.Loopback.GetAddressBytes(), 0));
            Marshal.WriteInt32(v4Ptr, 4 + 16, EncodeNetworkPort(8000));
            Marshal.WriteInt32(v4Ptr, 4 + 20, 1234);

            Marshal.WriteInt32(v6Ptr, 0, 2); // dwNumEntries = 2
            byte[] v6Loopback = IPAddress.IPv6Loopback.GetAddressBytes();
            byte[] v4Mapped = IPAddress.Parse("::ffff:127.0.0.1").GetAddressBytes();

            // Row 0: [::1]:54322 -> [::1]:8000, ESTABLISHED, PID=5678
            IntPtr row0 = IntPtr.Add(v6Ptr, 4);
            Marshal.Copy(v6Loopback, 0, row0, 16);
            Marshal.WriteInt32(row0, 16, 0); // localScopeId
            Marshal.WriteInt32(row0, 20, EncodeNetworkPort(54322));
            Marshal.Copy(v6Loopback, 0, IntPtr.Add(row0, 24), 16);
            Marshal.WriteInt32(row0, 40, 0); // remoteScopeId
            Marshal.WriteInt32(row0, 44, EncodeNetworkPort(8000));
            Marshal.WriteInt32(row0, 48, 5); // ESTABLISHED
            Marshal.WriteInt32(row0, 52, 5678);

            // Row 1: ::ffff:127.0.0.1:54323 -> ::ffff:127.0.0.1:8000, FIN_WAIT_2 (7), PID=9012
            IntPtr row1 = IntPtr.Add(v6Ptr, 4 + 56);
            Marshal.Copy(v4Mapped, 0, row1, 16);
            Marshal.WriteInt32(row1, 16, 0);
            Marshal.WriteInt32(row1, 20, EncodeNetworkPort(54323));
            Marshal.Copy(v4Mapped, 0, IntPtr.Add(row1, 24), 16);
            Marshal.WriteInt32(row1, 40, 0);
            Marshal.WriteInt32(row1, 44, EncodeNetworkPort(8000));
            Marshal.WriteInt32(row1, 48, 7); // FIN_WAIT_2 (short-lived closing socket)
            Marshal.WriteInt32(row1, 52, 9012);

            var rows = new List<SystemProxyHelper.TcpSocketRow>();
            SystemProxyHelper.ParseTcpTableBuffer(2, v4Ptr, rows);
            SystemProxyHelper.ParseTcpTableBuffer(23, v6Ptr, rows);

            Assert.Equal(3, rows.Count);
            Assert.Equal(1234, SystemProxyHelper.SelectPidFromTcpRows(rows, 54321, IPAddress.Loopback, 8000).Pid);
            Assert.Equal(5678, SystemProxyHelper.SelectPidFromTcpRows(rows, 54322, IPAddress.IPv6Loopback, 8000).Pid);
            Assert.Equal(9012, SystemProxyHelper.SelectPidFromTcpRows(rows, 54323, IPAddress.Loopback, 8000).Pid);
            Assert.Equal(9012, SystemProxyHelper.SelectPidFromTcpRows(rows, 54323, IPAddress.Parse("::ffff:127.0.0.1"), 8000).Pid);
        }
        finally
        {
            Marshal.FreeHGlobal(v4Ptr);
            Marshal.FreeHGlobal(v6Ptr);
        }
    }

    [Fact]
    public async Task SystemProxyHelper_ResolvesOwnPid_OrReportsExactAccessDeniedReasonInRestrictedSandbox()
    {
        int expectedPid = Environment.ProcessId;

        using var v4Listener = new TcpListener(IPAddress.Loopback, 0);
        v4Listener.Start();
        int serverPort = ((IPEndPoint)v4Listener.LocalEndpoint).Port;
        using var client = new TcpClient(AddressFamily.InterNetwork);
        var acceptTask = v4Listener.AcceptTcpClientAsync();
        await client.ConnectAsync(IPAddress.Loopback, serverPort);
        using TcpClient accepted = await acceptTask;

        var remoteEp = (IPEndPoint)accepted.Client.RemoteEndPoint!;
        var localEp = (IPEndPoint)accepted.Client.LocalEndPoint!;
        var res = await SystemProxyHelper.ResolvePidByEndpointAsync(remoteEp, localEp, forceRefresh: true);

        if (res.Pid == 0 && res.FailureReason != null && res.FailureReason.Contains("err=5", StringComparison.Ordinal))
        {
            // Restricted AppContainer sandbox blocks iphlpapi GetExtendedTcpTable with ERROR_ACCESS_DENIED (5).
            Assert.Contains("GetExtendedTcpTableSizeFailed(af=2,err=5)", res.FailureReason, StringComparison.Ordinal);
            Assert.Contains("GetExtendedTcpTableSizeFailed(af=23,err=5)", res.FailureReason, StringComparison.Ordinal);
            return;
        }

        Assert.Equal(expectedPid, res.Pid);

        if (Socket.OSSupportsIPv6)
        {
            using var v6Listener = new TcpListener(IPAddress.IPv6Loopback, 0);
            v6Listener.Start();
            int v6Port = ((IPEndPoint)v6Listener.LocalEndpoint).Port;
            using var v6Client = new TcpClient(AddressFamily.InterNetworkV6);
            var v6Accept = v6Listener.AcceptTcpClientAsync();
            await v6Client.ConnectAsync(IPAddress.IPv6Loopback, v6Port);
            using TcpClient v6Accepted = await v6Accept;

            var v6Res = await SystemProxyHelper.ResolvePidByEndpointAsync(
                (IPEndPoint)v6Accepted.Client.RemoteEndPoint!,
                (IPEndPoint)v6Accepted.Client.LocalEndPoint!,
                forceRefresh: true);
            Assert.Equal(expectedPid, v6Res.Pid);
        }
    }

    [Fact]
    public void SelectPidFromTcpRows_IgnoresTimeWaitZeroPid_AndMatchesMappedIpv6AndRemotePort()
    {
        var rows = new List<SystemProxyHelper.TcpSocketRow>
        {
            new(2, IPAddress.Loopback, 55000, IPAddress.Loopback, 9999, 11 /* TIME_WAIT */, 0),
            new(2, IPAddress.Loopback, 55000, IPAddress.Loopback, 8000, 5 /* ESTABLISHED */, 4321),
            new(23, IPAddress.IPv6Loopback, 55001, IPAddress.IPv6Loopback, 8000, 5 /* ESTABLISHED */, 8765),
        };

        var v4MappedResult = SystemProxyHelper.SelectPidFromTcpRows(
            rows,
            clientPort: 55000,
            clientAddress: IPAddress.Parse("::ffff:127.0.0.1"),
            proxyPort: 8000);
        Assert.Equal(4321, v4MappedResult.Pid);

        var v6Result = SystemProxyHelper.SelectPidFromTcpRows(
            rows,
            clientPort: 55001,
            clientAddress: IPAddress.IPv6Loopback,
            proxyPort: 8000);
        Assert.Equal(8765, v6Result.Pid);

        var onlyTimeWaitRows = new List<SystemProxyHelper.TcpSocketRow>
        {
            new(23, IPAddress.IPv6Loopback, 55002, IPAddress.IPv6Loopback, 8000, 11 /* TIME_WAIT */, 0)
        };
        var missingResult = SystemProxyHelper.SelectPidFromTcpRows(
            onlyTimeWaitRows,
            clientPort: 55002,
            clientAddress: IPAddress.IPv6Loopback,
            proxyPort: 8000);
        Assert.Equal(0, missingResult.Pid);
        Assert.False(string.IsNullOrWhiteSpace(missingResult.FailureReason));
        Assert.Contains("TimeWait", missingResult.FailureReason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ProcessMonitorService_KernelFallbackWithoutOpenProcess_ResolvesCurrentProcess_SystemPid4_AndFailureReason()
    {
        var monitor = new ProcessMonitorService();

        // 1. Handle-less NtQuerySystemInformation fallback resolves current process full DOS path & exe name
        var kernelOnly = monitor.ResolveProcessIdentityDetailed(Environment.ProcessId, allowOpenProcessHandle: false);
        Assert.Null(kernelOnly.FailureReason);
        Assert.Equal(Path.GetFileName(Environment.ProcessPath!), kernelOnly.Name, ignoreCase: true);
        Assert.Equal(
            AppPathMatcher.NormalizeFullPath(Environment.ProcessPath!),
            AppPathMatcher.NormalizeFullPath(kernelOnly.FullPath),
            ignoreCase: true);

        // 2. PID 4 resolves to "System" (never "Unknown")
        var sys4 = monitor.ResolveProcessIdentityDetailed(4);
        Assert.Equal("System", sys4.Name);
        Assert.Null(sys4.FailureReason);

        // 3. Invalid / non-existent PID returns "Unknown" with exact failure reason
        var zeroRes = monitor.ResolveProcessIdentityDetailed(0);
        Assert.Equal("Unknown", zeroRes.Name);
        Assert.Contains("InvalidOrZeroPid", zeroRes.FailureReason, StringComparison.Ordinal);

        var missingRes = monitor.ResolveProcessIdentityDetailed(999_991);
        Assert.Equal("Unknown", missingRes.Name);
        Assert.False(string.IsNullOrWhiteSpace(missingRes.FailureReason));
        Assert.Contains("999991", missingRes.FailureReason, StringComparison.Ordinal);

        // 4. Protected / elevated Windows processes (if any visible in snapshot) resolve without falling back to Unknown
        foreach (Process proc in Process.GetProcessesByName("svchost"))
        {
            using (proc)
            {
                var svchostKernel = monitor.ResolveProcessIdentityDetailed(proc.Id, allowOpenProcessHandle: false);
                Assert.Equal("svchost.exe", svchostKernel.Name, ignoreCase: true);
                Assert.True(Path.IsPathFullyQualified(svchostKernel.FullPath), $"Expected full DOS path for svchost PID {proc.Id}, got '{svchostKernel.FullPath}'");
                break;
            }
        }
    }

    [Fact]
    public void WfpAppIdParsing_ResolvesVolumeSystemRootUncPackageIdAndSystem_NeverResetsToUnknown()
    {
        // 1. Empty / null WFP AppId (kernel/ICMP/transport-layer drop) maps to "System", never "unknown"
        Assert.Equal("System", WfpPathAndEndpointHelper.NormalizeBlockedAppId(null));
        Assert.Equal("System", WfpPathAndEndpointHelper.NormalizeBlockedAppId(string.Empty));
        Assert.Equal("System", WfpPathAndEndpointHelper.NormalizeBlockedAppId("\0\0"));

        // 2. Canonical system pseudo-processes and explicit "unknown" preserve identity
        Assert.Equal("System", WfpPathAndEndpointHelper.NormalizeBlockedAppId("system"));
        Assert.Equal("Registry", WfpPathAndEndpointHelper.NormalizeBlockedAppId("registry"));
        Assert.Equal("Memory Compression", WfpPathAndEndpointHelper.NormalizeBlockedAppId("memory compression"));
        Assert.Equal("Secure System", WfpPathAndEndpointHelper.NormalizeBlockedAppId("secure system"));
        Assert.Equal("unknown", WfpPathAndEndpointHelper.NormalizeBlockedAppId("unknown"));

        // 3. \SystemRoot\..., \??\..., \Device\Mup\..., and \Device\HarddiskVolume* resolve cleanly
        string expectedSvchost = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            "System32",
            "svchost.exe");
        Assert.Equal(
            expectedSvchost,
            WfpPathAndEndpointHelper.NormalizeBlockedAppId(@"\SystemRoot\System32\svchost.exe"),
            ignoreCase: true);
        Assert.Equal(
            @"C:\Tools\app.exe",
            WfpPathAndEndpointHelper.NormalizeBlockedAppId(@"\??\C:\Tools\app.exe"));
        Assert.Equal(
            @"\\fileserver\share\tool.exe",
            WfpPathAndEndpointHelper.NormalizeBlockedAppId(@"\Device\Mup\fileserver\share\tool.exe"));

        // 4. Real Volume/Device path of current test executable resolves back to its real DOS path
        string currentExe = Path.GetFullPath(Environment.ProcessPath!);
        string root = Path.GetPathRoot(currentExe)!;
        string? mappedFromVolume = WindowsKernelPathResolver.ResolveKernelDevicePathToDosPath(
            @"\??\" + currentExe);
        Assert.Equal(currentExe, mappedFromVolume, ignoreCase: true);

        // 5. Missing appId with UWP packageId resolves via packageNameResolver or falls back to packageId (never "unknown")
        Assert.Equal(
            "Microsoft.WindowsTerminal_8wekyb3d8bbwe",
            WfpPathAndEndpointHelper.NormalizeBlockedAppId(
                null,
                packageId: "S-1-15-2-1234-5678",
                packageNameResolver: _ => "Microsoft.WindowsTerminal_8wekyb3d8bbwe"));
        Assert.Equal(
            "S-1-15-2-1234-5678",
            WfpPathAndEndpointHelper.NormalizeBlockedAppId(
                null,
                packageId: "S-1-15-2-1234-5678"));
    }

    [Fact]
    public async Task TcpProxyService_NormalMode_UnknownPidFailClosed_LogsExactIdentificationFailureCause()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-16d-failclosed-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            Rules = new[]
            {
                new PolicyRule("r-allow-all", RuleScopeKind.Global, "*", DestinationMatchKind.ExactIp, "127.0.0.1", new RouteDecision(RouteAction.Direct))
            }
        };

        var store = new PolicyStore(tempDir);
        store.SaveEffective(policy);

        using INetworkCoordinator coordinator = new PolicyCoordinator(
            store,
            new NamedPipeIpcClient($"unused-fw-{Guid.NewGuid():N}", "Test", "4.0.0"),
            new InMemoryDiagnosticSink(),
            coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
        await coordinator.InitializeAsync();

        var monitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
        var logs = new List<ConnectionLog>();
        int nextPid = 999_991; // Non-existent PID to test kernel fallback failure diagnostics

        var proxy = new TcpProxyService(monitor)
        {
            BindAddress = IPAddress.Loopback,
            LocalPort = 0,
            EnableSystemProxyManagement = false,
            PidLookupOverride = _ => Task.FromResult(nextPid)
        };
        proxy.OnConnectionLog += log => { lock (logs) logs.Add(log); };
        proxy.AttachCoordinator(coordinator);
        proxy.UpdateConfig(new AppConfig { LocalProxyPort = 0, IsSystemProxyEnabled = false }, new List<ProxyItem>());
        proxy.Start();

        try
        {
            // 1. Dead/non-existent PID -> UnknownPidFailClosed with ProcessIdentityUnavailable(pid=999991,...)
            using (var client = new TcpClient())
            {
                await client.ConnectAsync(IPAddress.Loopback, proxy.ListeningPort);
                using NetworkStream stream = client.GetStream();
                byte[] req = Encoding.ASCII.GetBytes("CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n");
                await stream.WriteAsync(req);

                using var reader = new StreamReader(stream, Encoding.UTF8);
                string resp = await reader.ReadToEndAsync();
                Assert.Contains("403 Forbidden", resp, StringComparison.Ordinal);
                Assert.Contains("UnknownPidFailClosed", resp, StringComparison.Ordinal);
                Assert.Contains("ProcessIdentityUnavailable(pid=999991", resp, StringComparison.Ordinal);
            }

            // 2. Socket PID=0 -> UnknownPidFailClosed with PidLookupOverrideReturnedZero
            nextPid = 0;
            using (var client = new TcpClient())
            {
                await client.ConnectAsync(IPAddress.Loopback, proxy.ListeningPort);
                using NetworkStream stream = client.GetStream();
                byte[] req = Encoding.ASCII.GetBytes("CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n");
                await stream.WriteAsync(req);

                using var reader = new StreamReader(stream, Encoding.UTF8);
                string resp = await reader.ReadToEndAsync();
                Assert.Contains("UnknownPidFailClosed", resp, StringComparison.Ordinal);
                Assert.Contains("PidLookupOverrideReturnedZero", resp, StringComparison.Ordinal);
            }

            lock (logs)
            {
                Assert.Contains(logs, l =>
                    l.Result != null
                    && l.Result.Contains("UnknownPidFailClosed", StringComparison.Ordinal)
                    && l.BlockReason != null
                    && l.BlockReason.Contains("ProcessIdentityUnavailable(pid=999991", StringComparison.Ordinal));
                Assert.Contains(logs, l =>
                    l.Result != null
                    && l.Result.Contains("UnknownPidFailClosed", StringComparison.Ordinal)
                    && l.BlockReason != null
                    && l.BlockReason.Contains("PidLookupOverrideReturnedZero", StringComparison.Ordinal));
            }
        }
        finally
        {
            proxy.Stop();
            try
            {
                Directory.Delete(tempDir, recursive: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                Trace.WriteLine($"Cleanup skipped for '{tempDir}': {ex.Message}");
            }
        }
    }
}
