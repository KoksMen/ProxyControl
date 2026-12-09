using System.Net;
using System.Net.Sockets;
using System.Text;
using ProxyControl.Contracts;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Services;
using Xunit;

namespace ProxyControl.Tests;

public sealed class DnsProxySecurityAndLifecycleTests
{
    [Theory]
    [InlineData(FirewallProtectionMode.Normal)]
    [InlineData(FirewallProtectionMode.BlockAll)]
    public async Task MalformedDnsPackets_InDefaultDenyModes_NeverForwardDirect_AndFailClosed(FirewallProtectionMode mode)
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-dns-malformed-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        using var mockUpstream = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int upstreamPort = ((IPEndPoint)mockUpstream.Client.LocalEndPoint!).Port;
        int upstreamQueries = 0;
        using var cts = new CancellationTokenSource();

        Task upstreamTask = Task.Run(async () =>
        {
            while (!cts.Token.IsCancellationRequested)
            {
                try
                {
                    UdpReceiveResult req = await mockUpstream.ReceiveAsync(cts.Token);
                    Interlocked.Increment(ref upstreamQueries);
                    byte[] resp = BuildSimpleAResponse(req.Buffer, new byte[] { 93, 184, 216, 34 }, ttlSeconds: 60);
                    await mockUpstream.SendAsync(resp, resp.Length, req.RemoteEndPoint);
                }
                catch
                {
                    break;
                }
            }
        });

        using INetworkCoordinator coord = await CreateCoordinatorAsync(tempDir, mode);
        var monitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
        var dns = new DnsProxyService(monitor)
        {
            LocalDnsPort = 0,
            UpstreamDnsPort = upstreamPort,
            EnableSystemDnsConfiguration = false
        };
        dns.AttachCoordinator(coord);
        dns.UpdateConfig(new AppConfig
        {
            DnsHost = "127.0.0.1",
            DnsFallbackHost = "127.0.0.1",
            EnableDoh = false,
            DisableIpv6Dns = false,
            CurrentMode = RuleMode.BlackList
        }, new List<ProxyItem>());
        dns.Start();

        try
        {
            using var client = new UdpClient();
            var ep = new IPEndPoint(IPAddress.Loopback, dns.ListeningPort);

            // 1. Short/truncated packet (< 12 bytes) -> dropped fail-closed, upstream NOT contacted
            byte[] tooShort = new byte[] { 0x11, 0x22, 0x01, 0x00 };
            await client.SendAsync(tooShort, tooShort.Length, ep);

            // 2. 12-byte header with QDCOUNT=0 -> SERVFAIL (RCODE=2), upstream NOT contacted
            byte[] zeroQdCount = new byte[]
            {
                0x22, 0x33, 0x01, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
            };
            await client.SendAsync(zeroQdCount, zeroQdCount.Length, ep);
            UdpReceiveResult zeroQdResp = await client.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(3));
            Assert.Equal(0x22, zeroQdResp.Buffer[0]);
            Assert.Equal(0x33, zeroQdResp.Buffer[1]);
            Assert.Equal(2, zeroQdResp.Buffer[3] & 0x0F); // SERVFAIL

            // 3. Truncated label claiming 5 bytes with only 4 trailing bytes (previously fooled TryParseQuestion!)
            byte[] truncatedLabelWithTrailing = new byte[]
            {
                0x44, 0x55, 0x01, 0x00,
                0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x03, (byte)'a', (byte)'b', (byte)'c',
                0x05, (byte)'x', (byte)'y', (byte)'z', (byte)'w'
            };
            await client.SendAsync(truncatedLabelWithTrailing, truncatedLabelWithTrailing.Length, ep);
            UdpReceiveResult truncResp = await client.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(3));
            Assert.Equal(0x44, truncResp.Buffer[0]);
            Assert.Equal(0x55, truncResp.Buffer[1]);
            Assert.Equal(2, truncResp.Buffer[3] & 0x0F); // SERVFAIL

            // 4. Compression pointer loop (0xC0 0x0C) with 4 trailing bytes
            byte[] pointerLoop = new byte[]
            {
                0x66, 0x77, 0x01, 0x00,
                0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x03, (byte)'a', (byte)'b', (byte)'c',
                0xC0, 0x0C,
                0x00, 0x01, 0x00, 0x01
            };
            await client.SendAsync(pointerLoop, pointerLoop.Length, ep);
            UdpReceiveResult loopResp = await client.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(3));
            Assert.Equal(0x66, loopResp.Buffer[0]);
            Assert.Equal(0x77, loopResp.Buffer[1]);
            Assert.Equal(2, loopResp.Buffer[3] & 0x0F); // SERVFAIL

            // 5. Invalid label type bits (0x41) -> SERVFAIL, upstream NOT contacted
            byte[] invalidLabelBits = new byte[]
            {
                0x77, 0x88, 0x01, 0x00,
                0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x41, (byte)'a', 0x00,
                0x00, 0x01, 0x00, 0x01
            };
            await client.SendAsync(invalidLabelBits, invalidLabelBits.Length, ep);
            UdpReceiveResult invalidBitsResp = await client.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(3));
            Assert.Equal(0x77, invalidBitsResp.Buffer[0]);
            Assert.Equal(0x88, invalidBitsResp.Buffer[1]);
            Assert.Equal(2, invalidBitsResp.Buffer[3] & 0x0F); // SERVFAIL

            // 6. Packet with QR=1 (response flag disguised as query) -> SERVFAIL, upstream NOT contacted
            byte[] responseDisguisedAsQuery = BuildDnsQuery(0x99AA, "spoofed-qr.example", qtype: 1);
            responseDisguisedAsQuery[2] |= 0x80;
            await client.SendAsync(responseDisguisedAsQuery, responseDisguisedAsQuery.Length, ep);
            UdpReceiveResult qrResp = await client.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(3));
            Assert.Equal(0x99, qrResp.Buffer[0]);
            Assert.Equal(0xAA, qrResp.Buffer[1]);
            Assert.Equal(2, qrResp.Buffer[3] & 0x0F); // SERVFAIL

            await Task.Delay(150);
            Assert.Equal(0, Volatile.Read(ref upstreamQueries));
        }
        finally
        {
            dns.Stop();
            cts.Cancel();
            mockUpstream.Close();
            try { await upstreamTask; } catch { }
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Theory]
    [InlineData(FirewallProtectionMode.AllowOutgoing)]
    [InlineData(FirewallProtectionMode.Disabled)]
    public async Task LegitimateDnsQuery_InAllowOutgoingOrDisabled_StillResolvesWithoutRegression(FirewallProtectionMode mode)
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-dns-allow-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        using var mockUpstream = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int upstreamPort = ((IPEndPoint)mockUpstream.Client.LocalEndPoint!).Port;
        int upstreamQueries = 0;
        using var cts = new CancellationTokenSource();

        Task upstreamTask = Task.Run(async () =>
        {
            while (!cts.Token.IsCancellationRequested)
            {
                try
                {
                    UdpReceiveResult req = await mockUpstream.ReceiveAsync(cts.Token);
                    Interlocked.Increment(ref upstreamQueries);
                    byte[] resp = BuildSimpleAResponse(req.Buffer, new byte[] { 93, 184, 216, 34 }, ttlSeconds: 60);
                    await mockUpstream.SendAsync(resp, resp.Length, req.RemoteEndPoint);
                }
                catch
                {
                    break;
                }
            }
        });

        using INetworkCoordinator coord = await CreateCoordinatorAsync(tempDir, mode);
        var monitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
        var dns = new DnsProxyService(monitor)
        {
            LocalDnsPort = 0,
            UpstreamDnsPort = upstreamPort,
            EnableSystemDnsConfiguration = false
        };
        dns.AttachCoordinator(coord);
        dns.UpdateConfig(new AppConfig
        {
            DnsHost = "127.0.0.1",
            DnsFallbackHost = "127.0.0.1",
            EnableDoh = false,
            DisableIpv6Dns = false,
            CurrentMode = RuleMode.BlackList
        }, new List<ProxyItem>());
        dns.Start();

        try
        {
            using var client = new UdpClient();
            var ep = new IPEndPoint(IPAddress.Loopback, dns.ListeningPort);
            byte[] query = BuildDnsQuery(0x8899, "legit.example", qtype: 1);
            await client.SendAsync(query, query.Length, ep);

            UdpReceiveResult resp = await client.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(3));
            Assert.Equal(0x88, resp.Buffer[0]);
            Assert.Equal(0x99, resp.Buffer[1]);
            Assert.Equal(0, resp.Buffer[3] & 0x0F); // NOERROR
            Assert.Equal(1, (resp.Buffer[6] << 8) | resp.Buffer[7]); // ANCOUNT=1
            Assert.Equal(1, Volatile.Read(ref upstreamQueries));
        }
        finally
        {
            dns.Stop();
            cts.Cancel();
            mockUpstream.Close();
            try { await upstreamTask; } catch { }
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task ConcurrentQueriesAndStop_DoesNotThrowObjectDisposedExceptionOnCancellationToken()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-dns-stop-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        // Slow mock upstream UDP DNS server so queries remain in-flight during Stop()
        using var mockUpstream = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int upstreamPort = ((IPEndPoint)mockUpstream.Client.LocalEndPoint!).Port;
        using var upstreamCts = new CancellationTokenSource();

        Task upstreamTask = Task.Run(async () =>
        {
            while (!upstreamCts.Token.IsCancellationRequested)
            {
                try
                {
                    UdpReceiveResult req = await mockUpstream.ReceiveAsync(upstreamCts.Token);
                    _ = Task.Run(async () =>
                    {
                        try
                        {
                            await Task.Delay(120, upstreamCts.Token);
                            byte[] resp = BuildSimpleAResponse(req.Buffer, new byte[] { 93, 184, 216, 34 }, ttlSeconds: 60);
                            await mockUpstream.SendAsync(resp, resp.Length, req.RemoteEndPoint);
                        }
                        catch { }
                    }, upstreamCts.Token);
                }
                catch
                {
                    break;
                }
            }
        });

        // Mock TCP endpoint that accepts and immediately resets/closes (fast failure for primary DoH)
        // plus a second endpoint that accepts and holds open so fallback/direct races with Stop()
        using var fastRejectListener = new TcpListener(IPAddress.Loopback, 0);
        fastRejectListener.Start();
        int fastRejectPort = ((IPEndPoint)fastRejectListener.LocalEndpoint).Port;
        Task fastRejectTask = Task.Run(async () =>
        {
            while (!upstreamCts.Token.IsCancellationRequested)
            {
                try
                {
                    using TcpClient c = await fastRejectListener.AcceptTcpClientAsync(upstreamCts.Token);
                    c.Close();
                }
                catch { break; }
            }
        });

        using INetworkCoordinator coord = await CreateCoordinatorAsync(tempDir, FirewallProtectionMode.Normal);
        var monitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
        var dns = new DnsProxyService(monitor)
        {
            LocalDnsPort = 0,
            UpstreamDnsPort = upstreamPort,
            EnableSystemDnsConfiguration = false
        };
        dns.AttachCoordinator(coord);
        dns.UpdateConfig(new AppConfig
        {
            DnsHost = "127.0.0.1",
            DnsFallbackHost = "127.0.0.2",
            PreferPrimaryDns = true,
            EnableDoh = true,
            AutoDetectDohEndpoint = false,
            DohEndpoint = $"https://127.0.0.1:{fastRejectPort}/dns-query",
            EnableDohFallback = true,
            AutoDetectDohFallbackEndpoint = false,
            DohFallbackEndpoint = $"https://127.0.0.1:{fastRejectPort}/dns-fallback",
            DisableIpv6Dns = false,
            CurrentMode = RuleMode.BlackList
        }, new List<ProxyItem>());

        var observedCtsDisposed = new System.Collections.Concurrent.ConcurrentBag<string>();
        EventHandler<System.Runtime.ExceptionServices.FirstChanceExceptionEventArgs> handler = (_, args) =>
        {
            if (args.Exception is ObjectDisposedException ode)
            {
                if (string.Equals(ode.ObjectName, "System.Net.Sockets.SafeSocketHandle", StringComparison.Ordinal) ||
                    string.Equals(ode.ObjectName, "System.Net.Sockets.Socket", StringComparison.Ordinal))
                {
                    return;
                }

                string stack = Environment.StackTrace;
                if (stack.Contains("DnsProxyService", StringComparison.Ordinal))
                {
                    observedCtsDisposed.Add($"{ode.GetType().Name}({ode.ObjectName}): {ode.Message}");
                }
            }
        };

        AppDomain.CurrentDomain.FirstChanceException += handler;
        try
        {
            for (int iteration = 0; iteration < 30; iteration++)
            {
                dns.Start();
                int port = dns.ListeningPort;
                var ep = new IPEndPoint(IPAddress.Loopback, port);

                using var client = new UdpClient();
                var sendTask = Task.Run(async () =>
                {
                    for (int i = 0; i < 16; i++)
                    {
                        byte[] query = BuildDnsQuery((ushort)(0x1000 + i), $"race-{iteration}-{i}.example", qtype: 1);
                        await client.SendAsync(query, query.Length, ep);
                    }
                });

                if (iteration % 3 == 1) await Task.Delay(1);
                else if (iteration % 3 == 2) await Task.Delay(3);

                // Call Stop() concurrently with the active query burst and in-flight DoH/Direct handlers
                Task stop1 = Task.Run(() => dns.Stop());
                Task stop2 = Task.Run(() => dns.Stop());
                await Task.WhenAll(sendTask, stop1, stop2);
            }

            // Allow any lingering async continuations to complete
            await Task.Delay(250);
            Assert.Empty(observedCtsDisposed);
            Assert.DoesNotContain(AppLoggerService.Instance.LogEntries, e =>
                string.Equals(e.Source, "DNS", StringComparison.Ordinal) &&
                e.Message.Contains("ObjectDisposed", StringComparison.OrdinalIgnoreCase));

            // Verify service can be restarted cleanly after concurrent stop cycles and resolve legitimate traffic
            dns.UpdateConfig(new AppConfig
            {
                DnsHost = "127.0.0.1",
                DnsFallbackHost = "127.0.0.1",
                PreferPrimaryDns = true,
                EnableDoh = false,
                DisableIpv6Dns = false,
                CurrentMode = RuleMode.BlackList
            }, new List<ProxyItem>());
            dns.Start();
            using var verifyClient = new UdpClient();
            byte[] verifyQuery = BuildDnsQuery(0xABCD, "after-restart.example", qtype: 1);
            await verifyClient.SendAsync(verifyQuery, verifyQuery.Length, new IPEndPoint(IPAddress.Loopback, dns.ListeningPort));
            UdpReceiveResult verifyResp = await verifyClient.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(3));
            Assert.Equal(0, verifyResp.Buffer[3] & 0x0F); // NOERROR
            Assert.Equal(1, (verifyResp.Buffer[6] << 8) | verifyResp.Buffer[7]); // ANCOUNT=1
        }
        finally
        {
            AppDomain.CurrentDomain.FirstChanceException -= handler;
            dns.Stop();
            upstreamCts.Cancel();
            fastRejectListener.Stop();
            mockUpstream.Close();
            try { await Task.WhenAll(upstreamTask, fastRejectTask); } catch { }
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    private static async Task<INetworkCoordinator> CreateCoordinatorAsync(string dir, FirewallProtectionMode mode)
    {
        var store = new PolicyStore(dir);
        store.SaveEffective(PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = mode
        });

        var coord = new PolicyCoordinator(
            store,
            new NamedPipeIpcClient($"unused-dns-{Guid.NewGuid():N}", "Test", "4.0.0"),
            new InMemoryDiagnosticSink(),
            coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
        await coord.InitializeAsync();
        return coord;
    }

    private static byte[] BuildDnsQuery(ushort txId, string domain, ushort qtype)
    {
        using var ms = new MemoryStream();
        ms.WriteByte((byte)(txId >> 8));
        ms.WriteByte((byte)(txId & 0xFF));
        ms.Write(new byte[] { 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 });
        foreach (string label in domain.Split('.'))
        {
            byte[] b = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)b.Length);
            ms.Write(b);
        }
        ms.WriteByte(0x00);
        ms.WriteByte((byte)(qtype >> 8));
        ms.WriteByte((byte)(qtype & 0xFF));
        ms.Write(new byte[] { 0x00, 0x01 }); // IN
        return ms.ToArray();
    }

    private static byte[] BuildSimpleAResponse(byte[] query, byte[] ipv4, uint ttlSeconds)
    {
        using var ms = new MemoryStream();
        if (query.Length >= 2)
        {
            ms.Write(query, 0, 2);
        }
        else
        {
            ms.Write(new byte[] { 0x00, 0x00 });
        }
        ms.Write(new byte[] { 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00 });
        if (query.Length > 12)
        {
            ms.Write(query, 12, query.Length - 12);
        }
        else
        {
            ms.Write(new byte[] { 0x00, 0x00, 0x01, 0x00, 0x01 });
        }
        ms.Write(new byte[] { 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01 });
        ms.WriteByte((byte)(ttlSeconds >> 24));
        ms.WriteByte((byte)(ttlSeconds >> 16));
        ms.WriteByte((byte)(ttlSeconds >> 8));
        ms.WriteByte((byte)(ttlSeconds & 0xFF));
        ms.Write(new byte[] { 0x00, 0x04 });
        ms.Write(ipv4, 0, 4);
        return ms.ToArray();
    }
}
