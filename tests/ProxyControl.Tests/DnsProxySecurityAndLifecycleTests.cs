using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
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
        await using var harness = await DnsTestHarness.CreateAsync(mode);

        using var client = new UdpClient();
        var ep = new IPEndPoint(IPAddress.Loopback, harness.Dns.ListeningPort);

        // 1. Short/truncated packet (< 12 bytes) -> dropped fail-closed, upstream NOT contacted
        byte[] tooShort = new byte[] { 0x11, 0x22, 0x01, 0x00 };
        await client.SendAsync(tooShort, tooShort.Length, ep);

        // 2. 12-byte header with QDCOUNT=0 -> SERVFAIL (RCODE=2)
        byte[] zeroQdCount = new byte[]
        {
            0x22, 0x33, 0x01, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        };
        await AssertMalformedReturnsServFailAsync(client, ep, zeroQdCount, 0x22, 0x33);

        // 3. Truncated label claiming 5 bytes with only 4 trailing bytes
        byte[] truncatedLabelWithTrailing = new byte[]
        {
            0x44, 0x55, 0x01, 0x00,
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x03, (byte)'a', (byte)'b', (byte)'c',
            0x05, (byte)'x', (byte)'y', (byte)'z', (byte)'w'
        };
        await AssertMalformedReturnsServFailAsync(client, ep, truncatedLabelWithTrailing, 0x44, 0x55);

        // 4. Compression pointer loop (0xC0 0x0C) with 4 trailing bytes
        byte[] pointerLoop = new byte[]
        {
            0x66, 0x77, 0x01, 0x00,
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x03, (byte)'a', (byte)'b', (byte)'c',
            0xC0, 0x0C,
            0x00, 0x01, 0x00, 0x01
        };
        await AssertMalformedReturnsServFailAsync(client, ep, pointerLoop, 0x66, 0x77);

        // 5. Invalid label type bits (0x41) -> SERVFAIL
        byte[] invalidLabelBits = new byte[]
        {
            0x77, 0x88, 0x01, 0x00,
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x41, (byte)'a', 0x00,
            0x00, 0x01, 0x00, 0x01
        };
        await AssertMalformedReturnsServFailAsync(client, ep, invalidLabelBits, 0x77, 0x88);

        // 6. Packet with QR=1 (response flag disguised as query) -> SERVFAIL
        byte[] responseDisguisedAsQuery = BuildDnsQuery(0x99AA, "spoofed-qr.example", qtype: 1);
        responseDisguisedAsQuery[2] |= 0x80;
        await AssertMalformedReturnsServFailAsync(client, ep, responseDisguisedAsQuery, 0x99, 0xAA);

        await Task.Delay(150);
        Assert.Equal(0, harness.UpstreamQueryCount);
    }

    [Fact]
    public async Task ChainedCompressionPointerQuery_InNormalMode_ResolvesLegitimately()
    {
        await using var harness = await DnsTestHarness.CreateAsync(FirewallProtectionMode.Normal);

        // Build a query with QDCOUNT=2 where QNAME2 uses chained compression pointers:
        // Offset 12: sub.example.com (label "sub" at 12, "example" at 16, "com" at 24, 0x00 at 28)
        // Offset 33: pointer to 16 (example.com)
        // Offset 35: pointer to 33 -> chains 35 -> 33 -> 16 -> "example.com"
        // Actually send a single query at offset 12 that jumps to trailing labels inside the packet:
        // Header (12): TXID=0xBEEF, QDCOUNT=1
        // Offset 12: pointer -> 18 (0xC0, 0x12) + QTYPE(1) + QCLASS(1) -> end at 18
        // Offset 18: pointer -> 20 (0xC0, 0x14)
        // Offset 20: 0x03 'f' 'o' 'o' 0x03 'c' 'o' 'm' 0x00
        byte[] chainedQuery = new byte[]
        {
            0xBE, 0xEF, 0x01, 0x00,
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xC0, 0x12,
            0x00, 0x01, 0x00, 0x01,
            0xC0, 0x14,
            0x03, (byte)'f', (byte)'o', (byte)'o',
            0x03, (byte)'c', (byte)'o', (byte)'m',
            0x00
        };

        using var client = new UdpClient();
        await client.SendAsync(chainedQuery, chainedQuery.Length, new IPEndPoint(IPAddress.Loopback, harness.Dns.ListeningPort));
        UdpReceiveResult resp = await client.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Equal(0xBE, resp.Buffer[0]);
        Assert.Equal(0xEF, resp.Buffer[1]);
        Assert.Equal(0, resp.Buffer[3] & 0x0F); // NOERROR
        Assert.Equal(1, harness.UpstreamQueryCount);
    }

    [Theory]
    [InlineData(FirewallProtectionMode.AllowOutgoing)]
    [InlineData(FirewallProtectionMode.Disabled)]
    public async Task LegitimateDnsQuery_InAllowOutgoingOrDisabled_StillResolvesWithoutRegression(FirewallProtectionMode mode)
    {
        await using var harness = await DnsTestHarness.CreateAsync(mode);

        using var client = new UdpClient();
        var ep = new IPEndPoint(IPAddress.Loopback, harness.Dns.ListeningPort);
        byte[] query = BuildDnsQuery(0x8899, "legit.example", qtype: 1);
        await client.SendAsync(query, query.Length, ep);

        UdpReceiveResult resp = await client.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Equal(0x88, resp.Buffer[0]);
        Assert.Equal(0x99, resp.Buffer[1]);
        Assert.Equal(0, resp.Buffer[3] & 0x0F); // NOERROR
        Assert.Equal(1, (resp.Buffer[6] << 8) | resp.Buffer[7]); // ANCOUNT=1
        Assert.Equal(1, harness.UpstreamQueryCount);
    }

    [Fact]
    public async Task ConcurrentQueriesAndStop_DoesNotThrowObjectDisposedExceptionOnCancellationToken()
    {
        await using var harness = await DnsTestHarness.CreateAsync(
            FirewallProtectionMode.Normal,
            upstreamResponseDelayMs: 120,
            autoStart: false);

        using var fastRejectListener = new TcpListener(IPAddress.Loopback, 0);
        fastRejectListener.Start();
        int fastRejectPort = ((IPEndPoint)fastRejectListener.LocalEndpoint).Port;
        using var acceptCts = new CancellationTokenSource();

        Task fastRejectTask = Task.Run(async () =>
        {
            while (!acceptCts.Token.IsCancellationRequested)
            {
                try
                {
                    using TcpClient c = await fastRejectListener.AcceptTcpClientAsync(acceptCts.Token);
                    c.Close();
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (SocketException) when (acceptCts.Token.IsCancellationRequested)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
            }
        });

        harness.Dns.UpdateConfig(new AppConfig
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

        var observedCtsDisposed = new ConcurrentBag<string>();
        EventHandler<FirstChanceExceptionEventArgs> handler = (_, args) =>
        {
            if (args.Exception is ObjectDisposedException ode)
            {
                if (string.Equals(ode.ObjectName, "System.Net.Sockets.SafeSocketHandle", StringComparison.Ordinal) ||
                    string.Equals(ode.ObjectName, "System.Net.Sockets.Socket", StringComparison.Ordinal) ||
                    (string.IsNullOrEmpty(ode.ObjectName) &&
                     ode.Message.StartsWith("System.Net.Sockets.", StringComparison.Ordinal)))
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
                harness.Dns.Start();
                var ep = new IPEndPoint(IPAddress.Loopback, harness.Dns.ListeningPort);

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

                Task stop1 = Task.Run(() => harness.Dns.Stop());
                Task stop2 = Task.Run(() => harness.Dns.Stop());
                await Task.WhenAll(sendTask, stop1, stop2);
            }

            await Task.Delay(250);
            Assert.Empty(observedCtsDisposed);
            Assert.DoesNotContain(AppLoggerService.Instance.GetLogEntriesSnapshot(), e =>
                string.Equals(e.Source, "DNS", StringComparison.Ordinal) &&
                e.Message.Contains("ObjectDisposed", StringComparison.OrdinalIgnoreCase));

            harness.Dns.UpdateConfig(new AppConfig
            {
                DnsHost = "127.0.0.1",
                DnsFallbackHost = "127.0.0.1",
                PreferPrimaryDns = true,
                EnableDoh = false,
                DisableIpv6Dns = false,
                CurrentMode = RuleMode.BlackList
            }, new List<ProxyItem>());
            harness.Dns.Start();
            using var verifyClient = new UdpClient();
            byte[] verifyQuery = BuildDnsQuery(0xABCD, "after-restart.example", qtype: 1);
            await verifyClient.SendAsync(verifyQuery, verifyQuery.Length, new IPEndPoint(IPAddress.Loopback, harness.Dns.ListeningPort));
            UdpReceiveResult verifyResp = await verifyClient.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(3));
            Assert.Equal(0, verifyResp.Buffer[3] & 0x0F); // NOERROR
            Assert.Equal(1, (verifyResp.Buffer[6] << 8) | verifyResp.Buffer[7]); // ANCOUNT=1
        }
        finally
        {
            AppDomain.CurrentDomain.FirstChanceException -= handler;
            acceptCts.Cancel();
            fastRejectListener.Stop();
            try
            {
                await fastRejectTask;
            }
            catch (OperationCanceledException)
            {
                // Expected on shutdown
            }
        }
    }

    private static async Task AssertMalformedReturnsServFailAsync(
        UdpClient client,
        IPEndPoint endpoint,
        byte[] packet,
        byte expectedTxIdHi,
        byte expectedTxIdLo)
    {
        await client.SendAsync(packet, packet.Length, endpoint);
        UdpReceiveResult resp = await client.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Equal(expectedTxIdHi, resp.Buffer[0]);
        Assert.Equal(expectedTxIdLo, resp.Buffer[1]);
        Assert.Equal(2, resp.Buffer[3] & 0x0F); // SERVFAIL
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

    private sealed class DnsTestHarness : IAsyncDisposable
    {
        private readonly string _tempDir;
        private readonly UdpClient _mockUpstream;
        private readonly CancellationTokenSource _cts;
        private readonly Task _upstreamTask;
        private readonly INetworkCoordinator _coordinator;
        private int _upstreamQueryCount;

        public DnsProxyService Dns { get; }
        public int UpstreamQueryCount => Volatile.Read(ref _upstreamQueryCount);

        public static async Task<DnsTestHarness> CreateAsync(
            FirewallProtectionMode mode,
            int upstreamResponseDelayMs = 0,
            bool autoStart = true)
        {
            string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-dns-test-{Guid.NewGuid():N}");
            Directory.CreateDirectory(tempDir);

            var mockUpstream = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            int upstreamPort = ((IPEndPoint)mockUpstream.Client.LocalEndPoint!).Port;

            var store = new PolicyStore(tempDir);
            store.SaveEffective(PolicyDocument.CreateEmpty() with
            {
                Generation = 1,
                ProtectionMode = mode
            });

            var coordinator = new PolicyCoordinator(
                store,
                new NamedPipeIpcClient($"unused-dns-{Guid.NewGuid():N}", "Test", "4.0.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
            await coordinator.InitializeAsync();

            var monitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
            var dns = new DnsProxyService(monitor)
            {
                LocalDnsPort = 0,
                UpstreamDnsPort = upstreamPort,
                EnableSystemDnsConfiguration = false
            };
            dns.AttachCoordinator(coordinator);
            dns.UpdateConfig(new AppConfig
            {
                DnsHost = "127.0.0.1",
                DnsFallbackHost = "127.0.0.1",
                EnableDoh = false,
                DisableIpv6Dns = false,
                CurrentMode = RuleMode.BlackList
            }, new List<ProxyItem>());

            DnsTestHarness? holder = null;
            var cts = new CancellationTokenSource();
            Task upstreamTask = Task.Run(async () =>
            {
                while (!cts.Token.IsCancellationRequested)
                {
                    try
                    {
                        UdpReceiveResult req = await mockUpstream.ReceiveAsync(cts.Token);
                        if (holder != null) Interlocked.Increment(ref holder._upstreamQueryCount);

                        if (upstreamResponseDelayMs > 0)
                        {
                            _ = RespondAfterDelayAsync(mockUpstream, req, upstreamResponseDelayMs, cts.Token);
                        }
                        else
                        {
                            byte[] resp = BuildSimpleAResponse(req.Buffer, new byte[] { 93, 184, 216, 34 }, ttlSeconds: 60);
                            await mockUpstream.SendAsync(resp, resp.Length, req.RemoteEndPoint);
                        }
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                    catch (ObjectDisposedException)
                    {
                        break;
                    }
                    catch (SocketException) when (cts.Token.IsCancellationRequested)
                    {
                        break;
                    }
                }
            });

            holder = new DnsTestHarness(tempDir, mockUpstream, cts, upstreamTask, coordinator, dns);

            if (autoStart)
            {
                dns.Start();
            }

            return holder;
        }

        private DnsTestHarness(
            string tempDir,
            UdpClient mockUpstream,
            CancellationTokenSource cts,
            Task upstreamTask,
            INetworkCoordinator coordinator,
            DnsProxyService dns)
        {
            _tempDir = tempDir;
            _mockUpstream = mockUpstream;
            _cts = cts;
            _upstreamTask = upstreamTask;
            _coordinator = coordinator;
            Dns = dns;
        }

        private static async Task RespondAfterDelayAsync(
            UdpClient upstream,
            UdpReceiveResult req,
            int delayMs,
            CancellationToken token)
        {
            try
            {
                await Task.Delay(delayMs, token);
                byte[] resp = BuildSimpleAResponse(req.Buffer, new byte[] { 93, 184, 216, 34 }, ttlSeconds: 60);
                await upstream.SendAsync(resp, resp.Length, req.RemoteEndPoint);
            }
            catch (OperationCanceledException)
            {
                // Expected when test harness tears down
            }
            catch (ObjectDisposedException)
            {
                // Upstream closed during teardown
            }
            catch (SocketException ex)
            {
                AppLoggerService.Instance.Debug("DNS", $"Test upstream delayed reply socket closed: {ex.Message}");
            }
        }

        public async ValueTask DisposeAsync()
        {
            Dns.Stop();
            _cts.Cancel();
            _mockUpstream.Close();
            try
            {
                await _upstreamTask;
            }
            catch (OperationCanceledException)
            {
                // Expected on teardown
            }
            _cts.Dispose();
            _coordinator.Dispose();
            try
            {
                Directory.Delete(_tempDir, recursive: true);
            }
            catch (IOException ex)
            {
                AppLoggerService.Instance.Debug("DNS", $"Test temp cleanup deferred: {ex.Message}");
            }
            catch (UnauthorizedAccessException ex)
            {
                AppLoggerService.Instance.Debug("DNS", $"Test temp cleanup deferred: {ex.Message}");
            }
        }
    }
}
