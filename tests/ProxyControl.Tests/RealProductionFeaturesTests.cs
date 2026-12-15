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

public sealed class RealProductionFeaturesTests
{
    [Fact]
    public async Task TcpProxyService_Forwards_Real_Traffic_Through_Upstream_HttpConnect_Proxy()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-up-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        // 1. Target HTTP backend
        using var backend = new TcpListener(IPAddress.Loopback, 0);
        backend.Start();
        int backendPort = ((IPEndPoint)backend.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource();

        Task backendTask = Task.Run(async () =>
        {
            try
            {
                using TcpClient c = await backend.AcceptTcpClientAsync(cts.Token);
                using NetworkStream s = c.GetStream();
                byte[] buf = new byte[1024];
                _ = await s.ReadAsync(buf, cts.Token);
                byte[] body = Encoding.UTF8.GetBytes("PROXIED_THROUGH_UPSTREAM_OK");
                byte[] resp = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n");
                await s.WriteAsync(resp, cts.Token);
                await s.WriteAsync(body, cts.Token);
            }
            catch { }
        });

        // 2. Real upstream HTTP CONNECT proxy (a second v3.5.0 TcpProxyService in Direct mode)
        string upDir = Path.Combine(tempDir, "upstream");
        var upstreamStore = new PolicyStore(upDir);
        upstreamStore.SaveEffective(PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.AllowOutgoing,
            GlobalDefaultRoute = new RouteDecision(RouteAction.Direct)
        });
        using INetworkCoordinator upstreamCoord = new PolicyCoordinator(
            upstreamStore,
            new NamedPipeIpcClient($"unused-up-{Guid.NewGuid():N}", "Test", "4.0.0"),
            new InMemoryDiagnosticSink(),
            coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
        await upstreamCoord.InitializeAsync();

        var upMonitor = new TrafficMonitorService(Path.Combine(upDir, "traffic"));
        var upstreamProxy = new TcpProxyService(upMonitor)
        {
            BindAddress = IPAddress.Loopback,
            LocalPort = 0,
            EnableSystemProxyManagement = false
        };
        upstreamProxy.AttachCoordinator(upstreamCoord);
        upstreamProxy.Start();

        // 3. Front v3.5.0 TcpProxyService routing browser.exe -> Proxy(upstream)
        string frontDir = Path.Combine(tempDir, "front");
        var upstreamProfile = new ProxyProfile("up-http", "UpstreamHTTP", ProfileProtocol.Http, "127.0.0.1", upstreamProxy.ListeningPort);
        var frontStore = new PolicyStore(frontDir);
        frontStore.SaveEffective(PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            Profiles = new[] { upstreamProfile },
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-browser", RuleScopeKind.App, "browser.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            Apps = new[] { new AppPolicyEntry("browser.exe", "Browser", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "up-http")) }
        });
        using INetworkCoordinator frontCoord = new PolicyCoordinator(
            frontStore,
            new NamedPipeIpcClient($"unused-front-{Guid.NewGuid():N}", "Test", "4.0.0"),
            new InMemoryDiagnosticSink(),
            coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
        await frontCoord.InitializeAsync();

        var frontMonitor = new TrafficMonitorService(Path.Combine(frontDir, "traffic"));
        var frontProxy = new TcpProxyService(frontMonitor)
        {
            BindAddress = IPAddress.Loopback,
            LocalPort = 0,
            EnableSystemProxyManagement = false,
            AllowHeaderAppOverride = true
        };
        frontProxy.AttachCoordinator(frontCoord);
        frontProxy.UpdateConfig(new AppConfig { LocalProxyPort = 0, IsSystemProxyEnabled = false }, new List<ProxyItem>
        {
            new ProxyItem { Id = "up-http", Name = "UpstreamHTTP", IpAddress = "127.0.0.1", Port = upstreamProxy.ListeningPort, IsEnabled = true, Type = ProxyType.Http }
        });
        frontProxy.Start();

        try
        {
            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, frontProxy.ListeningPort);
            using NetworkStream s = client.GetStream();

            // Send HTTP CONNECT through front proxy -> upstream HTTP proxy -> backend
            string connectReq = $"CONNECT 127.0.0.1:{backendPort} HTTP/1.1\r\nHost: 127.0.0.1:{backendPort}\r\nX-ProxyControl-App: browser.exe\r\n\r\n";
            await s.WriteAsync(Encoding.ASCII.GetBytes(connectReq));

            byte[] hdrBuf = new byte[1024];
            int hdrRead = await s.ReadAsync(hdrBuf);
            string connectResp = Encoding.ASCII.GetString(hdrBuf, 0, hdrRead);
            Assert.Contains("200 Connection Established", connectResp);

            // Now send HTTP GET through the established tunnel
            await s.WriteAsync(Encoding.ASCII.GetBytes($"GET / HTTP/1.1\r\nHost: 127.0.0.1:{backendPort}\r\nConnection: close\r\n\r\n"));
            using var ms = new MemoryStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = await s.ReadAsync(buf)) > 0) ms.Write(buf, 0, n);

            string finalBody = Encoding.UTF8.GetString(ms.ToArray());
            Assert.Contains("PROXIED_THROUGH_UPSTREAM_OK", finalBody);
        }
        finally
        {
            frontProxy.Stop();
            upstreamProxy.Stop();
            cts.Cancel();
            backend.Stop();
            try { await backendTask; } catch { }
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task DnsProxyService_WithCoordinator_Drops_AAAA_Blocks_Domains_And_Caches_Answers()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-dns-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        // Mock upstream UDP DNS server returning a valid A record with TTL=120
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
                    byte[] resp = BuildSimpleAResponse(req.Buffer, new byte[] { 93, 184, 216, 34 }, ttlSeconds: 120);
                    await mockUpstream.SendAsync(resp, resp.Length, req.RemoteEndPoint);
                }
                catch { break; }
            }
        });

        var store = new PolicyStore(tempDir);
        store.SaveEffective(PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            Rules = new[]
            {
                new PolicyRule("r-block-dns", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "blocked.test", new RouteDecision(RouteAction.Block))
            }
        });

        using INetworkCoordinator coord = new PolicyCoordinator(
            store,
            new NamedPipeIpcClient($"unused-dns-{Guid.NewGuid():N}", "Test", "4.0.0"),
            new InMemoryDiagnosticSink(),
            coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
        await coord.InitializeAsync();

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
            DisableIpv6Dns = true,
            EnableDoh = false,
            CurrentMode = RuleMode.WhiteList
        }, new List<ProxyItem>());
        dns.Start();

        try
        {
            using var client = new UdpClient();
            var ep = new IPEndPoint(IPAddress.Loopback, dns.ListeningPort);

            // 1. AAAA query -> instant empty NOERROR (ANCOUNT=0, upstream NOT called)
            byte[] aaaaQuery = BuildDnsQuery(0x1234, "example.com", qtype: 28);
            await client.SendAsync(aaaaQuery, aaaaQuery.Length, ep);
            byte[] aaaaResp = (await client.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(3))).Buffer;
            Assert.Equal(0, aaaaResp[3] & 0x0F); // NOERROR
            Assert.Equal(0, (aaaaResp[6] << 8) | aaaaResp[7]); // ANCOUNT=0
            Assert.Equal(0, upstreamQueries);

            // 2. Blocked domain -> NXDOMAIN (RCODE=3, upstream NOT called)
            byte[] blockQuery = BuildDnsQuery(0x1235, "blocked.test", qtype: 1);
            await client.SendAsync(blockQuery, blockQuery.Length, ep);
            byte[] blockResp = (await client.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(3))).Buffer;
            Assert.Equal(3, blockResp[3] & 0x0F); // NXDOMAIN
            Assert.Equal(0, upstreamQueries);

            // 3. Allowed domain A query -> hits mock upstream once, then served from TTL cache!
            byte[] allowQuery1 = BuildDnsQuery(0x1236, "cached.example", qtype: 1);
            await client.SendAsync(allowQuery1, allowQuery1.Length, ep);
            byte[] allowResp1 = (await client.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(3))).Buffer;
            Assert.Equal(0, allowResp1[3] & 0x0F); // NOERROR
            Assert.Equal(1, (allowResp1[6] << 8) | allowResp1[7]); // ANCOUNT=1
            Assert.Equal(1, upstreamQueries);

            byte[] allowQuery2 = BuildDnsQuery(0x1237, "cached.example", qtype: 1);
            await client.SendAsync(allowQuery2, allowQuery2.Length, ep);
            byte[] allowResp2 = (await client.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(3))).Buffer;
            Assert.Equal(0x12, allowResp2[0]);
            Assert.Equal(0x37, allowResp2[1]); // Transaction ID patched from cache!
            Assert.Equal(1, upstreamQueries); // Still 1 -> served from cache!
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
    public async Task DnsProxyService_ProxyRule_WhenProxyFails_ReturnsServFail_AndDoesNotFallbackToDirectOrDoh()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-dns-fc-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        // Mock direct upstream UDP DNS server that must NEVER be contacted when Proxy rule fails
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
                catch { break; }
            }
        });

        var monitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
        var dns = new DnsProxyService(monitor)
        {
            LocalDnsPort = 0,
            UpstreamDnsPort = upstreamPort,
            EnableSystemDnsConfiguration = false
        };
        dns.UpdateConfig(
            new AppConfig
            {
                DnsHost = "127.0.0.1",
                DnsFallbackHost = "127.0.0.1",
                EnableDoh = true,
                AutoDetectDohEndpoint = false,
                DohEndpoint = "https://127.0.0.1:1/dns-query",
                EnableDohFallback = false,
                CurrentMode = RuleMode.WhiteList,
                WhiteListRules = new List<TrafficRule>
                {
                    new TrafficRule
                    {
                        IsEnabled = true,
                        Action = RuleAction.Proxy,
                        ProxyId = "dead-proxy",
                        TargetApps = new List<string> { "*" },
                        TargetHosts = new List<string> { "proxied.test" }
                    }
                }
            },
            new List<ProxyItem>
            {
                new ProxyItem { Id = "dead-proxy", Name = "DeadProxy", IpAddress = "127.0.0.1", Port = 1, IsEnabled = true, Type = ProxyType.Socks5 }
            });
        dns.Start();

        try
        {
            using var client = new UdpClient();
            var ep = new IPEndPoint(IPAddress.Loopback, dns.ListeningPort);

            byte[] query = BuildDnsQuery(0x4321, "proxied.test", qtype: 1);
            await client.SendAsync(query, query.Length, ep);

            byte[] resp = (await client.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(5))).Buffer;
            Assert.Equal(2, resp[3] & 0x0F); // SERVFAIL (RCODE=2), NOT NOERROR from direct fallback
            Assert.Equal(0, Volatile.Read(ref upstreamQueries)); // ZERO direct upstream DNS queries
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
    [InlineData(RuleMode.BlackList)]
    [InlineData(RuleMode.WhiteList)]
    public void DnsProxyService_ResolveDnsAction_MissingOrDisabledProxyId_ReturnsBlock(RuleMode mode)
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-dns-pid-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            var monitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
            var dns = new DnsProxyService(monitor) { EnableSystemDnsConfiguration = false };
            var rule = new TrafficRule
            {
                IsEnabled = true,
                Action = RuleAction.Proxy,
                ProxyId = "disabled-proxy",
                TargetApps = new List<string> { "*" },
                TargetHosts = new List<string> { "strict.test" }
            };

            var config = new AppConfig
            {
                CurrentMode = mode,
                BlackListRules = mode == RuleMode.BlackList ? new List<TrafficRule> { rule } : new List<TrafficRule>(),
                WhiteListRules = mode == RuleMode.WhiteList ? new List<TrafficRule> { rule } : new List<TrafficRule>()
            };

            dns.UpdateConfig(config, new List<ProxyItem>
            {
                new ProxyItem { Id = "disabled-proxy", Name = "Disabled", IpAddress = "127.0.0.1", Port = 1080, IsEnabled = false, Type = ProxyType.Socks5 },
                new ProxyItem { Id = "other-enabled", Name = "OtherEnabled", IpAddress = "127.0.0.1", Port = 1081, IsEnabled = true, Type = ProxyType.Socks5 }
            });

            Assert.Equal(RuleAction.Block, dns.ResolveDnsActionForHost("strict.test"));
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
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
        ms.Write(query, 0, 2); // TXID
        ms.Write(new byte[] { 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00 });
        ms.Write(query, 12, query.Length - 12); // Question
        // Answer: pointer to offset 12 (0xC00C), Type A, Class IN, TTL, RDLENGTH=4, IPv4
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
