using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using ProxyControl.Contracts;
using ProxyControl.Cores;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Services;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Ticket13cRegressionTests
{
    [Fact]
    public async Task DnsProxyService_RoutesSubscriptionRule_ViaCoordinatorAndActiveCoreSocksPort()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13c-dns-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        // Mock active core SOCKS5 UDP Associate server requiring username/password auth (sub-node-1 / core-secret-13c)
        await using var mockCoreSocks = new MockSocks5Server(
            expectedUser: "sub-node-1",
            expectedPass: "core-secret-13c",
            udpResponder: (targetHost, targetPort, payload) =>
                BuildSimpleAResponse(payload, new byte[] { 203, 0, 113, 77 }, ttlSeconds: 90));
        mockCoreSocks.Start();

        // Direct UDP sink that must NEVER be reached for a Proxy-routed DNS query
        using var directSink = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int directSinkPort = ((IPEndPoint)directSink.Client.LocalEndPoint!).Port;
        int directHits = 0;
        using var directCts = new CancellationTokenSource();
        Task directTask = Task.Run(async () =>
        {
            while (!directCts.Token.IsCancellationRequested)
            {
                try
                {
                    _ = await directSink.ReceiveAsync(directCts.Token);
                    Interlocked.Increment(ref directHits);
                }
                catch (OperationCanceledException) { break; }
                catch (SocketException) { break; }
                catch (ObjectDisposedException) { break; }
            }
        });

        var subProfile = new ProxyProfile(
            ProfileId: "sub-node-1",
            Name: "Sub VLESS Node",
            Protocol: ProfileProtocol.VLess,
            Host: "203.0.113.10",
            Port: 443,
            IsEnabled: true,
            Password: "11111111-1111-1111-1111-111111111111",
            SubscriptionId: "sub-1",
            IsPinned: true);

        var coord = new StubCoreCoordinator(
            coreSocksPort: mockCoreSocks.Port,
            coreAuthPassword: "core-secret-13c",
            evaluator: req =>
            {
                if (string.Equals(req.Destination, "subrule.example", StringComparison.OrdinalIgnoreCase))
                {
                    return new CoordinatorSimulationResultDto
                    {
                        Action = "Proxy",
                        ProfileId = subProfile.ProfileId,
                        ReasonCode = "GlobalDirectOrProxyDestination"
                    };
                }
                return new CoordinatorSimulationResultDto
                {
                    Action = "Block",
                    ReasonCode = "DefaultDeny"
                };
            });

        var monitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
        var dns = new DnsProxyService(monitor)
        {
            LocalDnsPort = 0,
            UpstreamDnsPort = directSinkPort,
            EnableSystemDnsConfiguration = false
        };
        dns.AttachCoordinator(coord);
        // Deliberately leave legacy _localProxies and rules EMPTY to verify coordinator + active core routing!
        dns.UpdateConfig(new AppConfig
        {
            DnsHost = "127.0.0.1",
            DnsFallbackHost = "127.0.0.1",
            EnableDoh = false,
            DisableIpv6Dns = false,
            CurrentMode = RuleMode.WhiteList
        }, new List<ProxyItem>());
        dns.Start();

        try
        {
            using var client = new UdpClient();
            var ep = new IPEndPoint(IPAddress.Loopback, dns.ListeningPort);
            byte[] query = BuildDnsQuery(0x55AA, "subrule.example", qtype: 1);
            await client.SendAsync(query, query.Length, ep);

            byte[] resp = (await client.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(5))).Buffer;
            Assert.Equal(0x55, resp[0]);
            Assert.Equal(0xAA, resp[1]);
            Assert.Equal(0, resp[3] & 0x0F); // NOERROR (NOT SERVFAIL!)
            Assert.Equal(1, (resp[6] << 8) | resp[7]); // ANCOUNT = 1
            Assert.Equal(0, Volatile.Read(ref directHits));
            Assert.True(mockCoreSocks.UdpPacketsHandled >= 1);

            // When active core is NOT running (port null) and profile is missing from legacy proxies -> fail-closed SERVFAIL!
            coord.SetCoreSocksPort(null);
            coord.RaisePolicyChanged();

            byte[] queryNoCore = BuildDnsQuery(0x55AB, "subrule.example", qtype: 1);
            await client.SendAsync(queryNoCore, queryNoCore.Length, ep);
            byte[] respNoCore = (await client.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(5))).Buffer;
            Assert.Equal(2, respNoCore[3] & 0x0F); // SERVFAIL
            Assert.Equal(0, Volatile.Read(ref directHits));
        }
        finally
        {
            dns.Stop();
            directCts.Cancel();
            directSink.Close();
            try { await directTask; } catch (OperationCanceledException) { }
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public void MainWindowXaml_Restores_DohControls_WithExpectedBindings()
    {
        string root = FindRepoRoot();
        string xaml = File.ReadAllText(Path.Combine(root, "ProxyControl", "MainWindow.xaml"));

        Assert.Contains("IsChecked=\"{Binding IsDohEnabled}\"", xaml, StringComparison.Ordinal);
        Assert.Contains("IsChecked=\"{Binding IsDohPrimaryAuto}\"", xaml, StringComparison.Ordinal);
        Assert.Contains("Binding DohEndpointInput", xaml, StringComparison.Ordinal);
        Assert.Contains("IsChecked=\"{Binding IsDohFallbackEnabled}\"", xaml, StringComparison.Ordinal);
        Assert.Contains("IsChecked=\"{Binding IsDohFallbackAuto}\"", xaml, StringComparison.Ordinal);
        Assert.Contains("Binding DohFallbackEndpointInput", xaml, StringComparison.Ordinal);
        Assert.Contains("IsEnabled=\"{Binding IsDohFallbackEnabled}\"", xaml, StringComparison.Ordinal);
        Assert.Contains("Binding DohEndpointValidationMessage", xaml, StringComparison.Ordinal);
        Assert.Contains("Binding DohFallbackEndpointValidationMessage", xaml, StringComparison.Ordinal);
        Assert.Contains("Binding DohTransportStatus", xaml, StringComparison.Ordinal);
    }

    [Fact]
    public async Task TcpProxyService_Socks5UdpAssociate_PerHostProxyWhenGlobalDirect_RoutesViaActiveCore_AndBlocksEmptyDnsFailClosed()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13c-udp-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        await using var mockCoreSocks = new MockSocks5Server(
            expectedUser: "sub-node-1",
            expectedPass: "core-secret-13c",
            udpResponder: (_, _, payload) =>
                Encoding.UTF8.GetBytes("PROXIED_UDP:" + Encoding.UTF8.GetString(payload)));
        mockCoreSocks.Start();

        var coord = new StubCoreCoordinator(
            coreSocksPort: mockCoreSocks.Port,
            coreAuthPassword: "core-secret-13c",
            evaluator: req =>
            {
                if (string.Equals(req.Destination, "proxied.example", StringComparison.OrdinalIgnoreCase))
                {
                    return new CoordinatorSimulationResultDto
                    {
                        Action = "Proxy",
                        ProfileId = "sub-node-1",
                        ReasonCode = "AppExactDestination"
                    };
                }

                // Global "*" and "nodns.invalid" are Direct (WhiteList-style)
                return new CoordinatorSimulationResultDto
                {
                    Action = "Direct",
                    ReasonCode = "WhiteListModeDefaultDirect"
                };
            });

        // Open a sink on loopback at a known port to prove empty DNS NEVER falls back to IPAddress.Loopback!
        using var loopbackSink = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int loopbackSinkPort = ((IPEndPoint)loopbackSink.Client.LocalEndPoint!).Port;
        int loopbackHits = 0;
        using var sinkCts = new CancellationTokenSource();
        Task sinkTask = Task.Run(async () =>
        {
            while (!sinkCts.Token.IsCancellationRequested)
            {
                try
                {
                    _ = await loopbackSink.ReceiveAsync(sinkCts.Token);
                    Interlocked.Increment(ref loopbackHits);
                }
                catch (OperationCanceledException) { break; }
                catch (SocketException) { break; }
                catch (ObjectDisposedException) { break; }
            }
        });

        var monitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
        var proxy = new TcpProxyService(monitor)
        {
            BindAddress = IPAddress.Loopback,
            LocalPort = 0,
            EnableSystemProxyManagement = false,
            PidLookupOverride = _ => Task.FromResult(4242),
            ProcessIdentityOverride = _ => ("udpapp.exe", @"C:\Apps\udpapp.exe"),
            DnsLookupOverride = (_, _) => Task.FromResult(Array.Empty<IPAddress>())
        };
        proxy.AttachCoordinator(coord);
        proxy.UpdateConfig(new AppConfig { LocalProxyPort = 0, IsSystemProxyEnabled = false }, new List<ProxyItem>());
        proxy.Start();

        try
        {
            using var socksClient = new TcpClient();
            await socksClient.ConnectAsync(IPAddress.Loopback, proxy.ListeningPort);
            using NetworkStream ss = socksClient.GetStream();

            await ss.WriteAsync(new byte[] { 0x05, 0x01, 0x00 });
            byte[] greeting = new byte[2];
            Assert.Equal(2, await ss.ReadAsync(greeting));
            Assert.Equal(0x00, greeting[1]);

            await ss.WriteAsync(new byte[] { 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0 });
            byte[] reply = new byte[10];
            Assert.Equal(10, await ss.ReadAsync(reply).AsTask().WaitAsync(TimeSpan.FromSeconds(3)));
            Assert.Equal(0x00, reply[1]);
            int relayPort = (reply[8] << 8) | reply[9];

            using var udpClient = new UdpClient();
            var relayEp = new IPEndPoint(IPAddress.Loopback, relayPort);

            // 1. Empty DNS response for Direct host MUST fail-closed (never send to IPAddress.Loopback!)
            byte[] noDnsPkt = Socks5Client.PackUdp(Encoding.UTF8.GetBytes("MUST_NOT_HIT_LOOPBACK"), "nodns.invalid", loopbackSinkPort);
            await udpClient.SendAsync(noDnsPkt, noDnsPkt.Length, relayEp);
            await Task.Delay(200);
            Assert.Equal(0, Volatile.Read(ref loopbackHits));

            // 2. Per-host Proxy rule when global "*" is Direct MUST route via active core subscription profile!
            byte[] proxyPkt = Socks5Client.PackUdp(Encoding.UTF8.GetBytes("PING_SUB"), "proxied.example", 5353);
            await udpClient.SendAsync(proxyPkt, proxyPkt.Length, relayEp);

            UdpReceiveResult udpResp = await udpClient.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(5));
            byte[] unpacked = Socks5Client.UnpackUdp(udpResp.Buffer);
            Assert.Equal("PROXIED_UDP:PING_SUB", Encoding.UTF8.GetString(unpacked));
        }
        finally
        {
            proxy.Stop();
            sinkCts.Cancel();
            loopbackSink.Close();
            try { await sinkTask; } catch (OperationCanceledException) { }
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public async Task TcpProxyService_HttpProxyTunnel_PreservesResidualBytes_AfterUpstreamHeaders()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13c-httptunnel-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        // Upstream HTTP proxy that sends "200 Connection Established\r\n\r\nRESIDUAL_PAYLOAD" in one write
        using var upstreamProxy = new TcpListener(IPAddress.Loopback, 0);
        upstreamProxy.Start();
        int upstreamPort = ((IPEndPoint)upstreamProxy.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource();

        Task upstreamTask = Task.Run(async () =>
        {
            while (!cts.Token.IsCancellationRequested)
            {
                try
                {
                    using TcpClient c = await upstreamProxy.AcceptTcpClientAsync(cts.Token);
                    using NetworkStream s = c.GetStream();
                    byte[] reqBuf = new byte[2048];
                    _ = await s.ReadAsync(reqBuf, cts.Token);
                    byte[] combined = Encoding.ASCII.GetBytes(
                        "HTTP/1.1 200 Connection Established\r\n\r\nRESIDUAL_PAYLOAD");
                    await s.WriteAsync(combined, cts.Token);
                    await s.FlushAsync(cts.Token);
                    await Task.Delay(100, cts.Token);
                    byte[] tail = Encoding.ASCII.GetBytes("|TAIL");
                    await s.WriteAsync(tail, cts.Token);
                    await s.FlushAsync(cts.Token);
                }
                catch (OperationCanceledException) { break; }
                catch (SocketException) { break; }
                catch (ObjectDisposedException) { break; }
            }
        });

        var coord = new StubCoreCoordinator(
            coreSocksPort: null,
            coreAuthPassword: null,
            evaluator: _ => new CoordinatorSimulationResultDto
            {
                Action = "Proxy",
                ProfileId = "http-up",
                ReasonCode = "AppDefaultRoute"
            });

        var monitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
        var proxy = new TcpProxyService(monitor)
        {
            BindAddress = IPAddress.Loopback,
            LocalPort = 0,
            EnableSystemProxyManagement = false,
            PidLookupOverride = _ => Task.FromResult(4242),
            ProcessIdentityOverride = _ => ("httpapp.exe", @"C:\Apps\httpapp.exe")
        };
        proxy.AttachCoordinator(coord);
        proxy.UpdateConfig(new AppConfig { LocalProxyPort = 0, IsSystemProxyEnabled = false }, new List<ProxyItem>
        {
            new ProxyItem { Id = "http-up", Name = "HttpUp", IpAddress = "127.0.0.1", Port = upstreamPort, IsEnabled = true, Type = ProxyType.Http }
        });
        proxy.Start();

        try
        {
            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, proxy.ListeningPort);
            using NetworkStream s = client.GetStream();
            await s.WriteAsync(Encoding.ASCII.GetBytes("GET http://target.example/hello HTTP/1.1\r\nHost: target.example\r\nConnection: close\r\n\r\n"));

            using var ms = new MemoryStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = await s.ReadAsync(buf).AsTask().WaitAsync(TimeSpan.FromSeconds(5))) > 0)
            {
                ms.Write(buf, 0, n);
            }

            string response = Encoding.ASCII.GetString(ms.ToArray());
            Assert.Equal("RESIDUAL_PAYLOAD|TAIL", response);
        }
        finally
        {
            proxy.Stop();
            cts.Cancel();
            upstreamProxy.Stop();
            try { await upstreamTask; } catch (OperationCanceledException) { }
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public async Task TcpProxyService_ParsesBracketedIpv6Literals_ForConnectAndHostHeader()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13c-ipv6-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        using var v6Backend = new TcpListener(IPAddress.IPv6Loopback, 0);
        v6Backend.Start();
        int v6Port = ((IPEndPoint)v6Backend.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource();

        Task backendTask = Task.Run(async () =>
        {
            while (!cts.Token.IsCancellationRequested)
            {
                try
                {
                    using TcpClient c = await v6Backend.AcceptTcpClientAsync(cts.Token);
                    using NetworkStream s = c.GetStream();
                    byte[] req = new byte[1024];
                    _ = await s.ReadAsync(req, cts.Token);
                    byte[] resp = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nIPV6_OK");
                    await s.WriteAsync(resp, cts.Token);
                }
                catch (OperationCanceledException) { break; }
                catch (SocketException) { break; }
                catch (ObjectDisposedException) { break; }
            }
        });

        var seenDestinations = new List<string>();
        var coord = new StubCoreCoordinator(
            coreSocksPort: null,
            coreAuthPassword: null,
            evaluator: req =>
            {
                lock (seenDestinations) seenDestinations.Add(req.Destination ?? string.Empty);
                return new CoordinatorSimulationResultDto
                {
                    Action = "Direct",
                    ReasonCode = "AppDefaultRoute"
                };
            });

        var monitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
        var proxy = new TcpProxyService(monitor)
        {
            BindAddress = IPAddress.Loopback,
            LocalPort = 0,
            EnableSystemProxyManagement = false,
            PidLookupOverride = _ => Task.FromResult(4242),
            ProcessIdentityOverride = _ => ("v6app.exe", @"C:\Apps\v6app.exe")
        };
        proxy.AttachCoordinator(coord);
        proxy.UpdateConfig(new AppConfig { LocalProxyPort = 0, IsSystemProxyEnabled = false }, new List<ProxyItem>());
        proxy.Start();

        try
        {
            // 1. HTTP GET with Host: [::1]:port
            using (var c1 = new TcpClient())
            {
                await c1.ConnectAsync(IPAddress.Loopback, proxy.ListeningPort);
                using NetworkStream s1 = c1.GetStream();
                await s1.WriteAsync(Encoding.ASCII.GetBytes($"GET /test HTTP/1.1\r\nHost: [::1]:{v6Port}\r\nConnection: close\r\n\r\n"));
                using var ms1 = new MemoryStream();
                byte[] buf = new byte[1024];
                int n;
                while ((n = await s1.ReadAsync(buf).AsTask().WaitAsync(TimeSpan.FromSeconds(5))) > 0) ms1.Write(buf, 0, n);
                Assert.Contains("IPV6_OK", Encoding.ASCII.GetString(ms1.ToArray()));
            }

            // 2. CONNECT [::1]:port
            using (var c2 = new TcpClient())
            {
                await c2.ConnectAsync(IPAddress.Loopback, proxy.ListeningPort);
                using NetworkStream s2 = c2.GetStream();
                await s2.WriteAsync(Encoding.ASCII.GetBytes($"CONNECT [::1]:{v6Port} HTTP/1.1\r\nHost: [::1]:{v6Port}\r\n\r\n"));
                byte[] hdrBuf = new byte[512];
                int hdrRead = await s2.ReadAsync(hdrBuf).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
                Assert.Contains("200 Connection Established", Encoding.ASCII.GetString(hdrBuf, 0, hdrRead));

                await s2.WriteAsync(Encoding.ASCII.GetBytes($"GET /tunnel HTTP/1.1\r\nHost: [::1]:{v6Port}\r\nConnection: close\r\n\r\n"));
                using var ms2 = new MemoryStream();
                byte[] buf = new byte[1024];
                int n;
                while ((n = await s2.ReadAsync(buf).AsTask().WaitAsync(TimeSpan.FromSeconds(5))) > 0) ms2.Write(buf, 0, n);
                Assert.Contains("IPV6_OK", Encoding.ASCII.GetString(ms2.ToArray()));
            }

            lock (seenDestinations)
            {
                Assert.Equal(2, seenDestinations.Count);
                Assert.All(seenDestinations, d => Assert.Equal("::1", d));
            }
        }
        finally
        {
            proxy.Stop();
            cts.Cancel();
            v6Backend.Stop();
            try { await backendTask; } catch (OperationCanceledException) { }
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public async Task TcpProxyService_LanOnly_PreResolve_ChecksEachResolvedLanIp_AgainstIpCidrBlockRules()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13c-lanip-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            Apps = new[]
            {
                new AppPolicyEntry("lanapp.exe", "LanApp", Array.Empty<string>(), new RouteDecision(RouteAction.Direct, LanOnly: true))
            },
            Rules = new[]
            {
                new PolicyRule("r-block-cidr", RuleScopeKind.Global, null, DestinationMatchKind.Cidr, "192.168.50.0/24", new RouteDecision(RouteAction.Block))
            }
        };

        var store = new PolicyStore(tempDir);
        store.SaveEffective(policy);

        using INetworkCoordinator coord = new PolicyCoordinator(
            store,
            new NamedPipeIpcClient($"unused-lanip-{Guid.NewGuid():N}", "Test", "4.0.0"),
            new InMemoryDiagnosticSink(),
            coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
        await coord.InitializeAsync();

        var monitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
        var proxy = new TcpProxyService(monitor)
        {
            BindAddress = IPAddress.Loopback,
            LocalPort = 0,
            EnableSystemProxyManagement = false,
            PidLookupOverride = _ => Task.FromResult(4242),
            ProcessIdentityOverride = _ => ("lanapp.exe", @"C:\Apps\lanapp.exe"),
            DnsLookupOverride = (host, _) =>
            {
                if (string.Equals(host, "blocked-lan.local", StringComparison.OrdinalIgnoreCase))
                {
                    return Task.FromResult(new[] { IPAddress.Parse("192.168.50.10") });
                }
                if (string.Equals(host, "mixed-lan.local", StringComparison.OrdinalIgnoreCase))
                {
                    return Task.FromResult(new[] { IPAddress.Parse("192.168.10.20"), IPAddress.Parse("192.168.50.11") });
                }
                return Task.FromResult(Array.Empty<IPAddress>());
            }
        };
        proxy.AttachCoordinator(coord);
        proxy.UpdateConfig(new AppConfig { LocalProxyPort = 0, IsSystemProxyEnabled = false }, new List<ProxyItem>());
        proxy.Start();

        try
        {
            foreach (string targetHost in new[] { "blocked-lan.local", "mixed-lan.local" })
            {
                using var client = new TcpClient();
                await client.ConnectAsync(IPAddress.Loopback, proxy.ListeningPort);
                using NetworkStream s = client.GetStream();
                await s.WriteAsync(Encoding.ASCII.GetBytes($"CONNECT {targetHost}:443 HTTP/1.1\r\nHost: {targetHost}:443\r\n\r\n"));

                using var ms = new MemoryStream();
                byte[] buf = new byte[2048];
                int n;
                while ((n = await s.ReadAsync(buf).AsTask().WaitAsync(TimeSpan.FromSeconds(5))) > 0)
                {
                    ms.Write(buf, 0, n);
                }

                string resp = Encoding.ASCII.GetString(ms.ToArray());
                Assert.Contains("403 Forbidden", resp);
            }
        }
        finally
        {
            proxy.Stop();
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public void WfpFilterPlanCompiler_AllowOutgoing_BlocksNonLanForLanOnlyApps_WhileAllowingLanAndHonoringBlockRules()
    {
        var plan = new FirewallPlanDto
        {
            Generation = 1,
            PolicyId = "pol-13c-allowout-lanonly",
            ProtectionMode = FirewallMode.AllowOutgoing,
            Rules = new List<FirewallRuleEntryDto>
            {
                new FirewallRuleEntryDto
                {
                    RuleId = "fw-lanonly",
                    Action = FirewallRuleAction.Allow,
                    Direction = TrafficDirection.Both,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = @"C:\Apps\lanonly.exe",
                    DestinationPattern = "*",
                    NetworkZone = FirewallNetworkZone.Lan,
                    Reason = "LAN only app"
                },
                new FirewallRuleEntryDto
                {
                    RuleId = "fw-block-lan-ip",
                    Action = FirewallRuleAction.Block,
                    Direction = TrafficDirection.Outbound,
                    ScopeKind = FirewallRuleScopeKind.Global,
                    DestinationPattern = "192.168.1.99",
                    NetworkZone = FirewallNetworkZone.Any,
                    Reason = "Blocked specific LAN IP"
                }
            }
        };

        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);

        static FirewallRuleAction EvaluateWfpWinner(
            WfpCompiledPlan plan,
            WfpLayerKind layer,
            string appPath,
            IPAddress remoteIp)
        {
            WfpFilterSpec? winner = null;
            foreach (WfpFilterSpec f in plan.Filters)
            {
                if (f.Layer != layer) continue;
                if (f.AppPath != null && !string.Equals(f.AppPath, appPath, StringComparison.OrdinalIgnoreCase)) continue;
                if (f.RemoteAddress != null)
                {
                    if (!IPAddress.TryParse(f.RemoteAddress, out IPAddress? net)) continue;
                    int prefix = f.RemotePrefixLength ?? (net.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : 32);
                    if (!MatchesCidr(net, prefix, remoteIp)) continue;
                }

                if (winner == null || f.Weight > winner.Weight)
                {
                    winner = f;
                }
            }

            return winner?.Action ?? FirewallRuleAction.Block;
        }

        static bool MatchesCidr(IPAddress net, int prefix, IPAddress ip)
        {
            if (net.AddressFamily != ip.AddressFamily) return false;
            byte[] nb = net.GetAddressBytes();
            byte[] ib = ip.GetAddressBytes();
            int fullBytes = prefix / 8;
            int remBits = prefix % 8;
            for (int i = 0; i < fullBytes; i++)
            {
                if (nb[i] != ib[i]) return false;
            }
            if (remBits > 0)
            {
                int mask = 0xFF << (8 - remBits);
                if ((nb[fullBytes] & mask) != (ib[fullBytes] & mask)) return false;
            }
            return true;
        }

        Assert.Equal(FirewallRuleAction.Block, EvaluateWfpWinner(compiled, WfpLayerKind.AleAuthConnectV4, @"C:\Apps\lanonly.exe", IPAddress.Parse("1.1.1.1")));
        Assert.Equal(FirewallRuleAction.Block, EvaluateWfpWinner(compiled, WfpLayerKind.AleAuthConnectV6, @"C:\Apps\lanonly.exe", IPAddress.Parse("2606:4700:4700::1111")));
        Assert.Equal(FirewallRuleAction.Allow, EvaluateWfpWinner(compiled, WfpLayerKind.AleAuthConnectV4, @"C:\Apps\lanonly.exe", IPAddress.Parse("192.168.1.10")));
        Assert.Equal(FirewallRuleAction.Allow, EvaluateWfpWinner(compiled, WfpLayerKind.AleAuthConnectV6, @"C:\Apps\lanonly.exe", IPAddress.Parse("fe80::1")));
        Assert.Equal(FirewallRuleAction.Block, EvaluateWfpWinner(compiled, WfpLayerKind.AleAuthConnectV4, @"C:\Apps\lanonly.exe", IPAddress.Parse("192.168.1.99")));
        Assert.Equal(FirewallRuleAction.Allow, EvaluateWfpWinner(compiled, WfpLayerKind.AleAuthConnectV4, @"C:\Apps\other.exe", IPAddress.Parse("1.1.1.1")));
    }

    [Fact]
    public async Task MainViewModel_FirewallModal_SplitsSemicolonAndCommaSubnets_IntoSeparateLanOnlyRules()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13c-modal-split-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = $"pcn-fw-split-{Guid.NewGuid():N}";
        using var fwServer = new NamedPipeIpcServer(
            pipeName,
            (req, _) => Task.FromResult(IpcResponse.Ok(req.CorrelationId, JsonSerializer.Serialize(new FirewallApplyResultDto
            {
                Applied = true,
                DryRunMode = true
            }, IpcFraming.JsonOptions))));
        fwServer.Start();

        try
        {
            using var coord = new PolicyCoordinator(
                new PolicyStore(tempDir),
                new NamedPipeIpcClient(pipeName, "Test", "4.0.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
            await coord.InitializeAsync();

            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeModalLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                // 1. Switching from Allow -> LanOnly preserves valid semicolon-separated LAN subnets,
                //    while invalid public IP mixed into semicolon list is rejected before closing modal.
                vm.OpenRuleModalCommand.Execute(null);
                vm.ModalSaveAsFirewallOnly = true;
                vm.ModalProcessName = @"C:\Apps\lanapp.exe";
                vm.ModalFirewallAction = "Allow";
                vm.ModalHost = "192.168.1.0/24; 10.0.0.0/8";
                vm.ModalFirewallAction = "LanOnly";
                Assert.Equal("192.168.1.0/24; 10.0.0.0/8", vm.ModalHost);

                vm.ModalHost = "192.168.1.0/24; 8.8.8.8";
                await vm.SaveRuleFromModalAsync();
                Assert.True(vm.IsModalVisible);

                // 2. Valid semicolon + comma separated LAN subnets split into separate PolicyRules
                vm.ModalHost = "192.168.1.0/24; 10.0.0.0/8, 172.16.0.0/12";
                await vm.SaveRuleFromModalAsync();
                Assert.False(vm.IsModalVisible);

                var state = await ((INetworkCoordinator)coord).GetPolicyStateAsync();
                var doc = JsonSerializer.Deserialize<PolicyDocument>(state.ActivePolicyJson!, PolicyStore.JsonOptions)!;
                var fwRules = (doc.FirewallRules ?? Array.Empty<PolicyRule>()).Where(r => r.RuleId.StartsWith("fw-", StringComparison.OrdinalIgnoreCase)).ToList();

                Assert.Equal(3, fwRules.Count);
                Assert.All(fwRules, r =>
                {
                    Assert.Equal(RuleScopeKind.App, r.ScopeKind);
                    Assert.Equal(@"C:\Apps\lanapp.exe", r.ScopeId);
                    Assert.Equal(DestinationMatchKind.Cidr, r.MatchKind);
                    Assert.Equal(RouteAction.Direct, r.Decision.Action);
                    Assert.True(r.Decision.LanOnly);
                });
                Assert.Contains(fwRules, r => r.DestinationPattern == "192.168.1.0/24");
                Assert.Contains(fwRules, r => r.DestinationPattern == "10.0.0.0/8");
                Assert.Contains(fwRules, r => r.DestinationPattern == "172.16.0.0/12");
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            await fwServer.StopAsync();
            TryDeleteDir(tempDir);
        }
    }

    private sealed class FakeModalLifecycleOps : ILifecycleSystemOperations
    {
        public bool IsAdministrator => true;
        public void DisableSafetyNet() { }
        public void RestoreSystemProxy() { }
        public void RestoreSystemDnsIfManagedByProxyControl() { }
        public void FlushSystemDnsCache() { }
        public void StopOrphanedManagedProcesses() { }
        public Task CleanupFirewallServiceAndWfpAsync() => Task.CompletedTask;
        public Task RemoveTunAdaptersAsync() => Task.CompletedTask;
        public bool RestoreHostsBaselineFallback() => true;
        public Task<ExitWfpPromptResult> ShowWfpExitPromptAsync(CancellationToken cancellationToken = default) => Task.FromResult(new ExitWfpPromptResult(ExitWfpChoice.DisableWfpAndExit));
        public Task<bool> ShowWfpCleanupFailurePromptAsync(string sanitizedError, CancellationToken cancellationToken = default) => Task.FromResult(false);
        public void ShutdownApplication() { }
        public bool RestartAsAdmin() => true;
        public Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default) => Task.FromResult("Running");
    }

    [Fact]
    public async Task SubscriptionFetcher_Blocks_UnspecifiedIps_PrivateIps_InternalNames_And_DnsResolvedPrivateRedirects()
    {
        string[] blockedLiteralsAndInternalNames =
        {
            "https://0.0.0.0/sub",
            "https://[::]/sub",
            "https://10.0.0.5/sub",
            "https://172.16.0.1/sub",
            "https://192.168.1.10/sub",
            "https://[fc00::1]/sub",
            "https://[fd12:3456::1]/sub",
            "https://printer.local/sub",
            "https://metadata.google.internal/sub"
        };

        foreach (string target in blockedLiteralsAndInternalNames)
        {
            var handler = new StubHttpHandler(_ =>
            {
                var resp = new HttpResponseMessage(HttpStatusCode.Found);
                resp.Headers.Location = new Uri(target);
                return resp;
            });

            SubscriptionFetchResult res = await SubscriptionFetcher.FetchAsync("https://sub.example.invalid/start", handler);
            Assert.False(res.Success, $"Expected redirect to '{target}' to be blocked.");
        }

        // Domain resolving via DNS to loopback / link-local / private / unspecified must be blocked before dialing
        IPAddress[] blockedResolvedIps =
        {
            IPAddress.Loopback,
            IPAddress.IPv6Loopback,
            IPAddress.Any,
            IPAddress.IPv6Any,
            IPAddress.Parse("169.254.169.254"),
            IPAddress.Parse("10.1.2.3"),
            IPAddress.Parse("172.20.1.5"),
            IPAddress.Parse("192.168.100.2"),
            IPAddress.Parse("fe80::1"),
            IPAddress.Parse("fc00::1")
        };

        foreach (IPAddress resolvedIp in blockedResolvedIps)
        {
            bool dialedRedirectTarget = false;
            var handler = new StubHttpHandler(req =>
            {
                if (req.RequestUri!.Host == "sub.example.invalid")
                {
                    var resp = new HttpResponseMessage(HttpStatusCode.Found);
                    resp.Headers.Location = new Uri("https://rebind.example.invalid/next");
                    return resp;
                }
                dialedRedirectTarget = true;
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("vless://00000000-0000-0000-0000-000000000001@1.2.3.4:443#N") };
            });

            SubscriptionFetchResult res = await SubscriptionFetcher.FetchAsync(
                "https://sub.example.invalid/start",
                handler,
                hostResolver: (_, _) => Task.FromResult(new[] { resolvedIp }));
            Assert.False(res.Success, $"Expected redirect resolving to '{resolvedIp}' to be blocked.");
            Assert.False(dialedRedirectTarget, $"Redirect target resolving to '{resolvedIp}' should be blocked before sending HTTP request.");
        }

        // Public resolved IP redirect succeeds
        var safeHandler = new StubHttpHandler(req =>
        {
            if (req.RequestUri!.Host == "sub.example.invalid")
            {
                var resp = new HttpResponseMessage(HttpStatusCode.Found);
                resp.Headers.Location = new Uri("https://cdn.example.invalid/final");
                return resp;
            }
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("vless://00000000-0000-0000-0000-000000000001@1.2.3.4:443#PublicNode")
            };
        });
        SubscriptionFetchResult okRes = await SubscriptionFetcher.FetchAsync(
            "https://sub.example.invalid/start",
            safeHandler,
            hostResolver: (_, _) => Task.FromResult(new[] { IPAddress.Parse("93.184.216.34") }));
        Assert.True(okRes.Success, okRes.SanitizedError);
    }

    [Fact]
    public async Task MainViewModel_CheckSelectedSubscriptionAsync_SanitizesCustomSubscriptionUrl_InUiAndLogs()
    {
        const string customUrl = "https://panel.example.invalid:2096/custom3xui/top-secret-path-token";
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13c-sub-ui-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            var policyDoc = PolicyDocument.CreateEmpty() with
            {
                Generation = 1,
                Subscriptions = new[]
                {
                    new SubscriptionSource("sub1", "MyPanel", customUrl, true, null, null)
                }
            };
            string stateJson = JsonSerializer.Serialize(policyDoc, PolicyStore.JsonOptions);

            var coord = new FailingSubCoordinator(stateJson, () =>
                throw new HttpRequestException($"Connection failed for {customUrl}"));

            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeModalLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                await vm.SubscriptionsVm.ReloadAsync();
                vm.SyncSubscriptionsToProxies();
                var subProxy = Assert.Single(vm.Proxies, p => p.IsSubscription);

                var capturedLogs = new List<LogEntry>();
                void OnEntry(LogEntry entry)
                {
                    lock (capturedLogs) capturedLogs.Add(entry);
                }

                AppLoggerService.Instance.EntryLogged += OnEntry;
                try
                {
                    await vm.CheckSelectedSubscriptionAsync(subProxy);
                }
                finally
                {
                    AppLoggerService.Instance.EntryLogged -= OnEntry;
                }

                Assert.Equal("Error", vm.ProxyCheckStatus);
                Assert.DoesNotContain("custom3xui", vm.ProxyCheckDetails, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain("top-secret-path-token", vm.ProxyCheckDetails, StringComparison.OrdinalIgnoreCase);
                Assert.Contains("https://panel.example.invalid:2096/***REDACTED***", vm.ProxyCheckDetails, StringComparison.Ordinal);

                List<LogEntry> newLogs;
                lock (capturedLogs)
                {
                    newLogs = capturedLogs.ToList();
                }
                Assert.Contains(newLogs, e => string.Equals(e.Source, "Subscriptions", StringComparison.Ordinal));
                Assert.All(newLogs, e =>
                {
                    Assert.DoesNotContain("custom3xui", e.Message, StringComparison.OrdinalIgnoreCase);
                    Assert.DoesNotContain("top-secret-path-token", e.Message, StringComparison.OrdinalIgnoreCase);
                });
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            TryDeleteDir(tempDir);
        }
    }

    private sealed class StubHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(responder(request));
    }

    private sealed class FailingSubCoordinator : INetworkCoordinator
    {
        private readonly string _policyJson;
        private readonly Func<Task<CoordinatorActionResultDto>> _onAddOrRefresh;

        public FailingSubCoordinator(string policyJson, Func<Task<CoordinatorActionResultDto>> onAddOrRefresh)
        {
            _policyJson = policyJson;
            _onAddOrRefresh = onAddOrRefresh;
        }

        public event Action? PolicyChanged { add { } remove { } }
        public int LocalProxyPort { get; set; } = 8000;
        public int LocalDnsPort => 53;
        public RuleApplicationMode RuleApplicationMode { get; set; } = RuleApplicationMode.PendingRestart;
        public bool HasActivePolicy => true;
        public FirewallMode ActiveProtectionMode => FirewallMode.Normal;
        public int? GetActiveCoreSocksPort() => null;
        public string? GetActiveCoreAuthPassword() => null;

        private PolicyStateEnvelopeDto BuildState() => new()
        {
            ActivePolicyJson = _policyJson,
            DraftPolicyJson = _policyJson,
            ActiveGeneration = 1,
            GenerationStatus = "Active"
        };

        public Task<PolicyStateEnvelopeDto> InitializeAsync(CancellationToken cancellationToken = default) => Task.FromResult(BuildState());
        public Task<PolicyStateEnvelopeDto> GetPolicyStateAsync(CancellationToken cancellationToken = default) => Task.FromResult(BuildState());
        public Task<PolicyStateEnvelopeDto> SaveDraftAsync(PolicySaveRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(BuildState());
        public Task<PolicyApplyResponseDto> ApplyAndRestartAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new PolicyApplyResponseDto { Success = true, State = BuildState() });
        public Task<PolicyApplyResponseDto> ApplyFirewallOnlyAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new PolicyApplyResponseDto { Success = true, State = BuildState() });
        public CoordinatorSimulationResultDto EvaluateConnection(PolicySimulateRequestDto request) => new() { Action = "Direct" };
        public string EvaluateDomainAction(string domain) => "Direct";
        public Task<CoordinatorActionResultDto> ImportShareUriAsync(ImportUriRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildState() });
        public Task<CoordinatorActionResultDto> ImportSubscriptionAsync(ImportSubscriptionRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildState() });
        public Task<CoordinatorActionResultDto> AddAndFetchSubscriptionUrlAsync(AddSubscriptionUrlRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => _onAddOrRefresh();
        public Task<CoordinatorActionResultDto> RefreshAllSubscriptionsAsync(string? correlationId = null, CancellationToken cancellationToken = default) => _onAddOrRefresh();
        public Task<PolicyStateEnvelopeDto> StopProtectionAsync(ProtectionStopRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(BuildState());
        public Task<NetworkServiceStatusDto> GetStatusAsync(string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new NetworkServiceStatusDto());
        public Task<IReadOnlyList<BlockedConnectionEventDto>> GetBlockedEventsAsync(CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyList<BlockedConnectionEventDto>>(Array.Empty<BlockedConnectionEventDto>());
        public Task<IReadOnlyList<CoreConnectionLogDto>> GetRecentCoreConnectionLogsAsync(long afterSequence = 0, DateTimeOffset? sinceUtc = null, CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyList<CoreConnectionLogDto>>(Array.Empty<CoreConnectionLogDto>());
        public Task RecordBlockedEventAsync(BlockedConnectionEventDto blockedEvent, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task<HostsStatusDto?> GetHostsStatusAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> ApproveHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> SetHostsPolicyAsync(SetHostsPolicyRequestDto request, CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RestoreHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> TemporaryUnlockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RelockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public void Dispose() { }
    }

    private static void TryDeleteDir(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch (IOException ex)
        {
            AppLoggerService.Instance.Debug("Tests", $"Temp directory cleanup deferred ({path}): {ex.Message}");
        }
        catch (UnauthorizedAccessException ex)
        {
            AppLoggerService.Instance.Debug("Tests", $"Temp directory cleanup skipped ({path}): {ex.Message}");
        }
    }

    private static string FindRepoRoot()
    {
        var dir = AppContext.BaseDirectory;
        while (!string.IsNullOrEmpty(dir))
        {
            if (File.Exists(Path.Combine(dir, "ProxyControl.Next.sln")))
            {
                return dir;
            }
            dir = Directory.GetParent(dir)?.FullName ?? string.Empty;
        }
        throw new DirectoryNotFoundException("Could not locate ProxyControl.Next.sln");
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
        ms.Write(new byte[] { 0x00, 0x01 });
        return ms.ToArray();
    }

    private static byte[] BuildSimpleAResponse(byte[] query, byte[] ipv4, uint ttlSeconds)
    {
        using var ms = new MemoryStream();
        ms.Write(query, 0, Math.Min(2, query.Length));
        ms.Write(new byte[] { 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00 });
        if (query.Length > 12)
        {
            ms.Write(query, 12, query.Length - 12);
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

    private sealed class StubCoreCoordinator : INetworkCoordinator
    {
        private int? _coreSocksPort;
        private readonly string? _coreAuthPassword;
        private readonly Func<PolicySimulateRequestDto, CoordinatorSimulationResultDto> _evaluator;

        public StubCoreCoordinator(
            int? coreSocksPort,
            string? coreAuthPassword,
            Func<PolicySimulateRequestDto, CoordinatorSimulationResultDto> evaluator)
        {
            _coreSocksPort = coreSocksPort;
            _coreAuthPassword = coreAuthPassword;
            _evaluator = evaluator;
        }

        public void SetCoreSocksPort(int? port) => _coreSocksPort = port;
        public void RaisePolicyChanged() => PolicyChanged?.Invoke();

        public event Action? PolicyChanged;
        public int LocalProxyPort { get; set; } = 8000;
        public int LocalDnsPort => 53;
        public RuleApplicationMode RuleApplicationMode { get; set; } = RuleApplicationMode.ImmediateV350;
        public bool HasActivePolicy => true;
        public FirewallMode ActiveProtectionMode => FirewallMode.Normal;
        public int? GetActiveCoreSocksPort() => _coreSocksPort;
        public string? GetActiveCoreAuthPassword() => _coreAuthPassword;

        public CoordinatorSimulationResultDto EvaluateConnection(PolicySimulateRequestDto request) => _evaluator(request);
        public string EvaluateDomainAction(string domain) => _evaluator(new PolicySimulateRequestDto { AppId = "", Destination = domain, Zone = "Internet" }).Action;

        public Task<PolicyStateEnvelopeDto> InitializeAsync(CancellationToken cancellationToken = default) => Task.FromResult(new PolicyStateEnvelopeDto());
        public Task<PolicyStateEnvelopeDto> GetPolicyStateAsync(CancellationToken cancellationToken = default) => Task.FromResult(new PolicyStateEnvelopeDto());
        public Task<PolicyStateEnvelopeDto> SaveDraftAsync(PolicySaveRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new PolicyStateEnvelopeDto());
        public Task<PolicyApplyResponseDto> ApplyAndRestartAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new PolicyApplyResponseDto { Success = true });
        public Task<PolicyApplyResponseDto> ApplyFirewallOnlyAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new PolicyApplyResponseDto { Success = true });
        public Task<CoordinatorActionResultDto> ImportShareUriAsync(ImportUriRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto { Success = true });
        public Task<CoordinatorActionResultDto> ImportSubscriptionAsync(ImportSubscriptionRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto { Success = true });
        public Task<CoordinatorActionResultDto> AddAndFetchSubscriptionUrlAsync(AddSubscriptionUrlRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto { Success = true });
        public Task<CoordinatorActionResultDto> RefreshAllSubscriptionsAsync(string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto { Success = true });
        public Task<PolicyStateEnvelopeDto> StopProtectionAsync(ProtectionStopRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new PolicyStateEnvelopeDto());
        public Task<NetworkServiceStatusDto> GetStatusAsync(string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new NetworkServiceStatusDto());
        public Task<IReadOnlyList<BlockedConnectionEventDto>> GetBlockedEventsAsync(CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyList<BlockedConnectionEventDto>>(Array.Empty<BlockedConnectionEventDto>());
        public Task<IReadOnlyList<CoreConnectionLogDto>> GetRecentCoreConnectionLogsAsync(long afterSequence = 0, DateTimeOffset? sinceUtc = null, CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyList<CoreConnectionLogDto>>(Array.Empty<CoreConnectionLogDto>());
        public Task RecordBlockedEventAsync(BlockedConnectionEventDto blockedEvent, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task<HostsStatusDto?> GetHostsStatusAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> ApproveHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> SetHostsPolicyAsync(SetHostsPolicyRequestDto request, CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RestoreHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> TemporaryUnlockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RelockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public void Dispose() { }
    }

    private sealed class MockSocks5Server : IAsyncDisposable
    {
        private readonly string? _expectedUser;
        private readonly string? _expectedPass;
        private readonly Func<string, int, byte[], byte[]> _udpResponder;
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _cts = new();
        private Task? _acceptTask;
        private int _udpPacketsHandled;

        public int Port { get; private set; }
        public int UdpPacketsHandled => Volatile.Read(ref _udpPacketsHandled);

        public MockSocks5Server(
            string? expectedUser,
            string? expectedPass,
            Func<string, int, byte[], byte[]> udpResponder)
        {
            _expectedUser = expectedUser;
            _expectedPass = expectedPass;
            _udpResponder = udpResponder;
        }

        public void Start()
        {
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _acceptTask = Task.Run(AcceptLoopAsync);
        }

        private async Task AcceptLoopAsync()
        {
            while (!_cts.Token.IsCancellationRequested)
            {
                try
                {
                    TcpClient client = await _listener.AcceptTcpClientAsync(_cts.Token);
                    _ = Task.Run(() => HandleClientAsync(client));
                }
                catch (OperationCanceledException) { break; }
                catch (SocketException) { break; }
                catch (ObjectDisposedException) { break; }
            }
        }

        private async Task HandleClientAsync(TcpClient client)
        {
            using (client)
            {
                try
                {
                    using NetworkStream s = client.GetStream();
                    byte[] greet = new byte[2];
                    if (!await ReadExactAsync(s, greet, 2, _cts.Token) || greet[0] != 0x05) return;
                    byte[] methods = new byte[greet[1]];
                    if (!await ReadExactAsync(s, methods, methods.Length, _cts.Token)) return;

                    bool requireAuth = !string.IsNullOrEmpty(_expectedUser);
                    if (requireAuth)
                    {
                        if (!methods.Contains((byte)0x02))
                        {
                            await s.WriteAsync(new byte[] { 0x05, 0xFF }, _cts.Token);
                            return;
                        }
                        await s.WriteAsync(new byte[] { 0x05, 0x02 }, _cts.Token);

                        byte[] authVer = new byte[2];
                        if (!await ReadExactAsync(s, authVer, 2, _cts.Token)) return;
                        byte[] uBytes = new byte[authVer[1]];
                        if (!await ReadExactAsync(s, uBytes, uBytes.Length, _cts.Token)) return;
                        byte[] pLenBuf = new byte[1];
                        if (!await ReadExactAsync(s, pLenBuf, 1, _cts.Token)) return;
                        byte[] pBytes = new byte[pLenBuf[0]];
                        if (!await ReadExactAsync(s, pBytes, pBytes.Length, _cts.Token)) return;

                        string user = Encoding.ASCII.GetString(uBytes);
                        string pass = Encoding.ASCII.GetString(pBytes);
                        if (!string.Equals(user, _expectedUser, StringComparison.Ordinal)
                            || !string.Equals(pass, _expectedPass ?? string.Empty, StringComparison.Ordinal))
                        {
                            await s.WriteAsync(new byte[] { 0x01, 0x01 }, _cts.Token);
                            return;
                        }
                        await s.WriteAsync(new byte[] { 0x01, 0x00 }, _cts.Token);
                    }
                    else
                    {
                        await s.WriteAsync(new byte[] { 0x05, 0x00 }, _cts.Token);
                    }

                    byte[] req = new byte[4];
                    if (!await ReadExactAsync(s, req, 4, _cts.Token)) return;
                    byte cmd = req[1];
                    byte atyp = req[3];
                    if (atyp == 0x01) { var skip = new byte[6]; await ReadExactAsync(s, skip, 6, _cts.Token); }
                    else if (atyp == 0x03) { var lb = new byte[1]; await ReadExactAsync(s, lb, 1, _cts.Token); var skip = new byte[lb[0] + 2]; await ReadExactAsync(s, skip, skip.Length, _cts.Token); }
                    else if (atyp == 0x04) { var skip = new byte[18]; await ReadExactAsync(s, skip, 18, _cts.Token); }

                    if (cmd != 0x03)
                    {
                        await s.WriteAsync(new byte[] { 0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, _cts.Token);
                        return;
                    }

                    using var udpRelay = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
                    int relayPort = ((IPEndPoint)udpRelay.Client.LocalEndPoint!).Port;
                    byte[] rep =
                    {
                        0x05, 0x00, 0x00, 0x01,
                        127, 0, 0, 1,
                        (byte)(relayPort >> 8), (byte)(relayPort & 0xFF)
                    };
                    await s.WriteAsync(rep, _cts.Token);

                    using var sessionCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
                    Task udpTask = Task.Run(async () =>
                    {
                        while (!sessionCts.Token.IsCancellationRequested)
                        {
                            try
                            {
                                UdpReceiveResult pkt = await udpRelay.ReceiveAsync(sessionCts.Token);
                                var (host, port, payload) = ParseSocks5Udp(pkt.Buffer);
                                if (payload.Length == 0) continue;
                                Interlocked.Increment(ref _udpPacketsHandled);
                                byte[] replyPayload = _udpResponder(host, port, payload);
                                byte[] packed = Socks5Client.PackUdp(replyPayload, host, port);
                                await udpRelay.SendAsync(packed, packed.Length, pkt.RemoteEndPoint);
                            }
                            catch (OperationCanceledException) { break; }
                catch (SocketException) { break; }
                catch (ObjectDisposedException) { break; }
                        }
                    }, sessionCts.Token);

                    byte[] drain = new byte[64];
                    try
                    {
                        while (await s.ReadAsync(drain, sessionCts.Token) > 0) { }
                    }
                    catch (Exception ex) when (ex is OperationCanceledException or IOException or ObjectDisposedException)
                    {
                        AppLoggerService.Instance.Debug("Tests", $"MockSocks5Server control stream closed: {ex.Message}");
                    }
                    sessionCts.Cancel();
                    udpRelay.Close();
                    try { await udpTask; } catch (OperationCanceledException) { }
                }
                catch (Exception ex) when (ex is OperationCanceledException or SocketException or IOException or ObjectDisposedException)
                {
                    AppLoggerService.Instance.Debug("Tests", $"MockSocks5Server client ended: {ex.Message}");
                }
            }
        }

        private static async Task<bool> ReadExactAsync(NetworkStream s, byte[] buf, int count, CancellationToken token)
        {
            int total = 0;
            while (total < count)
            {
                int r = await s.ReadAsync(buf, total, count - total, token);
                if (r == 0) return false;
                total += r;
            }
            return true;
        }

        private static (string Host, int Port, byte[] Payload) ParseSocks5Udp(byte[] packet)
        {
            if (packet.Length < 7 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0)
                return ("", 0, Array.Empty<byte>());
            int offset = 3;
            byte atyp = packet[offset++];
            string host;
            if (atyp == 0x01)
            {
                host = new IPAddress(packet.AsSpan(offset, 4)).ToString();
                offset += 4;
            }
            else if (atyp == 0x03)
            {
                int len = packet[offset++];
                host = Encoding.ASCII.GetString(packet, offset, len);
                offset += len;
            }
            else if (atyp == 0x04)
            {
                host = new IPAddress(packet.AsSpan(offset, 16)).ToString();
                offset += 16;
            }
            else return ("", 0, Array.Empty<byte>());

            int port = (packet[offset] << 8) | packet[offset + 1];
            offset += 2;
            byte[] payload = new byte[packet.Length - offset];
            Buffer.BlockCopy(packet, offset, payload, 0, payload.Length);
            return (host, port, payload);
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            _listener.Stop();
            if (_acceptTask != null)
            {
                try { await _acceptTask; } catch (OperationCanceledException) { }
            }
            _cts.Dispose();
        }
    }
}
