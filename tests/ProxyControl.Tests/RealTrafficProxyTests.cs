using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using ProxyControl.Contracts;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Services;
using Xunit;

namespace ProxyControl.Tests;

public sealed class RealTrafficProxyTests
{
    [Fact]
    public async Task TcpProxyService_WithCoordinator_Enforces_Real_Direct_Block_LanOnly_And_NoDirectFallback_On_Live_Tcp()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-tcp-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        // Start a real local backend HTTP server on an ephemeral loopback port
        using var backend = new TcpListener(IPAddress.Loopback, 0);
        backend.Start();
        int backendPort = ((IPEndPoint)backend.LocalEndpoint).Port;
        int backendHits = 0;
        using var backendCts = new CancellationTokenSource();
        Task backendTask = Task.Run(async () =>
        {
            while (!backendCts.Token.IsCancellationRequested)
            {
                try
                {
                    using TcpClient c = await backend.AcceptTcpClientAsync(backendCts.Token);
                    Interlocked.Increment(ref backendHits);
                    using NetworkStream s = c.GetStream();
                    byte[] reqBuf = new byte[1024];
                    _ = await s.ReadAsync(reqBuf, backendCts.Token);
                    byte[] body = Encoding.UTF8.GetBytes("HELLO_FROM_DIRECT_BACKEND");
                    byte[] resp = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n");
                    await s.WriteAsync(resp, backendCts.Token);
                    await s.WriteAsync(body, backendCts.Token);
                }
                catch
                {
                    break;
                }
            }
        });

        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            Profiles = new[] { new ProxyProfile("p1", "DeadProxy", ProfileProtocol.Socks5, "127.0.0.1", 1, IsEnabled: true, HealthPolicy: ProxyHealthPolicy.ForceUse) },
            FirewallRules = new[]
            {
                new PolicyRule("fw-lan-only", RuleScopeKind.App, "lan-only.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct, LanOnly: true), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-proxy-only", RuleScopeKind.App, "proxy-only.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-browser", RuleScopeKind.App, "browser.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            Apps = new[]
            {
                new AppPolicyEntry("lan-only.exe", "LanOnlyApp", Array.Empty<string>(), new RouteDecision(RouteAction.Direct, LanOnly: true)),
                new AppPolicyEntry("proxy-only.exe", "ProxyOnlyApp", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "p1"))
            },
            ProxyRules = new[]
            {
                new PolicyRule("r-direct", RuleScopeKind.App, "browser.exe", DestinationMatchKind.ExactIp, "127.0.0.1", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r-block", RuleScopeKind.App, "browser.exe", DestinationMatchKind.ExactDomain, "blocked.invalid", new RouteDecision(RouteAction.Block), Origin: PolicyRuleOrigin.Proxy)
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
        var proxy = new TcpProxyService(monitor)
        {
            BindAddress = IPAddress.Loopback,
            LocalPort = 0,
            EnableSystemProxyManagement = false,
            AllowHeaderAppOverride = true
        };
        var logs = new List<ConnectionLog>();
        proxy.OnConnectionLog += log => { lock (logs) logs.Add(log); };
        proxy.AttachCoordinator(coordinator);
        proxy.UpdateConfig(new AppConfig { LocalProxyPort = 0, IsSystemProxyEnabled = false }, new List<ProxyItem>
        {
            new ProxyItem { Id = "p1", Name = "DeadProxy", IpAddress = "127.0.0.1", Port = 1, IsEnabled = true, Type = ProxyType.Socks5 }
        });
        proxy.Start();

        try
        {
            // 1. Allowed Direct HTTP request -> actually receives real bytes from backend!
            string okResp = await SendRawHttpAsync(proxy.ListeningPort,
                $"GET http://127.0.0.1:{backendPort}/test HTTP/1.1\r\nHost: 127.0.0.1:{backendPort}\r\nX-ProxyControl-App: browser.exe\r\nConnection: close\r\n\r\n");
            Assert.Contains("200 OK", okResp);
            Assert.Contains("HELLO_FROM_DIRECT_BACKEND", okResp);

            // 2. Explicitly Blocked domain -> 403 Forbidden
            string blockResp = await SendRawHttpAsync(proxy.ListeningPort,
                "CONNECT blocked.invalid:443 HTTP/1.1\r\nHost: blocked.invalid:443\r\nX-ProxyControl-App: browser.exe\r\n\r\n");
            Assert.Contains("403 Forbidden", blockResp);

            // 3. LAN-only app attempting Internet via local proxy endpoint -> 403 Forbidden (LanOnlyInternetBlocked)
            string lanResp = await SendRawHttpAsync(proxy.ListeningPort,
                "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nX-ProxyControl-App: lan-only.exe\r\n\r\n");
            Assert.Contains("403 Forbidden", lanResp);
            Assert.Contains("LanOnlyInternetBlocked", lanResp);

            // 4. Proxy-only app with unavailable upstream -> fail-closed (502 directly or tunnel closed by core), ZERO Direct fallback!
            string proxyConnectRaw = $"CONNECT 127.0.0.1:{backendPort} HTTP/1.1\r\nHost: 127.0.0.1:{backendPort}\r\nX-ProxyControl-App: proxy-only.exe\r\n\r\n";
            if (coordinator.GetActiveCoreSocksPort() is >= 1 and <= 65535)
            {
                using var proxyDownClient = new TcpClient();
                await proxyDownClient.ConnectAsync(IPAddress.Loopback, proxy.ListeningPort);
                using NetworkStream pds = proxyDownClient.GetStream();
                await pds.WriteAsync(Encoding.ASCII.GetBytes(proxyConnectRaw));

                byte[] hdrBuf = new byte[1024];
                int hdrRead = await pds.ReadAsync(hdrBuf).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
                string hdrText = Encoding.ASCII.GetString(hdrBuf, 0, hdrRead);
                Assert.Contains("200 Connection Established", hdrText);

                try
                {
                    await pds.WriteAsync(Encoding.ASCII.GetBytes($"GET / HTTP/1.1\r\nHost: 127.0.0.1:{backendPort}\r\nConnection: close\r\n\r\n"));
                }
                catch (IOException)
                {
                    // Expected when the core closes the tunnel immediately after failing to dial the dead upstream.
                }

                string tunnelBody = await ReadAvailableUtf8Async(pds);
                Assert.DoesNotContain("HELLO_FROM_DIRECT_BACKEND", tunnelBody);
                Assert.DoesNotContain("200 OK", tunnelBody);
            }
            else
            {
                string proxyDownResp = await SendRawHttpAsync(proxy.ListeningPort, proxyConnectRaw);
                Assert.Contains("502 Bad Gateway", proxyDownResp);
                Assert.DoesNotContain("HELLO_FROM_DIRECT_BACKEND", proxyDownResp);
            }

            Assert.Equal(1, Volatile.Read(ref backendHits));

            // 5. Unknown app (Default Deny) via SOCKS5 -> rejected with 0x02 (not allowed by ruleset)
            using var socksClient = new TcpClient();
            await socksClient.ConnectAsync(IPAddress.Loopback, proxy.ListeningPort);
            using NetworkStream ss = socksClient.GetStream();
            await ss.WriteAsync(new byte[] { 0x05, 0x01, 0x00 });
            byte[] greeting = new byte[2];
            Assert.Equal(2, await ss.ReadAsync(greeting));
            Assert.Equal(0x00, greeting[1]);

            byte[] connectReq = { 0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xBB };
            await ss.WriteAsync(connectReq);
            byte[] reply = new byte[10];
            Assert.Equal(10, await ss.ReadAsync(reply));
            Assert.Equal(0x02, reply[1]); // Connection not allowed by ruleset (Default Deny)
        }
        finally
        {
            proxy.Stop();
            backendCts.Cancel();
            backend.Stop();
            try { await backendTask; }
            catch (OperationCanceledException) { /* Expected on backend shutdown */ }
            catch (Exception ex) { AppLoggerService.Instance.Debug("Tests", $"Mock backend teardown warning: {ex.Message}"); }
            try { Directory.Delete(tempDir, recursive: true); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                AppLoggerService.Instance.Debug("Tests", $"Temp directory cleanup skipped ({tempDir}): {ex.Message}");
            }
        }
    }

    [Fact]
    public async Task TcpProxyService_DefaultDeny_FailClosed_When_Pid_Is_Unknown()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-tcp-pid-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        using var backend = new TcpListener(IPAddress.Loopback, 0);
        backend.Start();
        int backendPort = ((IPEndPoint)backend.LocalEndpoint).Port;

        // Policy in Default Deny (Normal) mode, with a Global Direct rule for 127.0.0.1
        // so that only fail-closed unknown-PID enforcement can block it.
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            Rules = new[]
            {
                new PolicyRule("r-global-direct", RuleScopeKind.Global, "*", DestinationMatchKind.ExactIp, "127.0.0.1", new RouteDecision(RouteAction.Direct))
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

        int proxyPort;
        using (var probe = new TcpListener(IPAddress.Loopback, 0))
        {
            probe.Start();
            proxyPort = ((IPEndPoint)probe.LocalEndpoint).Port;
        }

        var monitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
        var proxy = new TcpProxyService(monitor)
        {
            BindAddress = IPAddress.Loopback,
            LocalPort = proxyPort,
            EnableSystemProxyManagement = false,
            PidLookupOverride = _ => Task.FromResult(0)
        };
        var logs = new List<ConnectionLog>();
        proxy.OnConnectionLog += log => { lock (logs) logs.Add(log); };
        proxy.AttachCoordinator(coordinator);
        proxy.UpdateConfig(new AppConfig { LocalProxyPort = proxyPort, IsSystemProxyEnabled = false }, new List<ProxyItem>());
        proxy.Start();

        try
        {
            string resp = await SendRawHttpAsync(
                proxy.LocalPort,
                $"GET http://127.0.0.1:{backendPort}/test HTTP/1.1\r\nHost: 127.0.0.1:{backendPort}\r\n\r\n");

            Assert.Contains("403", resp);
            Assert.Contains("Unknown", resp, StringComparison.OrdinalIgnoreCase);

            lock (logs)
            {
                Assert.NotEmpty(logs);
                Assert.Contains(logs, l => l.Result != null && l.Result.Contains("UnknownPidFailClosed", StringComparison.Ordinal));
            }
        }
        finally
        {
            proxy.Stop();
            backend.Stop();
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task TcpProxyService_Socks5Connect_UnknownPid_BlocksWithUnknownPidFailClosed_InNormalMode()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-s5-pid-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        using var backend = new TcpListener(IPAddress.Loopback, 0);
        backend.Start();
        int backendPort = ((IPEndPoint)backend.LocalEndpoint).Port;

        // Global Direct rule for 127.0.0.1 in Normal mode so ONLY UnknownPidFailClosed can block it.
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            Rules = new[]
            {
                new PolicyRule("r-global-direct", RuleScopeKind.Global, "*", DestinationMatchKind.ExactIp, "127.0.0.1", new RouteDecision(RouteAction.Direct))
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
        var proxy = new TcpProxyService(monitor)
        {
            BindAddress = IPAddress.Loopback,
            LocalPort = 0,
            EnableSystemProxyManagement = false,
            PidLookupOverride = _ => Task.FromResult(0)
        };
        var logs = new List<ConnectionLog>();
        proxy.OnConnectionLog += log => { lock (logs) logs.Add(log); };
        proxy.AttachCoordinator(coordinator);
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

            byte portHi = (byte)(backendPort >> 8);
            byte portLo = (byte)(backendPort & 0xFF);
            byte[] connectReq = { 0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, portHi, portLo };
            await ss.WriteAsync(connectReq);

            byte[] reply = new byte[10];
            Assert.Equal(10, await ss.ReadAsync(reply));
            Assert.Equal(0x02, reply[1]); // Not allowed by ruleset (UnknownPidFailClosed)

            lock (logs)
            {
                Assert.Contains(logs, l => l.Result != null && l.Result.Contains("UnknownPidFailClosed", StringComparison.Ordinal));
            }
        }
        finally
        {
            proxy.Stop();
            backend.Stop();
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task TcpProxyService_WebRtcStun_DoesNotBypass_DefaultDeny_Or_UnknownPid()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-webrtc-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        // Normal (Default Deny) mode with NO rule for unlisted.exe, and a live mainProxy configured.
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal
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
        var proxy = new TcpProxyService(monitor)
        {
            BindAddress = IPAddress.Loopback,
            LocalPort = 0,
            EnableSystemProxyManagement = false,
            AllowHeaderAppOverride = true
        };
        proxy.AttachCoordinator(coordinator);
        proxy.UpdateConfig(
            new AppConfig { LocalProxyPort = 0, IsSystemProxyEnabled = false, IsWebRtcBlockingEnabled = true },
            new List<ProxyItem>
            {
                new ProxyItem { Id = "p1", Name = "MainProxy", IpAddress = "127.0.0.1", Port = 1, IsEnabled = true, Type = ProxyType.Socks5 }
            });
        proxy.Start();

        try
        {
            // 1. Unlisted app trying STUN/TURN must be blocked with 403 (Default Deny), NOT routed via proxy (which would return 502)
            string resp = await SendRawHttpAsync(
                proxy.ListeningPort,
                "CONNECT stun.l.google.com:19302 HTTP/1.1\r\nHost: stun.l.google.com:19302\r\nX-ProxyControl-App: unlisted.exe\r\n\r\n");
            Assert.Contains("403 Forbidden", resp);

            // 2. Unknown PID trying STUN/TURN must be blocked with 403 UnknownPidFailClosed
            proxy.PidLookupOverride = _ => Task.FromResult(0);
            proxy.AllowHeaderAppOverride = false;
            string unknownPidResp = await SendRawHttpAsync(
                proxy.ListeningPort,
                "CONNECT turn.example.com:3478 HTTP/1.1\r\nHost: turn.example.com:3478\r\n\r\n");
            Assert.Contains("403 Forbidden", unknownPidResp);
            Assert.Contains("UnknownPidFailClosed", unknownPidResp);
        }
        finally
        {
            proxy.Stop();
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task TcpProxyService_Socks5UdpAssociate_BlockedApp_Replies0x02()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-udp-blk-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        // Normal (Default Deny) mode with no rules -> any app requesting UDP ASSOCIATE "*" is blocked.
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal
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
        var proxy = new TcpProxyService(monitor)
        {
            BindAddress = IPAddress.Loopback,
            LocalPort = 0,
            EnableSystemProxyManagement = false
        };
        proxy.AttachCoordinator(coordinator);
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

            // CMD = 0x03 (UDP ASSOCIATE)
            byte[] udpAssocReq = { 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
            await ss.WriteAsync(udpAssocReq);

            byte[] reply = new byte[10];
            Assert.Equal(10, await ss.ReadAsync(reply).AsTask().WaitAsync(TimeSpan.FromSeconds(3)));
            Assert.Equal(0x02, reply[1]); // Not allowed by ruleset (NOT 0x00!)
        }
        finally
        {
            proxy.Stop();
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task TcpProxyService_Socks5UdpAssociate_ProxyRuleWithoutUdpRelay_DropsPacketFailClosed()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-udp-fc-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        // Local UDP sink to detect any forbidden Direct UDP fallback
        using var udpSink = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int sinkPort = ((IPEndPoint)udpSink.Client.LocalEndPoint!).Port;
        int receivedPackets = 0;
        using var sinkCts = new CancellationTokenSource();
        Task sinkTask = Task.Run(async () =>
        {
            while (!sinkCts.Token.IsCancellationRequested)
            {
                try
                {
                    _ = await udpSink.ReceiveAsync(sinkCts.Token);
                    Interlocked.Increment(ref receivedPackets);
                }
                catch (Exception ex) when (ex is OperationCanceledException or SocketException or IOException or ObjectDisposedException)
                {
                    AppLoggerService.Instance.Debug("Tests", $"Mock backend loop ended: {ex.Message}");
                    break;
                }
            }
        });

        // Legacy WhiteList mode: "*" is Direct (so UDP Associate succeeds with proxyUdpClient == null),
        // while 127.0.0.1 has an explicit Proxy rule pointing to an HTTP proxy (no SOCKS5 UDP relay).
        var monitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
        var proxy = new TcpProxyService(monitor)
        {
            BindAddress = IPAddress.Loopback,
            LocalPort = 0,
            EnableSystemProxyManagement = false
        };
        proxy.UpdateConfig(
            new AppConfig
            {
                LocalProxyPort = 0,
                IsSystemProxyEnabled = false,
                CurrentMode = RuleMode.WhiteList,
                WhiteListRules = new List<TrafficRule>
                {
                    new TrafficRule
                    {
                        IsEnabled = true,
                        Action = RuleAction.Proxy,
                        ProxyId = "http-only",
                        TargetApps = new List<string> { "*" },
                        TargetHosts = new List<string> { "127.0.0.1" }
                    }
                }
            },
            new List<ProxyItem>
            {
                new ProxyItem { Id = "http-only", Name = "HttpOnly", IpAddress = "127.0.0.1", Port = 1, IsEnabled = true, Type = ProxyType.Http }
            });
        proxy.Start();

        try
        {
            using var socksClient = new TcpClient();
            await socksClient.ConnectAsync(IPAddress.Loopback, proxy.ListeningPort);
            using NetworkStream ss = socksClient.GetStream();

            await ss.WriteAsync(new byte[] { 0x05, 0x01, 0x00 });
            byte[] greeting = new byte[2];
            Assert.Equal(2, await ss.ReadAsync(greeting));

            await ss.WriteAsync(new byte[] { 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0 });
            byte[] reply = new byte[10];
            Assert.Equal(10, await ss.ReadAsync(reply).AsTask().WaitAsync(TimeSpan.FromSeconds(3)));
            Assert.Equal(0x00, reply[1]);
            int relayPort = (reply[8] << 8) | reply[9];

            using var udpClient = new UdpClient();
            byte[] datagram = Socks5Client.PackUdp(Encoding.UTF8.GetBytes("MUST_NOT_LEAK_DIRECT"), "127.0.0.1", sinkPort);
            await udpClient.SendAsync(datagram, datagram.Length, new IPEndPoint(IPAddress.Loopback, relayPort));

            await Task.Delay(350);
            Assert.Equal(0, Volatile.Read(ref receivedPackets));
        }
        finally
        {
            proxy.Stop();
            sinkCts.Cancel();
            udpSink.Close();
            try { await sinkTask; } catch { }
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task TcpProxyService_Socks5UdpAssociate_ClosingTcpControlStream_ReleasesUdpSocketPromptly()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-udp-close-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        var monitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
        var proxy = new TcpProxyService(monitor)
        {
            BindAddress = IPAddress.Loopback,
            LocalPort = 0,
            EnableSystemProxyManagement = false
        };
        proxy.UpdateConfig(
            new AppConfig { LocalProxyPort = 0, IsSystemProxyEnabled = false, CurrentMode = RuleMode.WhiteList },
            new List<ProxyItem>());
        proxy.Start();

        try
        {
            int relayPort;
            using (var socksClient = new TcpClient())
            {
                await socksClient.ConnectAsync(IPAddress.Loopback, proxy.ListeningPort);
                using NetworkStream ss = socksClient.GetStream();

                await ss.WriteAsync(new byte[] { 0x05, 0x01, 0x00 });
                byte[] greeting = new byte[2];
                Assert.Equal(2, await ss.ReadAsync(greeting));

                await ss.WriteAsync(new byte[] { 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0 });
                byte[] reply = new byte[10];
                Assert.Equal(10, await ss.ReadAsync(reply).AsTask().WaitAsync(TimeSpan.FromSeconds(3)));
                Assert.Equal(0x00, reply[1]);
                relayPort = (reply[8] << 8) | reply[9];
                Assert.True(relayPort > 0);
                // Exiting 'using' closes the TCP control stream (read == 0 on server)
            }

            // Once TCP control stream closes, udpLoopTask MUST cancel and dispose localUdp promptly
            bool rebound = false;
            var deadline = DateTime.UtcNow.AddSeconds(2);
            while (DateTime.UtcNow < deadline)
            {
                try
                {
                    using var probe = new UdpClient(new IPEndPoint(IPAddress.Any, relayPort));
                    rebound = true;
                    break;
                }
                catch (SocketException)
                {
                    await Task.Delay(50);
                }
            }

            Assert.True(rebound, $"UDP relay port {relayPort} was not released after TCP control stream closed (udpLoopTask leaked).");
        }
        finally
        {
            proxy.Stop();
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task TcpProxyService_LegacyMode_MissingOrDisabledProxy_BlocksFailClosed_WithoutDirectFallback()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-legacy-fc-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        using var backend = new TcpListener(IPAddress.Loopback, 0);
        backend.Start();
        int backendPort = ((IPEndPoint)backend.LocalEndpoint).Port;
        int backendHits = 0;
        using var backendCts = new CancellationTokenSource();
        Task backendTask = Task.Run(async () =>
        {
            while (!backendCts.Token.IsCancellationRequested)
            {
                try
                {
                    using TcpClient c = await backend.AcceptTcpClientAsync(backendCts.Token);
                    Interlocked.Increment(ref backendHits);
                    using NetworkStream s = c.GetStream();
                    byte[] resp = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK");
                    await s.WriteAsync(resp, backendCts.Token);
                }
                catch (Exception ex) when (ex is OperationCanceledException or SocketException or IOException or ObjectDisposedException)
                {
                    AppLoggerService.Instance.Debug("Tests", $"Mock backend loop ended: {ex.Message}");
                    break;
                }
            }
        });

        var monitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
        var proxy = new TcpProxyService(monitor)
        {
            BindAddress = IPAddress.Loopback,
            LocalPort = 0,
            EnableSystemProxyManagement = false
        };

        try
        {
            // Case A: BlackList mode with NO enabled proxies -> must Block (403), NEVER Direct!
            proxy.UpdateConfig(
                new AppConfig { LocalProxyPort = 0, IsSystemProxyEnabled = false, CurrentMode = RuleMode.BlackList },
                new List<ProxyItem>
                {
                    new ProxyItem { Id = "p-disabled", Name = "Disabled", IpAddress = "127.0.0.1", Port = 1, IsEnabled = false, Type = ProxyType.Socks5 }
                });
            proxy.Start();

            string blackResp = await SendRawHttpAsync(
                proxy.ListeningPort,
                $"GET http://127.0.0.1:{backendPort}/test HTTP/1.1\r\nHost: 127.0.0.1:{backendPort}\r\nConnection: close\r\n\r\n");
            Assert.Contains("403 Forbidden", blackResp);

            // Case B: WhiteList mode with explicit Proxy rule pointing to disabled/missing ProxyId -> must Block (403), NEVER Direct!
            proxy.UpdateConfig(
                new AppConfig
                {
                    LocalProxyPort = 0,
                    IsSystemProxyEnabled = false,
                    CurrentMode = RuleMode.WhiteList,
                    WhiteListRules = new List<TrafficRule>
                    {
                        new TrafficRule
                        {
                            IsEnabled = true,
                            Action = RuleAction.Proxy,
                            ProxyId = "p-disabled",
                            TargetApps = new List<string> { "*" },
                            TargetHosts = new List<string> { "127.0.0.1" }
                        }
                    }
                },
                new List<ProxyItem>
                {
                    new ProxyItem { Id = "p-disabled", Name = "Disabled", IpAddress = "127.0.0.1", Port = 1, IsEnabled = false, Type = ProxyType.Socks5 },
                    new ProxyItem { Id = "p-other", Name = "OtherEnabled", IpAddress = "127.0.0.1", Port = 1, IsEnabled = true, Type = ProxyType.Socks5 }
                });

            string whiteResp = await SendRawHttpAsync(
                proxy.ListeningPort,
                $"GET http://127.0.0.1:{backendPort}/test HTTP/1.1\r\nHost: 127.0.0.1:{backendPort}\r\nConnection: close\r\n\r\n");
            Assert.Contains("403 Forbidden", whiteResp);
            Assert.Equal(0, Volatile.Read(ref backendHits));
        }
        finally
        {
            proxy.Stop();
            backendCts.Cancel();
            backend.Stop();
            try { await backendTask; }
            catch (OperationCanceledException) { /* Expected on backend shutdown */ }
            catch (Exception ex) { AppLoggerService.Instance.Debug("Tests", $"Mock backend teardown warning: {ex.Message}"); }
            try { Directory.Delete(tempDir, recursive: true); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                AppLoggerService.Instance.Debug("Tests", $"Temp directory cleanup skipped ({tempDir}): {ex.Message}");
            }
        }
    }

    [Fact]
    public async Task TcpProxyService_AllowHeaderAppOverride_ResolvesExplicitHeader_WhenPidLookupUnavailable_AndPreservesFailClosedWithoutValidHeader()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-hdr-ov-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        using var backend = new TcpListener(IPAddress.Loopback, 0);
        backend.Start();
        int backendPort = ((IPEndPoint)backend.LocalEndpoint).Port;
        using var backendCts = new CancellationTokenSource();
        Task backendTask = Task.Run(async () =>
        {
            while (!backendCts.Token.IsCancellationRequested)
            {
                try
                {
                    using TcpClient c = await backend.AcceptTcpClientAsync(backendCts.Token);
                    using NetworkStream s = c.GetStream();
                    byte[] reqBuf = new byte[1024];
                    _ = await s.ReadAsync(reqBuf, backendCts.Token);
                    byte[] body = Encoding.UTF8.GetBytes("HEADER_OVERRIDE_DIRECT_OK");
                    byte[] resp = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n");
                    await s.WriteAsync(resp, backendCts.Token);
                    await s.WriteAsync(body, backendCts.Token);
                }
                catch (Exception ex) when (ex is OperationCanceledException or SocketException or IOException or ObjectDisposedException)
                {
                    AppLoggerService.Instance.Debug("Tests", $"Mock backend loop ended: {ex.Message}");
                    break;
                }
            }
        });

        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-browser", RuleScopeKind.App, "browser.exe", DestinationMatchKind.ExactIp, "127.0.0.1", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("r-allow-browser", RuleScopeKind.App, "browser.exe", DestinationMatchKind.ExactIp, "127.0.0.1", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy)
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
        var proxy = new TcpProxyService(monitor)
        {
            BindAddress = IPAddress.Loopback,
            LocalPort = 0,
            EnableSystemProxyManagement = false,
            AllowHeaderAppOverride = true,
            PidLookupOverride = _ => Task.FromResult(0) // Simulate isolated environment where native PID lookup returns 0
        };
        proxy.AttachCoordinator(coordinator);
        proxy.UpdateConfig(new AppConfig { LocalProxyPort = 0, IsSystemProxyEnabled = false }, new List<ProxyItem>());
        proxy.Start();

        try
        {
            // 1. Explicit X-ProxyControl-App header with AllowHeaderAppOverride=true bypasses UnknownPidFailClosed and matches policy
            string allowedResp = await SendRawHttpAsync(
                proxy.ListeningPort,
                $"GET http://127.0.0.1:{backendPort}/test HTTP/1.1\r\nHost: 127.0.0.1:{backendPort}\r\nX-ProxyControl-App: browser.exe\r\nConnection: close\r\n\r\n");
            Assert.Contains("200 OK", allowedResp);
            Assert.Contains("HEADER_OVERRIDE_DIRECT_OK", allowedResp);

            // 2. Missing X-ProxyControl-App header with pid=0 MUST still fail-closed with UnknownPidFailClosed
            string missingHdrResp = await SendRawHttpAsync(
                proxy.ListeningPort,
                $"GET http://127.0.0.1:{backendPort}/test HTTP/1.1\r\nHost: 127.0.0.1:{backendPort}\r\nConnection: close\r\n\r\n");
            Assert.Contains("403 Forbidden", missingHdrResp);
            Assert.Contains("UnknownPidFailClosed", missingHdrResp);

            // 3. Explicit X-ProxyControl-App: Unknown with pid=0 MUST still fail-closed with UnknownPidFailClosed
            string unknownHdrResp = await SendRawHttpAsync(
                proxy.ListeningPort,
                $"GET http://127.0.0.1:{backendPort}/test HTTP/1.1\r\nHost: 127.0.0.1:{backendPort}\r\nX-ProxyControl-App: Unknown\r\nConnection: close\r\n\r\n");
            Assert.Contains("403 Forbidden", unknownHdrResp);
            Assert.Contains("UnknownPidFailClosed", unknownHdrResp);

            // 4. Production mode (AllowHeaderAppOverride=false) MUST ignore header and fail-closed with UnknownPidFailClosed
            proxy.AllowHeaderAppOverride = false;
            string prodResp = await SendRawHttpAsync(
                proxy.ListeningPort,
                $"GET http://127.0.0.1:{backendPort}/test HTTP/1.1\r\nHost: 127.0.0.1:{backendPort}\r\nX-ProxyControl-App: browser.exe\r\nConnection: close\r\n\r\n");
            Assert.Contains("403 Forbidden", prodResp);
            Assert.Contains("UnknownPidFailClosed", prodResp);
        }
        finally
        {
            proxy.Stop();
            backendCts.Cancel();
            backend.Stop();
            try { await backendTask; }
            catch (OperationCanceledException) { /* Expected on backend shutdown */ }
            catch (Exception ex) { AppLoggerService.Instance.Debug("Tests", $"Mock backend teardown warning: {ex.Message}"); }
            try { Directory.Delete(tempDir, recursive: true); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                AppLoggerService.Instance.Debug("Tests", $"Temp directory cleanup skipped ({tempDir}): {ex.Message}");
            }
        }
    }

    private static async Task<string> SendRawHttpAsync(int port, string rawRequest)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port);
        client.ReceiveTimeout = 5000;
        using NetworkStream ns = client.GetStream();
        byte[] bytes = Encoding.ASCII.GetBytes(rawRequest);
        await ns.WriteAsync(bytes);

        return await ReadAvailableUtf8Async(ns);
    }

    private static async Task<string> ReadAvailableUtf8Async(NetworkStream stream)
    {
        using var ms = new MemoryStream();
        byte[] buf = new byte[4096];
        using var readCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            int n;
            while ((n = await stream.ReadAsync(buf, readCts.Token)) > 0)
            {
                ms.Write(buf, 0, n);
            }
        }
        catch (OperationCanceledException)
        {
            // Stop waiting after the 5-second drain window if the peer keeps the socket open.
        }
        catch (IOException)
        {
            // Peer closed or reset the connection while draining available bytes.
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }
}
