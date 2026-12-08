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
            Apps = new[]
            {
                new AppPolicyEntry("lan-only.exe", "LanOnlyApp", Array.Empty<string>(), new RouteDecision(RouteAction.Direct, LanOnly: true)),
                new AppPolicyEntry("proxy-only.exe", "ProxyOnlyApp", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "p1"))
            },
            Rules = new[]
            {
                new PolicyRule("r-direct", RuleScopeKind.App, "browser.exe", DestinationMatchKind.ExactIp, "127.0.0.1", new RouteDecision(RouteAction.Direct)),
                new PolicyRule("r-block", RuleScopeKind.App, "browser.exe", DestinationMatchKind.ExactDomain, "blocked.invalid", new RouteDecision(RouteAction.Block))
            }
        };

        var store = new PolicyStore(tempDir);
        store.SaveEffective(policy);

        using INetworkCoordinator coordinator = new PolicyCoordinator(
            store,
            new NamedPipeIpcClient($"unused-fw-{Guid.NewGuid():N}", "Test", "4.0.0"),
            new InMemoryDiagnosticSink());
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

            // 4. Proxy-only app with unavailable upstream -> 502 Bad Gateway, ZERO Direct fallback!
            string proxyDownResp = await SendRawHttpAsync(proxy.ListeningPort,
                $"CONNECT 127.0.0.1:{backendPort} HTTP/1.1\r\nHost: 127.0.0.1:{backendPort}\r\nX-ProxyControl-App: proxy-only.exe\r\n\r\n");
            Assert.Contains("502 Bad Gateway", proxyDownResp);
            Assert.DoesNotContain("HELLO_FROM_DIRECT_BACKEND", proxyDownResp);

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
            try { await backendTask; } catch { }
            try { Directory.Delete(tempDir, recursive: true); } catch { }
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
            new InMemoryDiagnosticSink());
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

    private static async Task<string> SendRawHttpAsync(int port, string rawRequest)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port);
        client.ReceiveTimeout = 5000;
        using NetworkStream ns = client.GetStream();
        byte[] bytes = Encoding.ASCII.GetBytes(rawRequest);
        await ns.WriteAsync(bytes);

        using var ms = new MemoryStream();
        byte[] buf = new byte[4096];
        using var readCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            int n;
            while ((n = await ns.ReadAsync(buf, readCts.Token)) > 0)
            {
                ms.Write(buf, 0, n);
            }
        }
        catch
        {
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }
}
