using System.Net;
using System.Net.Sockets;
using System.Text;
using ProxyControl.Contracts;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Network.Service;
using ProxyControl.Policy;
using Xunit;

namespace ProxyControl.Tests;

public sealed class RealTrafficProxyTests
{
    [Fact]
    public async Task LocalPolicyProxyServer_Enforces_Real_Direct_Block_LanOnly_And_NoDirectFallback_On_Live_Tcp()
    {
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

        var evaluator = new PolicyEvaluator(policy);
        var blockedLog = new List<BlockedConnectionEventDto>();
        using var proxy = new LocalPolicyProxyServer(
            q => evaluator.Evaluate(q),
            new InMemoryDiagnosticSink(),
            onBlocked: ev => { lock (blockedLog) blockedLog.Add(ev); },
            bindAddress: IPAddress.Loopback,
            port: 0,
            allowHeaderAppOverride: true);
        proxy.Start();

        try
        {
            // 1. Allowed Direct HTTP request -> actually receives real bytes from backend!
            string okResp = await SendRawHttpAsync(proxy.ListeningPort,
                $"GET http://127.0.0.1:{backendPort}/test HTTP/1.1\r\nHost: 127.0.0.1:{backendPort}\r\nX-ProxyControl-App: browser.exe\r\nConnection: close\r\n\r\n");
            Assert.Contains("200 OK", okResp);
            Assert.Contains("HELLO_FROM_DIRECT_BACKEND", okResp);

            // 2. Explicitly Blocked domain -> 403 Forbidden + recorded in blocked log
            string blockResp = await SendRawHttpAsync(proxy.ListeningPort,
                "CONNECT blocked.invalid:443 HTTP/1.1\r\nHost: blocked.invalid:443\r\nX-ProxyControl-App: browser.exe\r\n\r\n");
            Assert.Contains("403 Forbidden", blockResp);
            Assert.Contains(blockedLog, e => e.AppId == "browser.exe" && e.Destination == "blocked.invalid");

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
            await proxy.StopAsync();
            backendCts.Cancel();
            backend.Stop();
            try { await backendTask; } catch { }
        }
    }

    private static async Task<string> SendRawHttpAsync(int port, string rawRequest)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port);
        using NetworkStream stream = client.GetStream();
        byte[] reqBytes = Encoding.ASCII.GetBytes(rawRequest);
        await stream.WriteAsync(reqBytes);

        using var ms = new MemoryStream();
        byte[] buf = new byte[4096];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        try
        {
            int n;
            while ((n = await stream.ReadAsync(buf, cts.Token)) > 0)
            {
                ms.Write(buf, 0, n);
            }
        }
        catch (OperationCanceledException)
        {
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }
}
