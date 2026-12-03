using System.Net;
using System.Net.Sockets;
using System.Text;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Network.Service;
using ProxyControl.Policy;
using Xunit;

namespace ProxyControl.Tests;

public sealed class RealProductionFeaturesTests
{
    [Fact]
    public async Task LocalPolicyProxyServer_Forwards_Real_Traffic_Through_Upstream_HttpConnect_Proxy()
    {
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

        // 2. Real upstream HTTP CONNECT proxy (using a second LocalPolicyProxyServer in Direct mode!)
        var upstreamPolicy = PolicyDocument.CreateEmpty() with
        {
            GlobalDefaultRoute = new RouteDecision(RouteAction.Direct)
        };
        var upstreamEval = new PolicyEvaluator(upstreamPolicy);
        using var upstreamProxy = new LocalPolicyProxyServer(q => upstreamEval.Evaluate(q), new InMemoryDiagnosticSink(), port: 0);
        upstreamProxy.Start();

        // 3. Front LocalPolicyProxyServer routing browser.exe -> Proxy(upstream)
        var upstreamProfile = new ProxyProfile("up-http", "UpstreamHTTP", ProfileProtocol.Http, "127.0.0.1", upstreamProxy.ListeningPort);
        var frontPolicy = PolicyDocument.CreateEmpty() with
        {
            Profiles = new[] { upstreamProfile },
            Apps = new[] { new AppPolicyEntry("browser.exe", "Browser", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "up-http")) }
        };
        var frontEval = new PolicyEvaluator(frontPolicy);
        var completed = new List<CompletedConnectionInfo>();
        using var frontProxy = new LocalPolicyProxyServer(
            q => frontEval.Evaluate(q),
            new InMemoryDiagnosticSink(),
            profileLookup: id => id == "up-http" ? upstreamProfile : null,
            onCompleted: c => { lock (completed) completed.Add(c); },
            port: 0,
            allowHeaderAppOverride: true);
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
            await frontProxy.StopAsync();
            await upstreamProxy.StopAsync();
            cts.Cancel();
            backend.Stop();
            try { await backendTask; } catch { }
        }
    }

    [Fact]
    public async Task LocalDnsProxyService_Drops_AAAA_Blocks_Domains_And_Caches_Answers()
    {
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

        using var dns = new LocalDnsProxyService(
            domain => domain == "blocked.test" ? RouteAction.Block : RouteAction.Direct,
            new IPEndPoint(IPAddress.Loopback, upstreamPort))
        {
            DisableIpv6Aaaa = true
        };
        dns.Start(port: 0);

        try
        {
            using var client = new UdpClient();
            var ep = new IPEndPoint(IPAddress.Loopback, dns.ListeningPort);

            // 1. AAAA query -> instant empty NOERROR (ANCOUNT=0, upstream NOT called)
            byte[] aaaaQuery = BuildDnsQuery(0x1234, "example.com", qtype: 28);
            await client.SendAsync(aaaaQuery, aaaaQuery.Length, ep);
            byte[] aaaaResp = (await client.ReceiveAsync()).Buffer;
            Assert.Equal(0, aaaaResp[3] & 0x0F); // NOERROR
            Assert.Equal(0, (aaaaResp[6] << 8) | aaaaResp[7]); // ANCOUNT=0
            Assert.Equal(0, upstreamQueries);

            // 2. Blocked domain -> NXDOMAIN (RCODE=3, upstream NOT called)
            byte[] blockQuery = BuildDnsQuery(0x1235, "blocked.test", qtype: 1);
            await client.SendAsync(blockQuery, blockQuery.Length, ep);
            byte[] blockResp = (await client.ReceiveAsync()).Buffer;
            Assert.Equal(3, blockResp[3] & 0x0F); // NXDOMAIN
            Assert.Equal(0, upstreamQueries);

            // 3. First A query -> hits upstream; second A query -> served from TTL cache!
            byte[] aQuery1 = BuildDnsQuery(0x2222, "example.com", qtype: 1);
            await client.SendAsync(aQuery1, aQuery1.Length, ep);
            byte[] aResp1 = (await client.ReceiveAsync()).Buffer;
            Assert.Equal(1, (aResp1[6] << 8) | aResp1[7]);
            Assert.Equal(1, upstreamQueries);

            byte[] aQuery2 = BuildDnsQuery(0x3333, "example.com", qtype: 1);
            await client.SendAsync(aQuery2, aQuery2.Length, ep);
            byte[] aResp2 = (await client.ReceiveAsync()).Buffer;
            Assert.Equal(0x33, aResp2[0]); // Transaction ID rewritten!
            Assert.Equal(0x33, aResp2[1]);
            Assert.Equal(1, upstreamQueries); // Still 1 -> served from cache!
            Assert.Equal(1, dns.CacheHits);
        }
        finally
        {
            await dns.StopAsync();
            cts.Cancel();
            mockUpstream.Close();
            try { await upstreamTask; } catch { }
        }
    }

    [Fact]
    public void TrafficHistoryStore_Records_Queries_And_Prunes_SqliteWal()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-sql-{Guid.NewGuid():N}");
        try
        {
            using var store = new TrafficHistoryStore(tempDir);
            store.Record(new CompletedConnectionInfo("chrome.exe", "example.com", 443, "Proxy", "p1", 1024, 512));
            store.Record(new CompletedConnectionInfo("curl.exe", "corp.local", 80, "Direct", null, 256, 128));

            var snap = store.GetSnapshot();
            Assert.Equal(2, snap.TotalConnections);
            Assert.Equal(1280, snap.TotalBytesDown);
            Assert.Equal(640, snap.TotalBytesUp);
            Assert.Equal(2, snap.RecentConnections.Count);
            Assert.Equal(0, store.PruneOlderThanDays(30));
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }
    }

    private static byte[] BuildDnsQuery(ushort id, string domain, ushort qtype)
    {
        using var ms = new MemoryStream();
        ms.Write(new byte[] { (byte)(id >> 8), (byte)(id & 0xFF), 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 });
        foreach (string label in domain.Split('.'))
        {
            byte[] b = Encoding.ASCII.GetBytes(label);
            ms.WriteByte((byte)b.Length);
            ms.Write(b);
        }
        ms.WriteByte(0);
        ms.Write(new byte[] { (byte)(qtype >> 8), (byte)(qtype & 0xFF), 0x00, 0x01 });
        return ms.ToArray();
    }

    private static byte[] BuildSimpleAResponse(byte[] query, byte[] ipv4, int ttlSeconds)
    {
        using var ms = new MemoryStream();
        byte[] hdr = (byte[])query.Clone();
        hdr[2] = 0x81; hdr[3] = 0x80; // QR=1, RD=1, RA=1, NOERROR
        hdr[6] = 0x00; hdr[7] = 0x01; // ANCOUNT=1
        ms.Write(hdr);
        // Answer: pointer to offset 12 (0xC00C), TYPE=A(1), CLASS=IN(1), TTL, RDLENGTH=4, IP
        ms.Write(new byte[] { 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01 });
        ms.Write(new byte[] { (byte)(ttlSeconds >> 24), (byte)(ttlSeconds >> 16), (byte)(ttlSeconds >> 8), (byte)(ttlSeconds & 0xFF) });
        ms.Write(new byte[] { 0x00, 0x04 });
        ms.Write(ipv4);
        return ms.ToArray();
    }
}
