using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ProxyControl.Models;
using ProxyControl.Services;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Ticket17dSilentDropTests
{
    [Fact]
    public async Task HttpConnect_UpstreamClosesImmediatelyWithZeroBytes_MarksHistoryErrorLogsAndNeverSends502()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-t17d-http-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        using var fakeUpstream = new TcpListener(IPAddress.Loopback, 0);
        fakeUpstream.Start();
        int upstreamPort = ((IPEndPoint)fakeUpstream.LocalEndpoint).Port;
        using var upstreamCts = new CancellationTokenSource();
        Task upstreamTask = Task.Run(async () =>
        {
            using TcpClient accepted = await fakeUpstream.AcceptTcpClientAsync(upstreamCts.Token);
            using NetworkStream ns = accepted.GetStream();
            byte[] reqBuf = new byte[4096];
            _ = await ns.ReadAsync(reqBuf, upstreamCts.Token);
            byte[] ok = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
            await ns.WriteAsync(ok, upstreamCts.Token);
            await ns.FlushAsync(upstreamCts.Token);
            // Immediately close with 0 tunnel payload bytes.
            accepted.Close();
        });

        using var logger = new AppLoggerService(Path.Combine(tempDir, "logs"));
        var logEntries = new ConcurrentQueue<LogEntry>();
        logger.EntryLogged += logEntries.Enqueue;

        var monitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
        var createdItems = new ConcurrentQueue<ConnectionHistoryItem>();
        monitor.ConnectionCreated += createdItems.Enqueue;

        var connectionLogs = new ConcurrentQueue<ConnectionLog>();
        var proxy = new TcpProxyService(monitor, logger)
        {
            BindAddress = IPAddress.Loopback,
            LocalPort = 0,
            EnableSystemProxyManagement = false,
            AllowHeaderAppOverride = true,
            PidLookupOverride = _ => Task.FromResult(0)
        };
        proxy.OnConnectionLog += connectionLogs.Enqueue;

        var upstreamProxy = new ProxyItem
        {
            Id = "core-http",
            Name = "Active Core",
            Type = ProxyType.Http,
            IpAddress = "127.0.0.1",
            Port = upstreamPort,
            IsEnabled = true
        };
        var cfg = new AppConfig
        {
            LocalProxyPort = 0,
            IsSystemProxyEnabled = false,
            CurrentMode = RuleMode.BlackList,
            DefaultProxyProfileId = upstreamProxy.Id
        };
        proxy.UpdateConfig(cfg, new List<ProxyItem> { upstreamProxy });
        proxy.Start();

        try
        {
            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, proxy.ListeningPort);
            using NetworkStream ns = client.GetStream();
            byte[] reqBytes = Encoding.ASCII.GetBytes(
                "CONNECT example.com:443 HTTP/1.1\r\n" +
                "Host: example.com:443\r\n" +
                "X-ProxyControl-App: C:\\Apps\\browser.exe\r\n\r\n");
            await ns.WriteAsync(reqBytes);

            using var respStream = new MemoryStream();
            var buf = new byte[4096];
            using var readCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            int read;
            while ((read = await ns.ReadAsync(buf, readCts.Token)) > 0)
            {
                respStream.Write(buf, 0, read);
            }

            string response = Encoding.ASCII.GetString(respStream.ToArray());
            Assert.StartsWith("HTTP/1.1 200 Connection Established\r\n\r\n", response, StringComparison.Ordinal);
            Assert.DoesNotContain("502", response, StringComparison.Ordinal);
            Assert.DoesNotContain("504", response, StringComparison.Ordinal);
            Assert.DoesNotContain("Bad Gateway", response, StringComparison.OrdinalIgnoreCase);

            await upstreamTask;
            await WaitUntilAsync(() =>
                createdItems.TryPeek(out var item)
                && string.Equals(item.Color, "#FF5555", StringComparison.OrdinalIgnoreCase)
                && connectionLogs.Any(l => l.Color == "#FF5555"),
                TimeSpan.FromSeconds(3));

            Assert.True(createdItems.TryPeek(out ConnectionHistoryItem? historyItem));
            Assert.NotNull(historyItem);
            Assert.Equal("#FF5555", historyItem!.Color);
            Assert.DoesNotContain("Active Core", historyItem.Status, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("Failed", historyItem.Status, StringComparison.OrdinalIgnoreCase);
            Assert.False(string.IsNullOrWhiteSpace(historyItem.Details));

            Assert.Contains(connectionLogs, l =>
                l.Host == "example.com"
                && string.Equals(l.Color, "#FF5555", StringComparison.OrdinalIgnoreCase)
                && l.Result.Contains("Failed", StringComparison.OrdinalIgnoreCase));

            Assert.Contains(logEntries, e =>
                e.Level is LogLevel.Warning or LogLevel.Error
                && e.Message.Contains("example.com", StringComparison.OrdinalIgnoreCase)
                && e.Message.Contains("0 byte", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            upstreamCts.Cancel();
            proxy.Stop();
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public async Task HttpConnect_UpstreamResetsAfter200WithZeroBytes_MarksHistoryErrorLogsAndNeverSends502()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-t17d-rst-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        using var fakeUpstream = new TcpListener(IPAddress.Loopback, 0);
        fakeUpstream.Start();
        int upstreamPort = ((IPEndPoint)fakeUpstream.LocalEndpoint).Port;
        using var upstreamCts = new CancellationTokenSource();
        Task upstreamTask = Task.Run(async () =>
        {
            using TcpClient accepted = await fakeUpstream.AcceptTcpClientAsync(upstreamCts.Token);
            using NetworkStream ns = accepted.GetStream();
            byte[] reqBuf = new byte[4096];
            _ = await ns.ReadAsync(reqBuf, upstreamCts.Token);
            byte[] ok = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
            await ns.WriteAsync(ok, upstreamCts.Token);
            await ns.FlushAsync(upstreamCts.Token);
            // Force TCP RST immediately after 200.
            accepted.Client.LingerState = new LingerOption(true, 0);
            accepted.Close();
        });

        using var logger = new AppLoggerService(Path.Combine(tempDir, "logs"));
        var logEntries = new ConcurrentQueue<LogEntry>();
        logger.EntryLogged += logEntries.Enqueue;

        var monitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
        var createdItems = new ConcurrentQueue<ConnectionHistoryItem>();
        monitor.ConnectionCreated += createdItems.Enqueue;

        var connectionLogs = new ConcurrentQueue<ConnectionLog>();
        var proxy = CreateProxy(monitor, logger, upstreamPort, connectionLogs.Enqueue);
        proxy.Start();

        try
        {
            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, proxy.ListeningPort);
            using NetworkStream ns = client.GetStream();
            byte[] reqBytes = Encoding.ASCII.GetBytes(
                "CONNECT reset.example.com:443 HTTP/1.1\r\n" +
                "Host: reset.example.com:443\r\n" +
                "X-ProxyControl-App: C:\\Apps\\browser.exe\r\n\r\n");
            await ns.WriteAsync(reqBytes);

            using var respStream = new MemoryStream();
            var buf = new byte[4096];
            using var readCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            try
            {
                int read;
                while ((read = await ns.ReadAsync(buf, readCts.Token)) > 0)
                {
                    respStream.Write(buf, 0, read);
                }
            }
            catch (IOException)
            {
                // Proxy may reset or close cleanly after upstream RST.
            }

            string response = Encoding.ASCII.GetString(respStream.ToArray());
            Assert.StartsWith("HTTP/1.1 200 Connection Established\r\n\r\n", response, StringComparison.Ordinal);
            Assert.DoesNotContain("502", response, StringComparison.Ordinal);
            Assert.DoesNotContain("504", response, StringComparison.Ordinal);
            Assert.DoesNotContain("Bad Gateway", response, StringComparison.OrdinalIgnoreCase);

            await upstreamTask;
            await WaitUntilAsync(() =>
                createdItems.TryPeek(out var item)
                && string.Equals(item.Color, "#FF5555", StringComparison.OrdinalIgnoreCase)
                && connectionLogs.Any(l => l.Color == "#FF5555"),
                TimeSpan.FromSeconds(3));

            Assert.True(createdItems.TryPeek(out ConnectionHistoryItem? historyItem));
            Assert.Equal("#FF5555", historyItem!.Color);
            Assert.Contains("Failed", historyItem.Status, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("Active Core", historyItem.Status, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(connectionLogs, l =>
                l.Host == "reset.example.com"
                && string.Equals(l.Color, "#FF5555", StringComparison.OrdinalIgnoreCase)
                && l.Result.Contains("Failed", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(logEntries, e =>
                e.Level is LogLevel.Warning or LogLevel.Error
                && e.Message.Contains("reset.example.com", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            upstreamCts.Cancel();
            proxy.Stop();
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public async Task Socks5Connect_UpstreamClosesImmediatelyWithZeroBytes_MarksHistoryErrorLogsAndDoesNotWriteFailRep()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-t17d-socks5-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        using var fakeUpstream = new TcpListener(IPAddress.Loopback, 0);
        fakeUpstream.Start();
        int upstreamPort = ((IPEndPoint)fakeUpstream.LocalEndpoint).Port;
        using var upstreamCts = new CancellationTokenSource();
        Task upstreamTask = Task.Run(async () =>
        {
            using TcpClient accepted = await fakeUpstream.AcceptTcpClientAsync(upstreamCts.Token);
            using NetworkStream ns = accepted.GetStream();
            byte[] reqBuf = new byte[4096];
            _ = await ns.ReadAsync(reqBuf, upstreamCts.Token);
            byte[] ok = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
            await ns.WriteAsync(ok, upstreamCts.Token);
            await ns.FlushAsync(upstreamCts.Token);
            accepted.Close();
        });

        using var logger = new AppLoggerService(Path.Combine(tempDir, "logs"));
        var logEntries = new ConcurrentQueue<LogEntry>();
        logger.EntryLogged += logEntries.Enqueue;

        var monitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
        var createdItems = new ConcurrentQueue<ConnectionHistoryItem>();
        monitor.ConnectionCreated += createdItems.Enqueue;

        var connectionLogs = new ConcurrentQueue<ConnectionLog>();
        var proxy = CreateProxy(monitor, logger, upstreamPort, connectionLogs.Enqueue);
        proxy.Start();

        try
        {
            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, proxy.ListeningPort);
            using NetworkStream ns = client.GetStream();

            // SOCKS5 greeting (no auth)
            await ns.WriteAsync(new byte[] { 0x05, 0x01, 0x00 });
            byte[] methodReply = new byte[2];
            int methodRead = await ns.ReadAsync(methodReply);
            Assert.Equal(2, methodRead);
            Assert.Equal(0x05, methodReply[0]);
            Assert.Equal(0x00, methodReply[1]);

            // SOCKS5 CONNECT to socks-drop.example.com:443
            byte[] hostBytes = Encoding.ASCII.GetBytes("socks-drop.example.com");
            var req = new List<byte> { 0x05, 0x01, 0x00, 0x03, (byte)hostBytes.Length };
            req.AddRange(hostBytes);
            req.Add(0x01); // port 443 hi
            req.Add(0xBB); // port 443 lo
            await ns.WriteAsync(req.ToArray());

            using var respStream = new MemoryStream();
            var buf = new byte[256];
            using var readCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            int read;
            while ((read = await ns.ReadAsync(buf, readCts.Token)) > 0)
            {
                respStream.Write(buf, 0, read);
            }

            byte[] reply = respStream.ToArray();
            // Must contain ONLY the single 10-byte success reply (0x05 0x00 ...), no appended failRep.
            Assert.Equal(10, reply.Length);
            Assert.Equal(0x05, reply[0]);
            Assert.Equal(0x00, reply[1]);

            await upstreamTask;
            await WaitUntilAsync(() =>
                createdItems.TryPeek(out var item)
                && string.Equals(item.Color, "#FF5555", StringComparison.OrdinalIgnoreCase)
                && connectionLogs.Any(l => l.Color == "#FF5555"),
                TimeSpan.FromSeconds(3));

            Assert.True(createdItems.TryPeek(out ConnectionHistoryItem? historyItem));
            Assert.Equal("#FF5555", historyItem!.Color);
            Assert.Contains("Failed", historyItem.Status, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(connectionLogs, l =>
                l.Host == "socks-drop.example.com"
                && string.Equals(l.Color, "#FF5555", StringComparison.OrdinalIgnoreCase)
                && l.Result.Contains("Failed", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(logEntries, e =>
                e.Level is LogLevel.Warning or LogLevel.Error
                && e.Message.Contains("socks-drop.example.com", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            upstreamCts.Cancel();
            proxy.Stop();
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public async Task HttpConnect_UpstreamSendsLeftoverPayloadThenCloses_StaysGreenNotMarkedAsError()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-t17d-ok-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        using var fakeUpstream = new TcpListener(IPAddress.Loopback, 0);
        fakeUpstream.Start();
        int upstreamPort = ((IPEndPoint)fakeUpstream.LocalEndpoint).Port;
        using var upstreamCts = new CancellationTokenSource();
        Task upstreamTask = Task.Run(async () =>
        {
            using TcpClient accepted = await fakeUpstream.AcceptTcpClientAsync(upstreamCts.Token);
            using NetworkStream ns = accepted.GetStream();
            byte[] reqBuf = new byte[4096];
            _ = await ns.ReadAsync(reqBuf, upstreamCts.Token);
            byte[] combined = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\nHELLO");
            await ns.WriteAsync(combined, upstreamCts.Token);
            await ns.FlushAsync(upstreamCts.Token);
            accepted.Close();
        });

        using var logger = new AppLoggerService(Path.Combine(tempDir, "logs"));
        var monitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
        var createdItems = new ConcurrentQueue<ConnectionHistoryItem>();
        monitor.ConnectionCreated += createdItems.Enqueue;

        var connectionLogs = new ConcurrentQueue<ConnectionLog>();
        var proxy = CreateProxy(monitor, logger, upstreamPort, connectionLogs.Enqueue);
        proxy.Start();

        try
        {
            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, proxy.ListeningPort);
            using NetworkStream ns = client.GetStream();
            byte[] reqBytes = Encoding.ASCII.GetBytes(
                "CONNECT ok.example.com:443 HTTP/1.1\r\n" +
                "Host: ok.example.com:443\r\n" +
                "X-ProxyControl-App: C:\\Apps\\browser.exe\r\n\r\n");
            await ns.WriteAsync(reqBytes);

            using var respStream = new MemoryStream();
            var buf = new byte[4096];
            using var readCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            int read;
            while ((read = await ns.ReadAsync(buf, readCts.Token)) > 0)
            {
                respStream.Write(buf, 0, read);
            }

            string response = Encoding.ASCII.GetString(respStream.ToArray());
            Assert.Equal("HTTP/1.1 200 Connection Established\r\n\r\nHELLO", response);

            await upstreamTask;
            await Task.Delay(150);

            Assert.True(createdItems.TryPeek(out ConnectionHistoryItem? historyItem));
            Assert.Equal("#55FF55", historyItem!.Color);
            Assert.Contains("Active Core", historyItem.Status, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(connectionLogs, l => string.Equals(l.Color, "#FF5555", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            upstreamCts.Cancel();
            proxy.Stop();
            TryDeleteDir(tempDir);
        }
    }

    private static TcpProxyService CreateProxy(
        TrafficMonitorService monitor,
        AppLoggerService logger,
        int upstreamPort,
        Action<ConnectionLog> onConnectionLog)
    {
        var proxy = new TcpProxyService(monitor, logger)
        {
            BindAddress = IPAddress.Loopback,
            LocalPort = 0,
            EnableSystemProxyManagement = false,
            AllowHeaderAppOverride = true,
            PidLookupOverride = _ => Task.FromResult(0)
        };
        proxy.OnConnectionLog += onConnectionLog;

        var upstreamProxy = new ProxyItem
        {
            Id = "core-http",
            Name = "Active Core",
            Type = ProxyType.Http,
            IpAddress = "127.0.0.1",
            Port = upstreamPort,
            IsEnabled = true
        };
        var cfg = new AppConfig
        {
            LocalProxyPort = 0,
            IsSystemProxyEnabled = false,
            CurrentMode = RuleMode.BlackList,
            DefaultProxyProfileId = upstreamProxy.Id
        };
        proxy.UpdateConfig(cfg, new List<ProxyItem> { upstreamProxy });
        return proxy;
    }

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        DateTime deadline = DateTime.UtcNow + timeout;
        while (DateTime.UtcNow < deadline)
        {
            if (condition()) return;
            await Task.Delay(25);
        }
    }

    private static void TryDeleteDir(string dir)
    {
        try
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
        catch
        {
            // Best-effort temp cleanup in tests.
        }
    }
}
