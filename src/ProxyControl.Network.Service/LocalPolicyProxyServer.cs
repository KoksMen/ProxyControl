using System.Net;
using System.Net.Sockets;
using System.Text;
using ProxyControl.Contracts;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;

namespace ProxyControl.Network.Service;

public sealed record CompletedConnectionInfo(
    string AppId,
    string Destination,
    int Port,
    string Action,
    string? ProfileId,
    long BytesDown,
    long BytesUp);

/// <summary>
/// Real local HTTP CONNECT / SOCKS5 proxy server inside ProxyControl.Network.Service.
/// Enforces PolicyCoordinator decisions (Direct / Proxy / Block / BlockOverlay / LAN-only)
/// on every live connection, resolves real Windows process names via GetExtendedTcpTable,
/// forwards Proxy routes via UpstreamProxyForwarder, and NEVER falls back to Direct on proxy failure.
/// </summary>
public sealed class LocalPolicyProxyServer : IDisposable
{
    private readonly Func<ConnectionQuery, PolicyEvaluationResult> _evaluator;
    private readonly Func<string, ProxyProfile?>? _profileLookup;
    private readonly Func<int?>? _localCoreSocksPortProvider;
    private readonly Action<BlockedConnectionEventDto>? _onBlocked;
    private readonly Action<CompletedConnectionInfo>? _onCompleted;
    private readonly InMemoryDiagnosticSink _diagnostics;
    private readonly ProcessAttributionHelper _processAttribution = new();
    private readonly IPAddress _bindAddress;
    private readonly int _requestedPort;
    private readonly bool _allowHeaderAppOverride;
    private TcpListener? _listener;
    private CancellationTokenSource? _cts;
    private Task? _acceptTask;
    private bool _disposed;

    public LocalPolicyProxyServer(
        Func<ConnectionQuery, PolicyEvaluationResult> evaluator,
        InMemoryDiagnosticSink diagnostics,
        Func<string, ProxyProfile?>? profileLookup = null,
        Func<int?>? localCoreSocksPortProvider = null,
        Action<BlockedConnectionEventDto>? onBlocked = null,
        Action<CompletedConnectionInfo>? onCompleted = null,
        IPAddress? bindAddress = null,
        int port = 10808,
        bool allowHeaderAppOverride = false)
    {
        _evaluator = evaluator ?? throw new ArgumentNullException(nameof(evaluator));
        _diagnostics = diagnostics ?? throw new ArgumentNullException(nameof(diagnostics));
        _profileLookup = profileLookup;
        _localCoreSocksPortProvider = localCoreSocksPortProvider;
        _onBlocked = onBlocked;
        _onCompleted = onCompleted;
        _bindAddress = bindAddress ?? IPAddress.Loopback;
        _requestedPort = port;
        _allowHeaderAppOverride = allowHeaderAppOverride;
    }

    public int ListeningPort => ((IPEndPoint?)_listener?.LocalEndpoint)?.Port ?? _requestedPort;
    public bool IsRunning => _listener != null && _cts is { IsCancellationRequested: false };

    public void Start()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_listener != null) return;

        _listener = new TcpListener(_bindAddress, _requestedPort);
        _listener.Start();
        _cts = new CancellationTokenSource();
        _acceptTask = Task.Run(() => AcceptLoopAsync(_cts.Token), _cts.Token);
        _diagnostics.Record("Info", "LocalPolicyProxy", "startup", $"Local policy proxy listening on {_bindAddress}:{ListeningPort}.");
    }

    public async Task StopAsync()
    {
        if (_cts == null) return;
        _cts.Cancel();
        try { _listener?.Stop(); } catch { }
        if (_acceptTask != null)
        {
            try { await _acceptTask.ConfigureAwait(false); } catch { }
        }
        _cts.Dispose();
        _cts = null;
        _listener = null;
        _acceptTask = null;
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _listener != null)
        {
            try
            {
                TcpClient client = await _listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                _ = Task.Run(() => HandleClientAsync(client, ct), ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (Exception ex)
            {
                _diagnostics.Record("Warning", "LocalPolicyProxy", "accept", ex.Message);
            }
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        {
            client.NoDelay = true;
            int clientPort = ((IPEndPoint?)client.Client.RemoteEndPoint)?.Port ?? 0;
            string resolvedProcess = clientPort > 0
                ? _processAttribution.ResolveProcessNameByLocalPort(clientPort)
                : "unknown.exe";

            using NetworkStream stream = client.GetStream();
            byte[] peek = new byte[1];
            int read = await stream.ReadAsync(peek, 0, 1, ct).ConfigureAwait(false);
            if (read == 0) return;

            if (peek[0] == 0x05)
            {
                await HandleSocks5Async(stream, resolvedProcess, ct).ConfigureAwait(false);
            }
            else
            {
                await HandleHttpAsync(stream, peek[0], resolvedProcess, ct).ConfigureAwait(false);
            }
        }
    }

    private async Task HandleHttpAsync(NetworkStream clientStream, byte firstByte, string resolvedProcess, CancellationToken ct)
    {
        using var headerMs = new MemoryStream();
        headerMs.WriteByte(firstByte);
        byte[] buf = new byte[4096];
        int headerEnd = -1;

        while (headerMs.Length < 16384)
        {
            int n = await clientStream.ReadAsync(buf, 0, buf.Length, ct).ConfigureAwait(false);
            if (n == 0) return;
            headerMs.Write(buf, 0, n);
            byte[] arr = headerMs.ToArray();
            headerEnd = FindHeaderEnd(arr);
            if (headerEnd >= 0) break;
        }

        if (headerEnd < 0)
        {
            await WriteHttpStatusAsync(clientStream, "400 Bad Request", "Malformed HTTP request.", ct).ConfigureAwait(false);
            return;
        }

        byte[] allBytes = headerMs.ToArray();
        string headerText = Encoding.ASCII.GetString(allBytes, 0, headerEnd);
        int leftoverOffset = headerEnd + 4;
        ReadOnlyMemory<byte> leftover = leftoverOffset < allBytes.Length
            ? allBytes.AsMemory(leftoverOffset)
            : ReadOnlyMemory<byte>.Empty;

        string[] lines = headerText.Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        if (lines.Length == 0) return;

        string[] parts = lines[0].Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2) return;

        string method = parts[0];
        string target = parts[1];
        string appId = _allowHeaderAppOverride
            ? (ExtractHeader(lines, "X-ProxyControl-App") ?? resolvedProcess)
            : resolvedProcess;

        string targetHost;
        int targetPort;
        bool isConnect = method.Equals("CONNECT", StringComparison.OrdinalIgnoreCase);

        if (isConnect)
        {
            if (!TrySplitHostPort(target, 443, out targetHost, out targetPort))
            {
                await WriteHttpStatusAsync(clientStream, "400 Bad Request", "Invalid CONNECT authority.", ct).ConfigureAwait(false);
                return;
            }
        }
        else if (Uri.TryCreate(target, UriKind.Absolute, out Uri? absUri))
        {
            targetHost = absUri.Host;
            targetPort = absUri.Port;
        }
        else
        {
            string? hostHeader = ExtractHeader(lines, "Host");
            if (string.IsNullOrWhiteSpace(hostHeader) || !TrySplitHostPort(hostHeader!, 80, out targetHost, out targetPort))
            {
                await WriteHttpStatusAsync(clientStream, "400 Bad Request", "Missing Host header.", ct).ConfigureAwait(false);
                return;
            }
        }

        NetworkZone zone = ClassifyZone(targetHost);
        PolicyEvaluationResult decision = _evaluator(new ConnectionQuery(appId, targetHost, zone, ViaLocalProxyEndpoint: true));

        if (decision.Action == RouteAction.Block)
        {
            _onBlocked?.Invoke(new BlockedConnectionEventDto
            {
                TimestampUtc = DateTimeOffset.UtcNow,
                AppId = appId,
                Destination = targetHost,
                Port = targetPort,
                Protocol = "TCP",
                Transport = decision.EffectiveTransport.ToString(),
                ReasonCode = decision.ReasonCode,
                Explanation = decision.Explanation
            });
            await WriteHttpStatusAsync(clientStream, "403 Forbidden", $"Blocked by ProxyControl NEXT: {decision.ReasonCode}", ct).ConfigureAwait(false);
            return;
        }

        if (decision.Action == RouteAction.Direct)
        {
            using var remote = new TcpClient { NoDelay = true };
            try
            {
                using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                connectCts.CancelAfter(TimeSpan.FromSeconds(5));
                await remote.ConnectAsync(targetHost, targetPort, connectCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                await WriteHttpStatusAsync(clientStream, "504 Gateway Timeout", "Direct connection timed out.", ct).ConfigureAwait(false);
                return;
            }
            catch (Exception ex)
            {
                await WriteHttpStatusAsync(clientStream, "502 Bad Gateway", SecretSanitizer.Sanitize($"Direct connection failed: {ex.Message}"), ct).ConfigureAwait(false);
                return;
            }

            using NetworkStream remoteStream = remote.GetStream();
            if (isConnect)
            {
                byte[] ok = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                await clientStream.WriteAsync(ok, ct).ConfigureAwait(false);
                if (!leftover.IsEmpty)
                {
                    await remoteStream.WriteAsync(leftover, ct).ConfigureAwait(false);
                }
            }
            else
            {
                await remoteStream.WriteAsync(allBytes, ct).ConfigureAwait(false);
            }

            var (bytesDown, bytesUp) = await BridgeAsync(clientStream, remoteStream, ct).ConfigureAwait(false);
            _onCompleted?.Invoke(new CompletedConnectionInfo(appId, targetHost, targetPort, "Direct", null, bytesDown, bytesUp));
            return;
        }

        // RouteAction.Proxy: Forward through UpstreamProxyForwarder (SOCKS5 / HTTP / HTTPS / managed core).
        // NEVER fall back to Direct on failure!
        ProxyProfile? upstreamProfile = decision.ProfileId != null ? _profileLookup?.Invoke(decision.ProfileId) : null;
        if (upstreamProfile == null)
        {
            await WriteHttpStatusAsync(clientStream, "502 Bad Gateway", $"Proxy route '{decision.ProfileId}' upstream unavailable (Direct fallback forbidden).", ct).ConfigureAwait(false);
            return;
        }

        try
        {
            var (upClient, upStream, upLeftover) = await UpstreamProxyForwarder.ConnectAsync(
                upstreamProfile,
                targetHost,
                targetPort,
                _localCoreSocksPortProvider?.Invoke(),
                ct).ConfigureAwait(false);

            using (upClient)
            using (upStream)
            {
                if (isConnect)
                {
                    byte[] ok = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                    await clientStream.WriteAsync(ok, ct).ConfigureAwait(false);
                    if (!leftover.IsEmpty) await upStream.WriteAsync(leftover, ct).ConfigureAwait(false);
                    if (!upLeftover.IsEmpty) await clientStream.WriteAsync(upLeftover, ct).ConfigureAwait(false);
                }
                else
                {
                    await upStream.WriteAsync(allBytes, ct).ConfigureAwait(false);
                    if (!upLeftover.IsEmpty) await clientStream.WriteAsync(upLeftover, ct).ConfigureAwait(false);
                }

                var (bytesDown, bytesUp) = await BridgeAsync(clientStream, upStream, ct).ConfigureAwait(false);
                _onCompleted?.Invoke(new CompletedConnectionInfo(appId, targetHost, targetPort, "Proxy", upstreamProfile.ProfileId, bytesDown, bytesUp));
            }
        }
        catch (OperationCanceledException)
        {
            await WriteHttpStatusAsync(clientStream, "504 Gateway Timeout", "Upstream proxy timed out (Direct fallback forbidden).", ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            await WriteHttpStatusAsync(clientStream, "502 Bad Gateway", SecretSanitizer.Sanitize($"Upstream proxy failed (Direct fallback forbidden): {ex.Message}"), ct).ConfigureAwait(false);
        }
    }

    private async Task HandleSocks5Async(NetworkStream clientStream, string resolvedProcess, CancellationToken ct)
    {
        byte[] header = new byte[1];
        if (await clientStream.ReadAsync(header, 0, 1, ct).ConfigureAwait(false) != 1) return;
        int nMethods = header[0];
        byte[] methods = new byte[nMethods];
        if (await ReadExactAsync(clientStream, methods, ct).ConfigureAwait(false) != nMethods) return;

        // NoAuth (0x00)
        await clientStream.WriteAsync(new byte[] { 0x05, 0x00 }, ct).ConfigureAwait(false);

        byte[] req = new byte[4];
        if (await ReadExactAsync(clientStream, req, ct).ConfigureAwait(false) != 4) return;
        if (req[1] != 0x01) // Only CONNECT supported in this handler
        {
            await clientStream.WriteAsync(new byte[] { 0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, ct).ConfigureAwait(false);
            return;
        }

        string host;
        switch (req[3])
        {
            case 0x01:
                byte[] ip4 = new byte[4];
                if (await ReadExactAsync(clientStream, ip4, ct).ConfigureAwait(false) != 4) return;
                host = new IPAddress(ip4).ToString();
                break;
            case 0x03:
                byte[] lenBuf = new byte[1];
                if (await ReadExactAsync(clientStream, lenBuf, ct).ConfigureAwait(false) != 1) return;
                byte[] domBuf = new byte[lenBuf[0]];
                if (await ReadExactAsync(clientStream, domBuf, ct).ConfigureAwait(false) != lenBuf[0]) return;
                host = Encoding.ASCII.GetString(domBuf);
                break;
            case 0x04:
                byte[] ip6 = new byte[16];
                if (await ReadExactAsync(clientStream, ip6, ct).ConfigureAwait(false) != 16) return;
                host = new IPAddress(ip6).ToString();
                break;
            default:
                await clientStream.WriteAsync(new byte[] { 0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, ct).ConfigureAwait(false);
                return;
        }

        byte[] portBuf = new byte[2];
        if (await ReadExactAsync(clientStream, portBuf, ct).ConfigureAwait(false) != 2) return;
        int port = (portBuf[0] << 8) | portBuf[1];

        PolicyEvaluationResult decision = _evaluator(new ConnectionQuery(resolvedProcess, host, ClassifyZone(host), ViaLocalProxyEndpoint: true));
        if (decision.Action == RouteAction.Block)
        {
            _onBlocked?.Invoke(new BlockedConnectionEventDto
            {
                TimestampUtc = DateTimeOffset.UtcNow,
                AppId = resolvedProcess,
                Destination = host,
                Port = port,
                Protocol = "SOCKS5",
                Transport = decision.EffectiveTransport.ToString(),
                ReasonCode = decision.ReasonCode,
                Explanation = decision.Explanation
            });
            await clientStream.WriteAsync(new byte[] { 0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, ct).ConfigureAwait(false);
            return;
        }

        if (decision.Action == RouteAction.Direct)
        {
            using var remote = new TcpClient { NoDelay = true };
            try
            {
                await remote.ConnectAsync(host, port, ct).ConfigureAwait(false);
            }
            catch
            {
                await clientStream.WriteAsync(new byte[] { 0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, ct).ConfigureAwait(false);
                return;
            }

            await clientStream.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, ct).ConfigureAwait(false);
            var (down, up) = await BridgeAsync(clientStream, remote.GetStream(), ct).ConfigureAwait(false);
            _onCompleted?.Invoke(new CompletedConnectionInfo(resolvedProcess, host, port, "Direct", null, down, up));
            return;
        }

        ProxyProfile? upstreamProfile = decision.ProfileId != null ? _profileLookup?.Invoke(decision.ProfileId) : null;
        if (upstreamProfile == null)
        {
            await clientStream.WriteAsync(new byte[] { 0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, ct).ConfigureAwait(false);
            return;
        }

        try
        {
            var (upClient, upStream, upLeftover) = await UpstreamProxyForwarder.ConnectAsync(
                upstreamProfile, host, port, _localCoreSocksPortProvider?.Invoke(), ct).ConfigureAwait(false);
            using (upClient)
            using (upStream)
            {
                await clientStream.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, ct).ConfigureAwait(false);
                if (!upLeftover.IsEmpty) await clientStream.WriteAsync(upLeftover, ct).ConfigureAwait(false);
                var (down, up) = await BridgeAsync(clientStream, upStream, ct).ConfigureAwait(false);
                _onCompleted?.Invoke(new CompletedConnectionInfo(resolvedProcess, host, port, "Proxy", upstreamProfile.ProfileId, down + upLeftover.Length, up));
            }
        }
        catch
        {
            await clientStream.WriteAsync(new byte[] { 0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }, ct).ConfigureAwait(false);
        }
    }

    private static async Task<(long BytesDown, long BytesUp)> BridgeAsync(Stream client, Stream remote, CancellationToken ct)
    {
        // Support TCP half-close: propagate EOF via Shutdown(Send) instead of aborting the opposite direction
        Task<long> upTask = CopyHalfAsync(client, remote, ct);
        Task<long> downTask = CopyHalfAsync(remote, client, ct);
        await Task.WhenAll(upTask, downTask).ConfigureAwait(false);
        return (downTask.Result, upTask.Result);
    }

    private static async Task<long> CopyHalfAsync(Stream src, Stream dst, CancellationToken ct)
    {
        byte[] buffer = new byte[32768];
        long total = 0;
        try
        {
            int n;
            while ((n = await src.ReadAsync(buffer, 0, buffer.Length, ct).ConfigureAwait(false)) > 0)
            {
                await dst.WriteAsync(buffer, 0, n, ct).ConfigureAwait(false);
                total += n;
            }
        }
        catch
        {
        }
        finally
        {
            if (dst is NetworkStream ns)
            {
                try { ns.Socket.Shutdown(SocketShutdown.Send); } catch { }
            }
        }
        return total;
    }

    private static NetworkZone ClassifyZone(string host)
    {
        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)) return NetworkZone.Loopback;
        if (IPAddress.TryParse(host, out IPAddress? ip))
        {
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            if (IPAddress.IsLoopback(ip)) return NetworkZone.Loopback;
            byte[] b = ip.GetAddressBytes();
            if (b.Length == 4 && (b[0] == 10
                || (b[0] == 172 && b[1] is >= 16 and <= 31)
                || (b[0] == 192 && b[1] == 168)
                || (b[0] == 169 && b[1] == 254)))
            {
                return NetworkZone.Lan;
            }
            if (b.Length == 16 && ((b[0] & 0xFE) == 0xFC || (b[0] == 0xFE && (b[1] & 0xC0) == 0x80)))
            {
                return NetworkZone.Lan;
            }
        }
        return NetworkZone.Internet;
    }

    private static int FindHeaderEnd(byte[] data)
    {
        for (int i = 0; i <= data.Length - 4; i++)
        {
            if (data[i] == '\r' && data[i + 1] == '\n' && data[i + 2] == '\r' && data[i + 3] == '\n')
            {
                return i;
            }
        }
        return -1;
    }

    private static string? ExtractHeader(string[] lines, string name)
    {
        string prefix = name + ":";
        foreach (string line in lines.Skip(1))
        {
            if (line.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return line[prefix.Length..].Trim();
            }
        }
        return null;
    }

    private static bool TrySplitHostPort(string input, int defaultPort, out string host, out int port)
    {
        host = string.Empty;
        port = defaultPort;
        string s = input.Trim();
        if (s.StartsWith('['))
        {
            int close = s.IndexOf(']');
            if (close <= 1) return false;
            host = s[1..close];
            if (close + 2 <= s.Length && s[close + 1] == ':' && int.TryParse(s[(close + 2)..], out int p6) && p6 is > 0 and <= 65535)
            {
                port = p6;
            }
            return !string.IsNullOrWhiteSpace(host);
        }

        if (IPAddress.TryParse(s, out _))
        {
            host = s;
            return true;
        }

        int colon = s.LastIndexOf(':');
        if (colon > 0 && colon < s.Length - 1 && int.TryParse(s[(colon + 1)..], out int parsed) && parsed is > 0 and <= 65535)
        {
            host = s[..colon].Trim();
            port = parsed;
            return !string.IsNullOrWhiteSpace(host);
        }

        host = s;
        return !string.IsNullOrWhiteSpace(host);
    }

    private static async Task WriteHttpStatusAsync(NetworkStream stream, string status, string body, CancellationToken ct)
    {
        byte[] bodyBytes = Encoding.UTF8.GetBytes(body);
        string resp = $"HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {bodyBytes.Length}\r\nConnection: close\r\n\r\n";
        byte[] headerBytes = Encoding.ASCII.GetBytes(resp);
        await stream.WriteAsync(headerBytes, ct).ConfigureAwait(false);
        await stream.WriteAsync(bodyBytes, ct).ConfigureAwait(false);
    }

    private static async Task<int> ReadExactAsync(NetworkStream stream, byte[] buffer, CancellationToken ct)
    {
        int total = 0;
        while (total < buffer.Length)
        {
            int r = await stream.ReadAsync(buffer, total, buffer.Length - total, ct).ConfigureAwait(false);
            if (r == 0) return total;
            total += r;
        }
        return total;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _cts?.Cancel();
        try { _listener?.Stop(); } catch { }
        _cts?.Dispose();
    }
}
