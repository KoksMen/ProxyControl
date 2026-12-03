using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ProxyControl.Domain;

namespace ProxyControl.Network.Service;

/// <summary>
/// Real local UDP DNS proxy with RFC 1035 parser, IPv4-only fast AAAA drop,
/// thread-safe TTL response cache [10s..3600s], and rule-based domain Block.
/// </summary>
public sealed class LocalDnsProxyService : IDisposable
{
    private sealed record DnsCacheEntry(byte[] ResponseBytes, DateTimeOffset ExpiresAtUtc);

    private readonly Func<string, RouteAction> _domainDecision;
    private readonly IPEndPoint _upstreamDns;
    private readonly ConcurrentDictionary<string, DnsCacheEntry> _cache = new(StringComparer.OrdinalIgnoreCase);
    private UdpClient? _udp;
    private CancellationTokenSource? _cts;
    private Task? _listenTask;
    private bool _disposed;

    public bool DisableIpv6Aaaa { get; set; } = true;
    public long CacheHits => Interlocked.Read(ref _cacheHits);
    public int ListeningPort => ((IPEndPoint?)_udp?.Client.LocalEndPoint)?.Port ?? 0;

    private long _cacheHits;

    public LocalDnsProxyService(
        Func<string, RouteAction> domainDecision,
        IPEndPoint? upstreamDns = null)
    {
        _domainDecision = domainDecision ?? throw new ArgumentNullException(nameof(domainDecision));
        _upstreamDns = upstreamDns ?? new IPEndPoint(IPAddress.Parse("1.1.1.1"), 53);
    }

    public void Start(int port = 0)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_udp != null) return;

        _udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, port));
        _cts = new CancellationTokenSource();
        _listenTask = Task.Run(() => ListenLoopAsync(_cts.Token), _cts.Token);
    }

    public async Task StopAsync()
    {
        if (_cts == null) return;
        _cts.Cancel();
        try { _udp?.Close(); } catch { }
        if (_listenTask != null)
        {
            try { await _listenTask.ConfigureAwait(false); } catch { }
        }
        _cts.Dispose();
        _cts = null;
        _udp?.Dispose();
        _udp = null;
        _cache.Clear();
    }

    public void InvalidateCache() => _cache.Clear();

    private async Task ListenLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _udp != null)
        {
            try
            {
                UdpReceiveResult result = await _udp.ReceiveAsync(ct).ConfigureAwait(false);
                _ = Task.Run(() => HandlePacketAsync(result.Buffer, result.RemoteEndPoint, ct), ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch
            {
            }
        }
    }

    private async Task HandlePacketAsync(byte[] query, IPEndPoint clientEp, CancellationToken ct)
    {
        if (query.Length < 12 || _udp == null) return;

        if (!TryParseQuestion(query, out string domain, out ushort qtype))
        {
            return;
        }

        // 1. Policy Block -> NXDOMAIN (RCODE 3)
        if (_domainDecision(domain) == RouteAction.Block)
        {
            byte[] nx = BuildEmptyResponse(query, rcode: 3);
            await _udp.SendAsync(nx, nx.Length, clientEp).ConfigureAwait(false);
            return;
        }

        // 2. Fast IPv4-only AAAA drop (QTYPE == 28 -> empty NOERROR per RFC 1035)
        if (DisableIpv6Aaaa && qtype == 28)
        {
            byte[] emptyNoError = BuildEmptyResponse(query, rcode: 0);
            await _udp.SendAsync(emptyNoError, emptyNoError.Length, clientEp).ConfigureAwait(false);
            return;
        }

        // 3. TTL Cache lookup
        string cacheKey = $"{qtype}:{domain}";
        if (_cache.TryGetValue(cacheKey, out DnsCacheEntry? cached))
        {
            if (cached.ExpiresAtUtc > DateTimeOffset.UtcNow)
            {
                Interlocked.Increment(ref _cacheHits);
                byte[] cloned = (byte[])cached.ResponseBytes.Clone();
                cloned[0] = query[0];
                cloned[1] = query[1];
                await _udp.SendAsync(cloned, cloned.Length, clientEp).ConfigureAwait(false);
                return;
            }

            _cache.TryRemove(cacheKey, out _);
        }

        // 4. Forward to upstream UDP DNS
        using var upstream = new UdpClient();
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(2));
        try
        {
            await upstream.SendAsync(query, query.Length, _upstreamDns).ConfigureAwait(false);
            UdpReceiveResult upResp = await upstream.ReceiveAsync(timeoutCts.Token).ConfigureAwait(false);

            // Cache NOERROR responses with ANCOUNT > 0 (clamped TTL 10..3600s, bounded to 4096 entries)
            if (upResp.Buffer.Length >= 12
                && upResp.Buffer[0] == query[0]
                && upResp.Buffer[1] == query[1]
                && (upResp.Buffer[3] & 0x0F) == 0
                && ((upResp.Buffer[6] << 8) | upResp.Buffer[7]) > 0)
            {
                if (_cache.Count >= 4096)
                {
                    DateTimeOffset now = DateTimeOffset.UtcNow;
                    foreach (KeyValuePair<string, DnsCacheEntry> kv in _cache)
                    {
                        if (kv.Value.ExpiresAtUtc <= now) _cache.TryRemove(kv.Key, out _);
                    }
                    if (_cache.Count >= 4096) _cache.Clear();
                }

                int ttlSeconds = Math.Clamp(ExtractFirstAnswerTtl(upResp.Buffer), 10, 3600);
                _cache[cacheKey] = new DnsCacheEntry((byte[])upResp.Buffer.Clone(), DateTimeOffset.UtcNow.AddSeconds(ttlSeconds));
            }

            await _udp.SendAsync(upResp.Buffer, upResp.Buffer.Length, clientEp).ConfigureAwait(false);
        }
        catch
        {
            byte[] servFail = BuildEmptyResponse(query, rcode: 2);
            try { await _udp.SendAsync(servFail, servFail.Length, clientEp).ConfigureAwait(false); } catch { }
        }
    }

    public static bool TryParseQuestion(byte[] packet, out string domain, out ushort qtype)
    {
        domain = string.Empty;
        qtype = 0;
        if (packet.Length < 12) return false;

        int pos = 12;
        var sb = new StringBuilder();
        while (pos < packet.Length)
        {
            byte len = packet[pos++];
            if (len == 0) break;
            if (pos + len > packet.Length) return false;
            if (sb.Length > 0) sb.Append('.');
            sb.Append(Encoding.ASCII.GetString(packet, pos, len));
            pos += len;
        }

        if (pos + 4 > packet.Length) return false;
        qtype = (ushort)((packet[pos] << 8) | packet[pos + 1]);
        domain = sb.ToString().ToLowerInvariant();
        return !string.IsNullOrEmpty(domain);
    }

    private static byte[] BuildEmptyResponse(byte[] query, byte rcode)
    {
        // Truncate right after the Question section so any trailing EDNS0 OPT record is omitted when ARCOUNT=0
        int qEnd = 12;
        while (qEnd < query.Length)
        {
            byte len = query[qEnd++];
            if (len == 0) break;
            qEnd += len;
        }
        qEnd = Math.Min(query.Length, qEnd + 4); // QTYPE(2) + QCLASS(2)

        byte[] resp = new byte[qEnd];
        Buffer.BlockCopy(query, 0, resp, 0, qEnd);
        resp[2] = (byte)((query[2] & 0x79) | 0x80); // QR=1
        resp[3] = (byte)(0x80 | (rcode & 0x0F));    // RA=1 + RCODE
        resp[6] = 0; resp[7] = 0;                   // ANCOUNT=0
        resp[8] = 0; resp[9] = 0;                   // NSCOUNT=0
        resp[10] = 0; resp[11] = 0;                 // ARCOUNT=0
        return resp;
    }

    private static int ExtractFirstAnswerTtl(byte[] resp)
    {
        try
        {
            int pos = 12;
            while (pos < resp.Length && resp[pos] != 0) pos += resp[pos] + 1;
            pos += 5; // null + qtype(2) + qclass(2)
            if (pos + 10 >= resp.Length) return 60;
            // Skip NAME (pointer or labels)
            if ((resp[pos] & 0xC0) == 0xC0) pos += 2;
            else { while (pos < resp.Length && resp[pos] != 0) pos += resp[pos] + 1; pos++; }
            pos += 4; // TYPE(2) + CLASS(2)
            if (pos + 4 > resp.Length) return 60;
            int ttl = (resp[pos] << 24) | (resp[pos + 1] << 16) | (resp[pos + 2] << 8) | resp[pos + 3];
            return ttl > 0 ? ttl : 60;
        }
        catch
        {
            return 60;
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _cts?.Cancel();
        try { _udp?.Close(); } catch { }
        _udp?.Dispose();
        _cts?.Dispose();
    }
}
