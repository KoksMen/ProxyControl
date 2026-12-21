using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace ProxyControl.Services;

/// <summary>
/// Correlates IP addresses observed in WFP, OS socket tables, Logs, and Monitor back to
/// human-readable domain names using forward DNS/proxy observations, hosts mappings, and
/// non-blocking background PTR lookups. Forward exact domains always win over PTR guesses.
/// </summary>
internal static class DnsDomainCorrelationService
{
    private sealed record CorrelationEntry(string Domain, bool IsExactForward, DateTimeOffset ExpiresUtc);

    private static readonly ConcurrentDictionary<string, CorrelationEntry> IpToDomain =
        new(StringComparer.OrdinalIgnoreCase);

    private static readonly ConcurrentDictionary<string, DateTimeOffset> WarmedHostnames =
        new(StringComparer.OrdinalIgnoreCase);

    private static readonly ConcurrentDictionary<string, DateTimeOffset> PendingOrNegativePtr =
        new(StringComparer.OrdinalIgnoreCase);

    private static readonly SemaphoreSlim BackgroundLookupGate = new(4, 4);
    private static readonly object PruneGate = new();
    private static int _hostsLoaded;
    internal const int MaxEntries = 4096;

    internal static int WarmedHostnamesCountForTest => WarmedHostnames.Count;
    internal static int PendingOrNegativePtrCountForTest => PendingOrNegativePtr.Count;

    public static void ClearForTest()
    {
        IpToDomain.Clear();
        WarmedHostnames.Clear();
        PendingOrNegativePtr.Clear();
        Interlocked.Exchange(ref _hostsLoaded, 0);
    }

    public static void RecordHostnameAddresses(
        string? domain,
        IEnumerable<IPAddress>? addresses,
        bool isExactForward = true,
        TimeSpan? ttl = null)
    {
        if (string.IsNullOrWhiteSpace(domain) || addresses == null) return;
        string cleanDomain = domain.Trim().TrimEnd('.');
        if (string.IsNullOrEmpty(cleanDomain)
            || cleanDomain == "*"
            || IPAddress.TryParse(cleanDomain, out _))
        {
            return;
        }

        DateTimeOffset expires = DateTimeOffset.UtcNow.Add(ttl ?? TimeSpan.FromMinutes(isExactForward ? 15 : 10));
        if (IpToDomain.Count >= MaxEntries)
        {
            PruneExpired();
        }

        foreach (IPAddress rawIp in addresses)
        {
            if (rawIp == null) continue;
            IPAddress normalized = rawIp.IsIPv4MappedToIPv6 ? rawIp.MapToIPv4() : rawIp;
            if (IPAddress.IsLoopback(normalized) || normalized.Equals(IPAddress.Any) || normalized.Equals(IPAddress.IPv6Any))
            {
                continue;
            }

            string ipKey = normalized.ToString();
            IpToDomain.AddOrUpdate(
                ipKey,
                _ => new CorrelationEntry(cleanDomain, isExactForward, expires),
                (_, existing) =>
                {
                    // Never overwrite an active exact forward domain with a PTR fallback
                    if (existing.IsExactForward && !isExactForward && DateTimeOffset.UtcNow < existing.ExpiresUtc)
                    {
                        return existing;
                    }
                    return new CorrelationEntry(cleanDomain, isExactForward, expires);
                });
        }
    }

    public static void RecordDnsResponsePacket(string? queriedDomain, byte[]? response)
    {
        if (string.IsNullOrWhiteSpace(queriedDomain) || response == null || response.Length < 12)
        {
            return;
        }

        int qdCount = (response[4] << 8) | response[5];
        int anCount = (response[6] << 8) | response[7];
        if (anCount <= 0) return;

        int offset = 12;
        static int SkipName(byte[] buf, int pos)
        {
            int guard = 0;
            while (pos < buf.Length && guard++ < 128)
            {
                byte len = buf[pos];
                if (len == 0) return pos + 1;
                if ((len & 0xC0) == 0xC0) return pos + 2;
                pos += 1 + len;
            }
            return buf.Length;
        }

        for (int i = 0; i < qdCount && offset < response.Length; i++)
        {
            offset = SkipName(response, offset) + 4;
        }

        var ips = new List<IPAddress>();
        uint minTtl = 600;
        for (int i = 0; i < anCount && offset + 10 <= response.Length; i++)
        {
            offset = SkipName(response, offset);
            if (offset + 10 > response.Length) break;

            ushort rrType = (ushort)((response[offset] << 8) | response[offset + 1]);
            uint ttl = ((uint)response[offset + 4] << 24)
                     | ((uint)response[offset + 5] << 16)
                     | ((uint)response[offset + 6] << 8)
                     | response[offset + 7];
            ushort rdLen = (ushort)((response[offset + 8] << 8) | response[offset + 9]);
            offset += 10;
            if (offset + rdLen > response.Length) break;

            if (rrType == 1 && rdLen == 4)
            {
                ips.Add(new IPAddress(response.AsSpan(offset, 4)));
                if (ttl > 0 && ttl < minTtl) minTtl = ttl;
            }
            else if (rrType == 28 && rdLen == 16)
            {
                ips.Add(new IPAddress(response.AsSpan(offset, 16)));
                if (ttl > 0 && ttl < minTtl) minTtl = ttl;
            }

            offset += rdLen;
        }

        if (ips.Count > 0)
        {
            RecordHostnameAddresses(queriedDomain, ips, isExactForward: true, TimeSpan.FromSeconds(Math.Clamp(minTtl, 60u, 3600u)));
        }
    }

    public static void WarmHostnameInBackground(string? host)
    {
        if (string.IsNullOrWhiteSpace(host)) return;
        string cleanHost = host.Trim().TrimEnd('.');
        if (string.IsNullOrEmpty(cleanHost)
            || cleanHost == "*"
            || IPAddress.TryParse(cleanHost, out _))
        {
            return;
        }

        if (WarmedHostnames.TryGetValue(cleanHost, out DateTimeOffset until) && DateTimeOffset.UtcNow < until)
        {
            return;
        }

        EnsureCacheCapacity(WarmedHostnames);
        WarmedHostnames[cleanHost] = DateTimeOffset.UtcNow.AddMinutes(5);
        _ = Task.Run(async () =>
        {
            if (!await BackgroundLookupGate.WaitAsync(0).ConfigureAwait(false))
            {
                return;
            }
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(1500));
                IPAddress[] ips = await Dns.GetHostAddressesAsync(cleanHost, cts.Token).ConfigureAwait(false);
                if (ips.Length > 0)
                {
                    RecordHostnameAddresses(cleanHost, ips, isExactForward: true);
                }
            }
            catch (Exception ex)
            {
                System.Diagnostics.Trace.WriteLine($"[DnsDomainCorrelationService] Background warmup failed for '{cleanHost}': {ex.Message}");
            }
            finally
            {
                BackgroundLookupGate.Release();
            }
        });
    }

    public static bool TryGetCachedDomain(string? hostOrEndpoint, out string domain, out bool isExactForward)
    {
        domain = string.Empty;
        isExactForward = false;

        string? ipKey = ExtractIpKey(hostOrEndpoint);
        if (ipKey == null) return false;

        EnsureHostsLoaded();

        if (IpToDomain.TryGetValue(ipKey, out CorrelationEntry? entry) && DateTimeOffset.UtcNow < entry.ExpiresUtc)
        {
            domain = entry.Domain;
            isExactForward = entry.IsExactForward;
            return true;
        }

        return false;
    }

    public static string? ResolveDomainOrQueueLookup(string? ipOrEndpoint, out bool isExactForward, bool allowBackgroundPtr = true)
    {
        isExactForward = false;
        if (TryGetCachedDomain(ipOrEndpoint, out string cached, out isExactForward))
        {
            return cached;
        }

        if (!allowBackgroundPtr)
        {
            return null;
        }

        string? ipKey = ExtractIpKey(ipOrEndpoint);
        if (ipKey == null) return null;

        if (!IPAddress.TryParse(ipKey, out IPAddress? parsed)
            || IPAddress.IsLoopback(parsed)
            || parsed.Equals(IPAddress.Any)
            || parsed.Equals(IPAddress.IPv6Any))
        {
            return null;
        }

        if (PendingOrNegativePtr.TryGetValue(ipKey, out DateTimeOffset retryAfter) && DateTimeOffset.UtcNow < retryAfter)
        {
            return null;
        }

        EnsureCacheCapacity(PendingOrNegativePtr);
        PendingOrNegativePtr[ipKey] = DateTimeOffset.UtcNow.AddMinutes(2);
        _ = Task.Run(async () =>
        {
            if (!await BackgroundLookupGate.WaitAsync(0).ConfigureAwait(false))
            {
                return;
            }
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(1500));
                IPHostEntry entry = await Dns.GetHostEntryAsync(parsed).WaitAsync(cts.Token).ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(entry.HostName) && !IPAddress.TryParse(entry.HostName, out _))
                {
                    RecordHostnameAddresses(entry.HostName, new[] { parsed }, isExactForward: false, TimeSpan.FromMinutes(10));
                }
            }
            catch (Exception ex)
            {
                System.Diagnostics.Trace.WriteLine($"[DnsDomainCorrelationService] Background PTR lookup failed for '{ipKey}': {ex.Message}");
            }
            finally
            {
                BackgroundLookupGate.Release();
            }
        });

        return null;
    }

    public static string FormatEndpointWithDomain(string? hostOrEndpoint, int port = 0, string? explicitDomain = null)
    {
        string raw = (hostOrEndpoint ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(raw)) return string.Empty;

        string formattedEndpoint = port > 0 && !raw.EndsWith($":{port}", StringComparison.Ordinal)
            ? ProxyControl.Contracts.WfpPathAndEndpointHelper.FormatEndpoint(raw, port)
            : raw;

        string? domain = !string.IsNullOrWhiteSpace(explicitDomain)
            ? explicitDomain!.Trim()
            : (TryGetCachedDomain(raw, out string cached, out _) ? cached : null);

        if (string.IsNullOrWhiteSpace(domain))
        {
            return formattedEndpoint;
        }

        string bareRaw = ExtractIpKey(raw) ?? raw;
        if (string.Equals(domain, bareRaw, StringComparison.OrdinalIgnoreCase)
            || formattedEndpoint.StartsWith(domain, StringComparison.OrdinalIgnoreCase))
        {
            return formattedEndpoint;
        }

        return $"{domain} ({formattedEndpoint})";
    }

    private static string? ExtractIpKey(string? hostOrEndpoint)
    {
        if (string.IsNullOrWhiteSpace(hostOrEndpoint)) return null;
        string trimmed = hostOrEndpoint.Trim();
        if (IPAddress.TryParse(trimmed, out IPAddress? directIp))
        {
            return (directIp.IsIPv4MappedToIPv6 ? directIp.MapToIPv4() : directIp).ToString();
        }

        var (hostPart, _) = ProxyControl.Contracts.WfpPathAndEndpointHelper.SplitEndpoint(trimmed);
        if (IPAddress.TryParse(hostPart, out IPAddress? splitIp))
        {
            return (splitIp.IsIPv4MappedToIPv6 ? splitIp.MapToIPv4() : splitIp).ToString();
        }

        return null;
    }

    private static void EnsureHostsLoaded()
    {
        if (Interlocked.CompareExchange(ref _hostsLoaded, 1, 0) != 0)
        {
            return;
        }

        try
        {
            string sysDir = Environment.GetFolderPath(Environment.SpecialFolder.System);
            string hostsPath = Path.Combine(sysDir, "drivers", "etc", "hosts");
            if (!File.Exists(hostsPath)) return;

            DateTimeOffset longExpiry = DateTimeOffset.UtcNow.AddHours(12);
            foreach (string line in File.ReadLines(hostsPath))
            {
                string trimmed = line.Trim();
                if (string.IsNullOrEmpty(trimmed) || trimmed.StartsWith('#')) continue;
                int hashIdx = trimmed.IndexOf('#');
                if (hashIdx >= 0) trimmed = trimmed[..hashIdx].Trim();

                string[] parts = trimmed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 2 || !IPAddress.TryParse(parts[0], out IPAddress? ip)) continue;

                string domain = parts[1].Trim().TrimEnd('.');
                if (string.IsNullOrEmpty(domain) || string.Equals(domain, "localhost", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                string ipKey = (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).ToString();
                IpToDomain.TryAdd(ipKey, new CorrelationEntry(domain, IsExactForward: true, longExpiry));
            }
        }
        catch (Exception ex)
        {
            System.Diagnostics.Trace.WriteLine($"[DnsDomainCorrelationService] Hosts file load failed: {ex.Message}");
        }
    }

    private static void PruneExpired()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        foreach (var kv in IpToDomain)
        {
            if (now >= kv.Value.ExpiresUtc)
            {
                IpToDomain.TryRemove(kv.Key, out _);
            }
        }
    }

    private static void EnsureCacheCapacity(ConcurrentDictionary<string, DateTimeOffset> cache)
    {
        if (cache.Count < MaxEntries)
        {
            return;
        }

        lock (PruneGate)
        {
            if (cache.Count < MaxEntries)
            {
                return;
            }

            DateTimeOffset now = DateTimeOffset.UtcNow;
            foreach (var kv in cache)
            {
                if (now >= kv.Value)
                {
                    cache.TryRemove(kv.Key, out _);
                }
            }

            if (cache.Count < MaxEntries)
            {
                return;
            }

            int target = Math.Max(0, MaxEntries - Math.Max(1, MaxEntries / 8));
            int toRemove = cache.Count - target;
            if (toRemove <= 0)
            {
                return;
            }

            foreach (var kv in cache.OrderBy(static kv => kv.Value).Take(toRemove).ToArray())
            {
                cache.TryRemove(kv.Key, out _);
            }
        }
    }
}
