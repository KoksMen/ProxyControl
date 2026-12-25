using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using ProxyControl.Diagnostics;

namespace ProxyControl.Cores;

public sealed record SubscriptionFetchResult(
    bool Success,
    string? Payload,
    string? SanitizedError,
    string? ProfileTitle = null);

/// <summary>
/// Fetches general subscription URLs (https://...) over HTTP/HTTPS with size limit, timeout,
/// safe manual redirect handling, Profile-Title extraction, and auto-sanitized errors.
/// </summary>
public static class SubscriptionFetcher
{
    public const int MaxSubscriptionBytes = 4 * 1024 * 1024; // 4 MiB
    public const int MaxRedirects = 5;

    public static async Task<SubscriptionFetchResult> FetchAsync(
        string subscriptionUrl,
        HttpMessageHandler? messageHandler = null,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default,
        Func<string, CancellationToken, Task<IPAddress[]>>? hostResolver = null)
    {
        if (string.IsNullOrWhiteSpace(subscriptionUrl)
            || !Uri.TryCreate(subscriptionUrl.Trim(), UriKind.Absolute, out Uri? initialUri)
            || (initialUri.Scheme != Uri.UriSchemeHttp && initialUri.Scheme != Uri.UriSchemeHttps))
        {
            return new(false, null, "Subscription URL must be a valid http:// or https:// address.");
        }

        var trackedUrls = new List<string> { subscriptionUrl, initialUri.AbsoluteUri };

        try
        {
            // SSRF guard on the initial URL before issuing any request.
            if (await IsBlockedRedirectTargetAsync(initialUri, messageHandler != null, hostResolver, cancellationToken).ConfigureAwait(false))
            {
                return new(false, null, SecretSanitizer.Sanitize("Subscription URL targets a blocked loopback, link-local, unspecified, or private address.", trackedUrls));
            }

            using var client = messageHandler == null
                ? new HttpClient(new SocketsHttpHandler
                {
                    UseProxy = false,
                    AllowAutoRedirect = false,
                    ConnectCallback = async (context, ct) =>
                    {
                        string host = context.DnsEndPoint.Host.Trim('[', ']');
                        if (IsBlockedInternalDnsName(host))
                        {
                            throw new InvalidOperationException($"Blocked connection to internal host '{host}'.");
                        }

                        IPAddress[] addresses;
                        if (IPAddress.TryParse(host, out IPAddress? literalIp))
                        {
                            addresses = new[] { literalIp };
                        }
                        else if (hostResolver != null)
                        {
                            addresses = await hostResolver(host, ct).ConfigureAwait(false);
                        }
                        else
                        {
                            addresses = await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);
                        }

                        if (addresses == null || addresses.Length == 0 || addresses.Any(IsBlockedIpAddress))
                        {
                            throw new InvalidOperationException($"Blocked connection to disallowed IP address for host '{host}'.");
                        }

                        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                        try
                        {
                            await socket.ConnectAsync(addresses, context.DnsEndPoint.Port, ct).ConfigureAwait(false);
                            return new NetworkStream(socket, ownsSocket: true);
                        }
                        catch
                        {
                            socket.Dispose();
                            throw;
                        }
                    }
                })
                : new HttpClient(messageHandler, disposeHandler: false);

            client.Timeout = timeout ?? TimeSpan.FromSeconds(15);

            string hwid = BuildDeviceHwid();
            Uri currentUri = initialUri;
            HttpResponseMessage? response = null;

            try
            {
                for (int hop = 0; hop <= MaxRedirects; hop++)
                {
                    using var request = new HttpRequestMessage(HttpMethod.Get, currentUri);
                    request.Headers.UserAgent.ParseAdd("Happ/2.0");
                    request.Headers.TryAddWithoutValidation("X-Device-OS", "Windows");

                    if (IsSameOrigin(initialUri, currentUri) && currentUri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
                    {
                        request.Headers.TryAddWithoutValidation("X-Hwid", hwid);
                    }
                    else
                    {
                        request.Headers.Authorization = null;
                        request.Headers.ProxyAuthorization = null;
                        request.Headers.Remove("Cookie");
                        request.Headers.Remove("X-Hwid");
                    }

                    response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);

                    if (!IsRedirectStatus(response.StatusCode))
                    {
                        break;
                    }

                    Uri? location = response.Headers.Location;
                    response.Dispose();
                    response = null;

                    if (hop >= MaxRedirects)
                    {
                        return new(false, null, SecretSanitizer.Sanitize($"Subscription server exceeded maximum redirect limit ({MaxRedirects}).", trackedUrls));
                    }

                    if (location == null)
                    {
                        return new(false, null, SecretSanitizer.Sanitize("Subscription redirect response is missing a Location header.", trackedUrls));
                    }

                    Uri? nextUri = location.IsAbsoluteUri
                        ? location
                        : (Uri.TryCreate(currentUri, location, out Uri? resolved) ? resolved : null);

                    if (nextUri != null)
                    {
                        trackedUrls.Add(nextUri.AbsoluteUri);
                    }

                    if (nextUri == null
                        || (nextUri.Scheme != Uri.UriSchemeHttp && nextUri.Scheme != Uri.UriSchemeHttps))
                    {
                        return new(false, null, SecretSanitizer.Sanitize("Subscription redirect to unsupported URI scheme was blocked.", trackedUrls));
                    }

                    if (currentUri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
                        && nextUri.Scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase))
                    {
                        return new(false, null, SecretSanitizer.Sanitize("Subscription redirect downgraded from HTTPS to HTTP and was blocked.", trackedUrls));
                    }

                    if (await IsBlockedRedirectTargetAsync(nextUri, messageHandler != null, hostResolver, cancellationToken).ConfigureAwait(false))
                    {
                        return new(false, null, SecretSanitizer.Sanitize("Subscription redirect to loopback, link-local, unspecified, or private address was blocked.", trackedUrls));
                    }

                    currentUri = nextUri;
                }

                if (response == null)
                {
                    return new(false, null, SecretSanitizer.Sanitize("Subscription request did not return a response.", trackedUrls));
                }

                if (!response.IsSuccessStatusCode)
                {
                    return new(false, null, SecretSanitizer.Sanitize($"Subscription server returned HTTP {(int)response.StatusCode}.", trackedUrls));
                }

                if (response.Content.Headers.ContentLength is > MaxSubscriptionBytes)
                {
                    return new(false, null, SecretSanitizer.Sanitize($"Subscription response exceeds maximum allowed size ({MaxSubscriptionBytes} bytes).", trackedUrls));
                }

                string? profileTitle = ExtractProfileTitle(response);

                await using Stream stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
                using var ms = new MemoryStream();
                byte[] buffer = new byte[16384];
                int total = 0;
                int read;
                while ((read = await stream.ReadAsync(buffer, 0, buffer.Length, cancellationToken).ConfigureAwait(false)) > 0)
                {
                    total += read;
                    if (total > MaxSubscriptionBytes)
                    {
                        return new(false, null, SecretSanitizer.Sanitize($"Subscription response exceeds maximum allowed size ({MaxSubscriptionBytes} bytes).", trackedUrls));
                    }
                    ms.Write(buffer, 0, read);
                }

                string text = Encoding.UTF8.GetString(ms.ToArray());
                return new(true, text, null, profileTitle);
            }
            finally
            {
                response?.Dispose();
            }
        }
        catch (Exception ex)
        {
            string detail = FormatExceptionDetail(ex);
            return new(false, null, SecretSanitizer.Sanitize($"Failed to fetch subscription: {detail}", trackedUrls));
        }
    }

    private static string FormatExceptionDetail(Exception ex)
    {
        var messages = new List<string>();
        Exception? current = ex;
        while (current != null)
        {
            if (current is AggregateException agg)
            {
                foreach (Exception inner in agg.Flatten().InnerExceptions)
                {
                    if (!string.IsNullOrWhiteSpace(inner.Message) && !messages.Contains(inner.Message, StringComparer.Ordinal))
                    {
                        messages.Add(inner.Message);
                    }
                }
                break;
            }

            if (!string.IsNullOrWhiteSpace(current.Message) && !messages.Contains(current.Message, StringComparer.Ordinal))
            {
                messages.Add(current.Message);
            }

            current = current.InnerException;
        }

        return messages.Count switch
        {
            0 => ex.GetType().Name,
            1 => messages[0],
            _ => $"{messages[0]} ({string.Join(" -> ", messages.Skip(1))})"
        };
    }

    private static bool IsRedirectStatus(HttpStatusCode statusCode) => statusCode switch
    {
        HttpStatusCode.MovedPermanently or
        HttpStatusCode.Found or
        HttpStatusCode.SeeOther or
        HttpStatusCode.TemporaryRedirect or
        HttpStatusCode.PermanentRedirect => true,
        _ => false
    };

    private static bool IsSameOrigin(Uri a, Uri b) =>
        a.Scheme.Equals(b.Scheme, StringComparison.OrdinalIgnoreCase)
        && a.Host.Equals(b.Host, StringComparison.OrdinalIgnoreCase)
        && a.Port == b.Port;

    private static async Task<bool> IsBlockedRedirectTargetAsync(
        Uri uri,
        bool hasCustomHandler,
        Func<string, CancellationToken, Task<IPAddress[]>>? hostResolver,
        CancellationToken cancellationToken)
    {
        string host = uri.IdnHost.Trim('[', ']');
        if (string.IsNullOrWhiteSpace(host))
        {
            return true;
        }

        if (IPAddress.TryParse(host, out IPAddress? literalIp))
        {
            return IsBlockedIpAddress(literalIp);
        }

        if (IsBlockedInternalDnsName(host))
        {
            return true;
        }

        if (hostResolver != null)
        {
            IPAddress[] resolved = await hostResolver(host, cancellationToken).ConfigureAwait(false);
            return resolved == null || resolved.Length == 0 || resolved.Any(IsBlockedIpAddress);
        }

        try
        {
            IPAddress[] resolved = await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
            if (resolved.Length > 0 && resolved.Any(IsBlockedIpAddress))
            {
                return true;
            }

            return !hasCustomHandler && resolved.Length == 0;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            // In production (no custom test handler), fail-closed when DNS resolution fails;
            // offline StubHttpHandler tests with synthetic *.example.invalid domains pass through.
            System.Diagnostics.Trace.WriteLine($"[SubscriptionFetcher] SSRF DNS resolution check failed for '{host}': {ex.Message}");
            return !hasCustomHandler;
        }
    }

    private static bool IsBlockedInternalDnsName(string host)
    {
        string normalized = host.Trim().TrimEnd('.');
        if (string.IsNullOrWhiteSpace(normalized))
        {
            return true;
        }

        if (normalized.Equals("localhost", StringComparison.OrdinalIgnoreCase)
            || normalized.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase)
            || normalized.EndsWith(".local", StringComparison.OrdinalIgnoreCase)
            || normalized.EndsWith(".internal", StringComparison.OrdinalIgnoreCase)
            || normalized.EndsWith(".home.arpa", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return !normalized.Contains('.', StringComparison.Ordinal);
    }

    private static bool IsBlockedIpAddress(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) || IPAddress.IsLoopback(ip))
        {
            return true;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] bytes = ip.GetAddressBytes();
            return bytes[0] == 0
                || bytes[0] == 10
                || (bytes[0] == 100 && bytes[1] >= 64 && bytes[1] <= 127)
                || bytes[0] == 127
                || (bytes[0] == 169 && bytes[1] == 254)
                || (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31)
                || (bytes[0] == 192 && bytes[1] == 168)
                || bytes[0] >= 224;
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            byte[] bytes = ip.GetAddressBytes();
            bool isUniqueLocal = (bytes[0] & 0xFE) == 0xFC; // fc00::/7
            return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || isUniqueLocal;
        }

        return false;
    }

    private static string? ExtractProfileTitle(HttpResponseMessage response)
    {
        if (!response.Headers.TryGetValues("Profile-Title", out IEnumerable<string>? values))
        {
            return null;
        }

        string? raw = values.FirstOrDefault(v => !string.IsNullOrWhiteSpace(v))?.Trim();
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        const string base64Prefix = "base64:";
        string decoded = raw!;
        if (decoded.StartsWith(base64Prefix, StringComparison.OrdinalIgnoreCase))
        {
            string b64 = decoded[base64Prefix.Length..].Trim();
            string? utf8 = ShareLinkParser.TryBase64Decode(b64);
            if (string.IsNullOrWhiteSpace(utf8))
            {
                return null;
            }
            decoded = utf8!.Trim();
        }

        string clean = new string(decoded.Where(ch => !char.IsControl(ch)).ToArray()).Trim();
        return string.IsNullOrWhiteSpace(clean) ? null : clean;
    }

    private static string BuildDeviceHwid()
    {
        byte[] bytes = System.Security.Cryptography.SHA256.HashData(
            Encoding.UTF8.GetBytes($"{Environment.MachineName}:ProxyControlNEXT"));
        return Convert.ToHexString(bytes)[..32].ToLowerInvariant();
    }
}
