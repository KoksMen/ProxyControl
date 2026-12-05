using System.Net.Http;
using ProxyControl.Diagnostics;

namespace ProxyControl.Cores;

public sealed record SubscriptionFetchResult(
    bool Success,
    string? Payload,
    string? SanitizedError);

/// <summary>
/// Fetches general subscription URLs (https://...) over HTTP/HTTPS with size limit and timeout,
/// auto-sanitizing URLs/tokens in errors so secrets never leak to diagnostics.
/// </summary>
public static class SubscriptionFetcher
{
    public const int MaxSubscriptionBytes = 4 * 1024 * 1024; // 4 MiB

    public static async Task<SubscriptionFetchResult> FetchAsync(
        string subscriptionUrl,
        HttpMessageHandler? messageHandler = null,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(subscriptionUrl)
            || !Uri.TryCreate(subscriptionUrl.Trim(), UriKind.Absolute, out Uri? uri)
            || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            return new(false, null, "Subscription URL must be a valid http:// or https:// address.");
        }

        try
        {
            using var client = messageHandler == null
                ? new HttpClient(new HttpClientHandler { UseProxy = false })
                : new HttpClient(messageHandler, disposeHandler: false);

            client.Timeout = timeout ?? TimeSpan.FromSeconds(15);
            client.DefaultRequestHeaders.UserAgent.ParseAdd("Happ/2.0");
            client.DefaultRequestHeaders.TryAddWithoutValidation("X-Hwid", BuildDeviceHwid());
            client.DefaultRequestHeaders.TryAddWithoutValidation("X-Device-OS", "Windows");

            using HttpResponseMessage response = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                return new(false, null, $"Subscription server returned HTTP {(int)response.StatusCode}.");
            }

            if (response.Content.Headers.ContentLength is > MaxSubscriptionBytes)
            {
                return new(false, null, $"Subscription response exceeds maximum allowed size ({MaxSubscriptionBytes} bytes).");
            }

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
                    return new(false, null, $"Subscription response exceeds maximum allowed size ({MaxSubscriptionBytes} bytes).");
                }
                ms.Write(buffer, 0, read);
            }

            string text = System.Text.Encoding.UTF8.GetString(ms.ToArray());
            return new(true, text, null);
        }
        catch (Exception ex)
        {
            string detail = ex.InnerException != null ? $"{ex.Message} ({ex.InnerException.Message})" : ex.Message;
            return new(false, null, SecretSanitizer.Sanitize($"Failed to fetch subscription: {detail}"));
        }
    }

    private static string BuildDeviceHwid()
    {
        byte[] bytes = System.Security.Cryptography.SHA256.HashData(
            System.Text.Encoding.UTF8.GetBytes($"{Environment.MachineName}:{Environment.UserName}:ProxyControlNEXT"));
        return Convert.ToHexString(bytes)[..32].ToLowerInvariant();
    }
}
