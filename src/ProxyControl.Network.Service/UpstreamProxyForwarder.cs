using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using ProxyControl.Domain;

namespace ProxyControl.Network.Service;

/// <summary>
/// Real upstream SOCKS5 (RFC 1928/1929) and HTTP/HTTPS CONNECT client.
/// Used by LocalPolicyProxyServer to forward RouteAction.Proxy traffic to either
/// manual SOCKS5/HTTP/HTTPS profiles or local managed Xray/sing-box SOCKS5 endpoints.
/// </summary>
public static class UpstreamProxyForwarder
{
    public static async Task<(TcpClient Client, Stream Stream, ReadOnlyMemory<byte> Leftover)> ConnectAsync(
        ProxyProfile profile,
        string targetHost,
        int targetPort,
        int? localCoreSocksPort,
        CancellationToken ct)
    {
        // For v2rayN protocols (VMess/VLESS/Trojan/Shadowsocks), forward through managed local core SOCKS5 inbound
        if (profile.Protocol is ProfileProtocol.VMess or ProfileProtocol.VLess or ProfileProtocol.Trojan or ProfileProtocol.Shadowsocks)
        {
            if (localCoreSocksPort is null or <= 0)
            {
                throw new InvalidOperationException($"Core process for {profile.Protocol} profile '{profile.Name}' is not running.");
            }

            var coreProfile = new ProxyProfile(
                profile.ProfileId,
                profile.Name,
                ProfileProtocol.Socks5,
                "127.0.0.1",
                localCoreSocksPort.Value,
                Username: profile.ProfileId,
                Password: "pcn");
            return await ConnectSocks5Async(coreProfile, targetHost, targetPort, ct).ConfigureAwait(false);
        }

        return profile.Protocol switch
        {
            ProfileProtocol.Socks5 => await ConnectSocks5Async(profile, targetHost, targetPort, ct).ConfigureAwait(false),
            ProfileProtocol.Http or ProfileProtocol.Https => await ConnectHttpAsync(profile, targetHost, targetPort, ct).ConfigureAwait(false),
            _ => throw new NotSupportedException($"Unsupported upstream protocol '{profile.Protocol}'.")
        };
    }

    public static async Task<(TcpClient Client, Stream Stream, ReadOnlyMemory<byte> Leftover)> ConnectSocks5Async(
        ProxyProfile proxy,
        string targetHost,
        int targetPort,
        CancellationToken ct)
    {
        var tcp = new TcpClient { NoDelay = true };
        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(5));
            await tcp.ConnectAsync(proxy.Host, proxy.Port, timeoutCts.Token).ConfigureAwait(false);

            NetworkStream stream = tcp.GetStream();
            bool hasAuth = !string.IsNullOrEmpty(proxy.Username);

            // 1. Greeting
            byte[] greeting = hasAuth ? new byte[] { 0x05, 0x02, 0x00, 0x02 } : new byte[] { 0x05, 0x01, 0x00 };
            await stream.WriteAsync(greeting, timeoutCts.Token).ConfigureAwait(false);

            byte[] methodResp = new byte[2];
            await ReadExactAsync(stream, methodResp, timeoutCts.Token).ConfigureAwait(false);
            if (methodResp[0] != 0x05 || methodResp[1] == 0xFF)
            {
                throw new IOException("SOCKS5 upstream rejected authentication methods.");
            }

            // 2. Optional RFC 1929 Username/Password auth
            if (methodResp[1] == 0x02)
            {
                byte[] userBytes = Encoding.UTF8.GetBytes(proxy.Username ?? string.Empty);
                byte[] passBytes = Encoding.UTF8.GetBytes(proxy.Password ?? string.Empty);
                if (userBytes.Length > 255 || passBytes.Length > 255)
                {
                    throw new InvalidOperationException("SOCKS5 credentials exceed 255 bytes.");
                }

                byte[] authReq = new byte[3 + userBytes.Length + passBytes.Length];
                authReq[0] = 0x01;
                authReq[1] = (byte)userBytes.Length;
                Buffer.BlockCopy(userBytes, 0, authReq, 2, userBytes.Length);
                authReq[2 + userBytes.Length] = (byte)passBytes.Length;
                Buffer.BlockCopy(passBytes, 0, authReq, 3 + userBytes.Length, passBytes.Length);

                await stream.WriteAsync(authReq, timeoutCts.Token).ConfigureAwait(false);
                byte[] authResp = new byte[2];
                await ReadExactAsync(stream, authResp, timeoutCts.Token).ConfigureAwait(false);
                if (authResp[1] != 0x00)
                {
                    throw new IOException("SOCKS5 upstream authentication failed.");
                }
            }

            // 3. CONNECT request
            using var reqMs = new MemoryStream();
            reqMs.Write(new byte[] { 0x05, 0x01, 0x00 });
            if (IPAddress.TryParse(targetHost, out IPAddress? ip))
            {
                byte[] ipBytes = ip.GetAddressBytes();
                reqMs.WriteByte(ip.AddressFamily == AddressFamily.InterNetwork ? (byte)0x01 : (byte)0x04);
                reqMs.Write(ipBytes);
            }
            else
            {
                byte[] hostBytes = Encoding.ASCII.GetBytes(targetHost);
                if (hostBytes.Length > 255) throw new InvalidOperationException("SOCKS5 domain name exceeds 255 bytes.");
                reqMs.WriteByte(0x03);
                reqMs.WriteByte((byte)hostBytes.Length);
                reqMs.Write(hostBytes);
            }
            reqMs.WriteByte((byte)(targetPort >> 8));
            reqMs.WriteByte((byte)(targetPort & 0xFF));

            await stream.WriteAsync(reqMs.ToArray(), timeoutCts.Token).ConfigureAwait(false);

            // 4. Read CONNECT reply
            byte[] replyHdr = new byte[4];
            await ReadExactAsync(stream, replyHdr, timeoutCts.Token).ConfigureAwait(false);
            if (replyHdr[0] != 0x05 || replyHdr[1] != 0x00)
            {
                throw new IOException($"SOCKS5 upstream CONNECT failed with reply code 0x{replyHdr[1]:X2}.");
            }

            int addrLen = replyHdr[3] switch
            {
                0x01 => 4,
                0x04 => 16,
                0x03 => await ReadSingleByteAsync(stream, timeoutCts.Token).ConfigureAwait(false),
                _ => throw new IOException($"Unknown SOCKS5 ATYP 0x{replyHdr[3]:X2}.")
            };
            byte[] skip = new byte[addrLen + 2];
            await ReadExactAsync(stream, skip, timeoutCts.Token).ConfigureAwait(false);

            return (tcp, stream, ReadOnlyMemory<byte>.Empty);
        }
        catch
        {
            tcp.Dispose();
            throw;
        }
    }

    public static async Task<(TcpClient Client, Stream Stream, ReadOnlyMemory<byte> Leftover)> ConnectHttpAsync(
        ProxyProfile proxy,
        string targetHost,
        int targetPort,
        CancellationToken ct)
    {
        var tcp = new TcpClient { NoDelay = true };
        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(5));
            await tcp.ConnectAsync(proxy.Host, proxy.Port, timeoutCts.Token).ConfigureAwait(false);

            Stream stream = tcp.GetStream();
            if (proxy.Protocol == ProfileProtocol.Https || proxy.UseTls)
            {
                var ssl = new SslStream(stream, leaveInnerStreamOpen: false);
                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = proxy.Host }, timeoutCts.Token).ConfigureAwait(false);
                stream = ssl;
            }

            string authority = targetHost.Contains(':') && !targetHost.StartsWith('[')
                ? $"[{targetHost}]:{targetPort}"
                : $"{targetHost}:{targetPort}";
            var sb = new StringBuilder();
            sb.Append($"CONNECT {authority} HTTP/1.1\r\n");
            sb.Append($"Host: {authority}\r\n");
            if (!string.IsNullOrEmpty(proxy.Username))
            {
                string creds = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{proxy.Username}:{proxy.Password ?? string.Empty}"));
                sb.Append($"Proxy-Authorization: Basic {creds}\r\n");
            }
            sb.Append("\r\n");

            await stream.WriteAsync(Encoding.ASCII.GetBytes(sb.ToString()), timeoutCts.Token).ConfigureAwait(false);

            using var respMs = new MemoryStream();
            byte[] buf = new byte[4096];
            int headerEnd = -1;
            while (respMs.Length < 65536)
            {
                int n = await stream.ReadAsync(buf, 0, buf.Length, timeoutCts.Token).ConfigureAwait(false);
                if (n == 0) break;
                respMs.Write(buf, 0, n);
                byte[] arr = respMs.ToArray();
                headerEnd = FindHeaderEnd(arr);
                if (headerEnd >= 0) break;
            }

            if (headerEnd < 0)
            {
                throw new IOException("HTTP upstream proxy returned incomplete response.");
            }

            byte[] all = respMs.ToArray();
            string statusLine = Encoding.ASCII.GetString(all, 0, headerEnd).Split("\r\n")[0];
            string[] statusParts = statusLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (statusParts.Length < 2 || statusParts[1] != "200")
            {
                throw new IOException($"HTTP upstream proxy rejected CONNECT: {statusLine}");
            }

            int leftoverOffset = headerEnd + 4;
            ReadOnlyMemory<byte> leftover = leftoverOffset < all.Length ? all.AsMemory(leftoverOffset) : ReadOnlyMemory<byte>.Empty;
            return (tcp, stream, leftover);
        }
        catch
        {
            tcp.Dispose();
            throw;
        }
    }

    private static async Task<int> ReadSingleByteAsync(Stream stream, CancellationToken ct)
    {
        byte[] b = new byte[1];
        await ReadExactAsync(stream, b, ct).ConfigureAwait(false);
        return b[0];
    }

    private static async Task ReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        int offset = 0;
        while (offset < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer, offset, buffer.Length - offset, ct).ConfigureAwait(false);
            if (n == 0) throw new EndOfStreamException("Upstream proxy closed connection unexpectedly.");
            offset += n;
        }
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
}
