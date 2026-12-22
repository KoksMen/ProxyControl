using ProxyControl.Domain;

namespace ProxyControl.Cores;

public sealed record CoreValidationResult(
    bool IsValid,
    IReadOnlyList<string> Errors,
    IReadOnlyList<string> Warnings);

/// <summary>
/// Pre-launch validator adapted from v2rayN NodeValidator.cs (SHA 19d16763ac30fed73aa18338a92a9bc53c773996),
/// with core-specific Shadowsocks cipher validation fixed.
/// </summary>
public static class ProfileCoreValidator
{
    public static readonly HashSet<string> XrayShadowsocksCiphers = new(StringComparer.OrdinalIgnoreCase)
    {
        "aes-256-gcm", "aes-128-gcm", "chacha20-poly1305", "chacha20-ietf-poly1305",
        "xchacha20-poly1305", "xchacha20-ietf-poly1305", "none", "plain",
        "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305"
    };

    public static readonly HashSet<string> SingBoxShadowsocksCiphers = new(StringComparer.OrdinalIgnoreCase)
    {
        "aes-256-gcm", "aes-192-gcm", "aes-128-gcm", "chacha20-ietf-poly1305",
        "xchacha20-ietf-poly1305", "none",
        "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
        "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
        "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
        "rc4-md5", "chacha20-ietf", "xchacha20"
    };

    private static readonly HashSet<string> AllowedVlessFlows = new(StringComparer.OrdinalIgnoreCase)
    {
        "", "xtls-rprx-vision", "xtls-rprx-vision-udp443"
    };

    public static CoreValidationResult Validate(ProxyProfile profile, CoreEngineKind core)
    {
        ArgumentNullException.ThrowIfNull(profile);

        var errors = new List<string>();
        var warnings = new List<string>();

        if (string.IsNullOrWhiteSpace(profile.Host))
        {
            errors.Add("Server host is required.");
        }

        if (profile.Port is <= 0 or > 65535)
        {
            errors.Add($"Server port '{profile.Port}' must be between 1 and 65535.");
        }

        StreamTransportKind transport = profile.Transport?.Kind ?? StreamTransportKind.Raw;
        StreamSecurityKind security = profile.Security?.Kind ?? (profile.UseTls ? StreamSecurityKind.Tls : StreamSecurityKind.None);

        // Core-specific transport rules
        if (core == CoreEngineKind.Xray && transport == StreamTransportKind.Quic)
        {
            errors.Add("Xray does not support QUIC transport in baseline.");
        }

        if (core == CoreEngineKind.SingBox && transport is StreamTransportKind.Kcp or StreamTransportKind.XHttp or StreamTransportKind.XDrive)
        {
            errors.Add($"sing-box does not support '{transport}' transport.");
        }

        // Security rules
        if (security == StreamSecurityKind.Reality && string.IsNullOrWhiteSpace(profile.Security?.PublicKey))
        {
            errors.Add("REALITY security requires a non-empty PublicKey (pbk).");
        }

        // Protocol-specific validation
        switch (profile.Protocol)
        {
            case ProfileProtocol.VMess:
                if (string.IsNullOrWhiteSpace(profile.Password) || !Guid.TryParse(profile.Password, out _))
                {
                    errors.Add("VMess requires a valid GUID as user id.");
                }
                break;

            case ProfileProtocol.VLess:
                if (string.IsNullOrWhiteSpace(profile.Password))
                {
                    errors.Add("VLESS requires a non-empty user id.");
                }
                else if (!Guid.TryParse(profile.Password, out _) && profile.Password.Length > 30)
                {
                    errors.Add("VLESS user id must be a GUID or <= 30 characters.");
                }

                if (!AllowedVlessFlows.Contains(profile.Flow ?? string.Empty))
                {
                    errors.Add($"Unsupported VLESS flow '{profile.Flow}'.");
                }

                if (core == CoreEngineKind.SingBox && !string.IsNullOrWhiteSpace(profile.Encryption) && !profile.Encryption.Equals("none", StringComparison.OrdinalIgnoreCase))
                {
                    warnings.Add("sing-box ignores non-'none' VLESS encryption.");
                }
                break;

            case ProfileProtocol.Trojan:
                if (string.IsNullOrWhiteSpace(profile.Password))
                {
                    errors.Add("Trojan requires a non-empty password.");
                }
                break;

            case ProfileProtocol.Shadowsocks:
                if (string.IsNullOrWhiteSpace(profile.Encryption))
                {
                    errors.Add("Shadowsocks requires an encryption method.");
                }
                else
                {
                    HashSet<string> allowed = core == CoreEngineKind.Xray ? XrayShadowsocksCiphers : SingBoxShadowsocksCiphers;
                    if (!allowed.Contains(profile.Encryption))
                    {
                        errors.Add($"Shadowsocks cipher '{profile.Encryption}' is not supported by {core}.");
                    }
                }

                if (core == CoreEngineKind.SingBox && transport is not (StreamTransportKind.Raw or StreamTransportKind.Ws))
                {
                    errors.Add($"sing-box Shadowsocks only supports Raw or WebSocket transport, not '{transport}'.");
                }
                break;
        }

        return new CoreValidationResult(errors.Count == 0, errors, warnings);
    }
}
