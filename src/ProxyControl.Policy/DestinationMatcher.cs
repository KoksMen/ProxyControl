using System.Net;
using System.Net.Sockets;
using ProxyControl.Domain;

namespace ProxyControl.Policy;

public static class DestinationMatcher
{
    public static bool Matches(DestinationMatchKind kind, string pattern, string destination)
    {
        string trimmedPattern = (pattern ?? string.Empty).Trim();
        if (kind == DestinationMatchKind.Any || trimmedPattern == "*")
        {
            return true;
        }

        if (string.IsNullOrWhiteSpace(trimmedPattern) || string.IsNullOrWhiteSpace(destination))
        {
            return false;
        }

        string normPattern = trimmedPattern.TrimEnd('.').ToLowerInvariant();
        string normDest = destination.Trim().TrimEnd('.').ToLowerInvariant();

        return kind switch
        {
            DestinationMatchKind.ExactDomain => string.Equals(normPattern, normDest, StringComparison.OrdinalIgnoreCase),
            DestinationMatchKind.WildcardDomain => MatchWildcardDomain(normPattern, normDest),
            DestinationMatchKind.ExactIp => MatchExactIp(normPattern, normDest),
            DestinationMatchKind.Cidr => MatchCidr(normPattern, normDest),
            _ => false
        };
    }

    private static bool MatchWildcardDomain(string pattern, string host)
    {
        if (pattern.StartsWith("*.", StringComparison.Ordinal))
        {
            string suffix = pattern[2..];
            return string.Equals(host, suffix, StringComparison.OrdinalIgnoreCase)
                || host.EndsWith("." + suffix, StringComparison.OrdinalIgnoreCase);
        }

        return string.Equals(pattern, host, StringComparison.OrdinalIgnoreCase)
            || host.EndsWith("." + pattern, StringComparison.OrdinalIgnoreCase);
    }

    private static bool MatchExactIp(string pattern, string dest)
    {
        if (!IPAddress.TryParse(pattern, out IPAddress? pIp) || !IPAddress.TryParse(dest, out IPAddress? dIp))
        {
            return false;
        }
        if (pIp.IsIPv4MappedToIPv6) pIp = pIp.MapToIPv4();
        if (dIp.IsIPv4MappedToIPv6) dIp = dIp.MapToIPv4();
        return pIp.Equals(dIp);
    }

    private static bool MatchCidr(string cidr, string dest)
    {
        int slash = cidr.IndexOf('/');
        if (slash <= 0 || slash >= cidr.Length - 1)
        {
            return false;
        }

        if (!IPAddress.TryParse(cidr[..slash], out IPAddress? netIp)
            || !int.TryParse(cidr[(slash + 1)..], out int prefixLen)
            || !IPAddress.TryParse(dest, out IPAddress? destIp))
        {
            return false;
        }

        if (netIp.IsIPv4MappedToIPv6) netIp = netIp.MapToIPv4();
        if (destIp.IsIPv4MappedToIPv6) destIp = destIp.MapToIPv4();
        if (netIp.AddressFamily != destIp.AddressFamily)
        {
            return false;
        }

        byte[] netBytes = netIp.GetAddressBytes();
        byte[] destBytes = destIp.GetAddressBytes();
        int maxBits = netBytes.Length * 8;
        if (prefixLen < 0 || prefixLen > maxBits)
        {
            return false;
        }

        int fullBytes = prefixLen / 8;
        int remBits = prefixLen % 8;

        for (int i = 0; i < fullBytes; i++)
        {
            if (netBytes[i] != destBytes[i]) return false;
        }

        if (remBits > 0)
        {
            int mask = 0xFF << (8 - remBits);
            if ((netBytes[fullBytes] & mask) != (destBytes[fullBytes] & mask)) return false;
        }

        return true;
    }
}
