using ProxyControl.Domain;
using ProxyControl.Policy;

namespace ProxyControl.Cores;

public sealed record SubscriptionImportResult(
    bool Success,
    string? Error,
    PolicyDocument ResultingPolicy,
    int ImportedCount,
    int PreservedIdCount,
    int RemovedCount,
    IReadOnlyList<PolicyConflict> NewConflicts);

/// <summary>
/// PCN-040 Subscription & Unified Catalog importer.
/// Parses into temporary staging first; never deletes existing profiles on error;
/// preserves stable ProfileIds; turns deleted referenced profiles into explicit PolicyConflicts.
/// </summary>
public static class SubscriptionImporter
{
    public static SubscriptionImportResult ApplySubscriptionPayload(
        PolicyDocument currentPolicy,
        string subscriptionId,
        string rawPayload)
    {
        ArgumentNullException.ThrowIfNull(currentPolicy);
        ArgumentException.ThrowIfNullOrWhiteSpace(subscriptionId);

        if (string.IsNullOrWhiteSpace(rawPayload))
        {
            return new(false, "Subscription payload is empty; existing profiles preserved.", currentPolicy, 0, 0, 0, Array.Empty<PolicyConflict>());
        }

        string trimmed = rawPayload.Trim('\uFEFF', ' ', '\t', '\r', '\n');
        if (trimmed.StartsWith("<!DOCTYPE", StringComparison.OrdinalIgnoreCase)
            || trimmed.StartsWith("<html", StringComparison.OrdinalIgnoreCase))
        {
            return new(false, "Subscription returned an HTML page instead of server list; existing profiles preserved.", currentPolicy, 0, 0, 0, Array.Empty<PolicyConflict>());
        }

        // 1. Parse into temporary staging list
        List<ProxyProfile> staged = ParseStaging(trimmed, subscriptionId);
        if (staged.Count == 0)
        {
            return new(false, "No valid supported profiles (VMess/VLESS/Trojan/Shadowsocks) found; existing profiles preserved.", currentPolicy, 0, 0, 0, Array.Empty<PolicyConflict>());
        }

        // 2. Preserve stable ProfileIds from existing subscription profiles
        List<ProxyProfile> existingForSub = currentPolicy.Profiles
            .Where(p => string.Equals(p.SubscriptionId, subscriptionId, StringComparison.OrdinalIgnoreCase))
            .ToList();
        var usedExistingIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        int preservedCount = 0;
        var resolvedProfiles = new List<ProxyProfile>(staged.Count);

        foreach (ProxyProfile candidate in staged)
        {
            ProxyProfile? match = FindStableMatch(existingForSub, usedExistingIds, candidate);
            if (match != null)
            {
                usedExistingIds.Add(match.ProfileId);
                preservedCount++;
                resolvedProfiles.Add(candidate with
                {
                    ProfileId = match.ProfileId,
                    HealthPolicy = match.HealthPolicy,
                    IsEnabled = match.IsEnabled
                });
            }
            else
            {
                resolvedProfiles.Add(candidate);
            }
        }

        // 3. Merge with profiles from other subscriptions / manual profiles
        var merged = currentPolicy.Profiles
            .Where(p => !string.Equals(p.SubscriptionId, subscriptionId, StringComparison.OrdinalIgnoreCase))
            .Concat(resolvedProfiles)
            .ToList();

        int removedCount = existingForSub.Count - usedExistingIds.Count;
        PolicyDocument updatedPolicy = currentPolicy with { Profiles = merged };

        // 4. Validate resulting policy (deleted referenced profiles become explicit MissingProxyProfile conflicts -> Block!)
        PolicyValidationResult validation = new PolicyEvaluator(updatedPolicy).Validate();

        return new(
            Success: true,
            Error: null,
            ResultingPolicy: updatedPolicy,
            ImportedCount: resolvedProfiles.Count,
            PreservedIdCount: preservedCount,
            RemovedCount: removedCount,
            NewConflicts: validation.Conflicts);
    }

    private static List<ProxyProfile> ParseStaging(string trimmed, string subscriptionId)
    {
        var list = new List<ProxyProfile>();

        // Try SIP008 JSON first
        if (trimmed.StartsWith('{') || trimmed.StartsWith('['))
        {
            try
            {
                IReadOnlyList<ProxyProfile> sip008 = ShareLinkParser.ParseSip008(trimmed, subscriptionId);
                if (sip008.Count > 0)
                {
                    list.AddRange(sip008);
                    return list;
                }
            }
            catch
            {
            }
        }

        // Try Base64 decode if payload does not contain URI schemes directly
        string textToSplit = trimmed;
        if (!trimmed.Contains("://", StringComparison.Ordinal))
        {
            string? decoded = ShareLinkParser.TryBase64Decode(trimmed);
            if (!string.IsNullOrWhiteSpace(decoded))
            {
                textToSplit = decoded!;
            }
        }

        string[] lines = textToSplit.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (string line in lines)
        {
            ShareLinkParseResult parsed = ShareLinkParser.Parse(line, subscriptionId);
            if (parsed.Success && parsed.Profile != null)
            {
                list.Add(parsed.Profile);
            }
        }

        return list;
    }

    private static ProxyProfile? FindStableMatch(
        IReadOnlyList<ProxyProfile> existing,
        HashSet<string> usedIds,
        ProxyProfile candidate)
    {
        // Priority 1: Exact StableSourceKey
        ProxyProfile? m = existing.FirstOrDefault(e =>
            !usedIds.Contains(e.ProfileId)
            && !string.IsNullOrWhiteSpace(e.StableSourceKey)
            && string.Equals(e.StableSourceKey, candidate.StableSourceKey, StringComparison.OrdinalIgnoreCase));
        if (m != null) return m;

        // Priority 2: Protocol + Host + Port + Name
        m = existing.FirstOrDefault(e =>
            !usedIds.Contains(e.ProfileId)
            && e.Protocol == candidate.Protocol
            && string.Equals(e.Host, candidate.Host, StringComparison.OrdinalIgnoreCase)
            && e.Port == candidate.Port
            && string.Equals(e.Name, candidate.Name, StringComparison.OrdinalIgnoreCase));
        if (m != null) return m;

        // Priority 3: Protocol + Host + Port (handles server rename without breaking rules)
        return existing.FirstOrDefault(e =>
            !usedIds.Contains(e.ProfileId)
            && e.Protocol == candidate.Protocol
            && string.Equals(e.Host, candidate.Host, StringComparison.OrdinalIgnoreCase)
            && e.Port == candidate.Port);
    }
}
