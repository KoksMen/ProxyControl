using ProxyControl.Contracts;

namespace ProxyControl.Domain;

public sealed record RouteDecision(
    RouteAction Action,
    string? ProfileId = null,
    bool LanOnly = false);

public sealed record StreamTransportSettings(
    StreamTransportKind Kind = StreamTransportKind.Raw,
    string? Host = null,
    string? Path = null,
    string? HeaderType = null,
    string? ServiceName = null,
    string? Mode = null,
    int MaxEarlyData = 0,
    string? EarlyDataHeaderName = null,
    string? Seed = null);

public sealed record StreamSecuritySettings(
    StreamSecurityKind Kind = StreamSecurityKind.None,
    string? ServerName = null,
    string? Fingerprint = null,
    string? Alpn = null,
    bool AllowInsecure = false,
    string? PublicKey = null,
    string? ShortId = null,
    string? SpiderX = null);

public sealed record ProxyProfile(
    string ProfileId,
    string Name,
    ProfileProtocol Protocol,
    string Host,
    int Port,
    bool IsEnabled = true,
    string? Username = null,
    string? Password = null,
    bool UseTls = false,
    string? SubscriptionId = null,
    ProxyHealthPolicy HealthPolicy = ProxyHealthPolicy.AutoProtect,
    bool IsHealthy = true,
    string? Encryption = null,
    string? Flow = null,
    int AlterId = 0,
    bool UdpOverTcp = false,
    string? Plugin = null,
    string? PluginOptions = null,
    StreamTransportSettings? Transport = null,
    StreamSecuritySettings? Security = null,
    CoreEngineKind? PreferredCore = null,
    string? StableSourceKey = null,
    bool IsPinned = false);

public sealed record SubscriptionSource(
    string SubscriptionId,
    string Name,
    string Url,
    bool AutoUpdateEnabled = false,
    DateTimeOffset? LastSuccessfulUpdateUtc = null,
    string? LastError = null);

public sealed record PolicyGroup(
    string GroupId,
    string Name,
    string? ParentGroupId = null,
    RouteDecision? DefaultRoute = null,
    TransportMode? TransportOverride = null,
    TrafficDirection DefaultRouteDirection = TrafficDirection.Both);

public sealed record AppPolicyEntry(
    string AppId,
    string DisplayName,
    IReadOnlyList<string> PoliticalParentGroupIds,
    RouteDecision? DefaultRoute = null,
    TransportMode? TransportOverride = null,
    bool SupportsProxyProtocol = true,
    TrafficDirection DefaultRouteDirection = TrafficDirection.Both);

public sealed record PolicyRule(
    string RuleId,
    RuleScopeKind ScopeKind,
    string? ScopeId,
    DestinationMatchKind MatchKind,
    string DestinationPattern,
    RouteDecision Decision,
    bool IsEnabled = true,
    string? Notes = null,
    bool IsScheduleEnabled = false,
    TimeSpan? ScheduleStart = null,
    TimeSpan? ScheduleEnd = null,
    IReadOnlyList<DayOfWeek>? ScheduleDays = null,
    DateTimeOffset? ExpiresAtUtc = null,
    TrafficDirection Direction = TrafficDirection.Both,
    PolicyRuleOrigin Origin = PolicyRuleOrigin.Unspecified);

public sealed record BlockOverlayEntry(
    string OverlayId,
    RuleScopeKind ScopeKind,
    string? ScopeId,
    DestinationMatchKind MatchKind,
    string DestinationPattern,
    DateTimeOffset AppliedAtUtc,
    string Reason = "ImmediateBlockOverlay",
    TrafficDirection Direction = TrafficDirection.Both,
    DateTimeOffset? ExpiresAtUtc = null,
    PolicyRuleOrigin Origin = PolicyRuleOrigin.Unspecified);

public sealed record PolicyConflict(
    string ConflictId,
    RuleScopeKind ScopeKind,
    string? ScopeId,
    string? DestinationPattern,
    string Code,
    string Description,
    IReadOnlyList<string> ConflictingRuleIds,
    string? ManualWinnerRuleId = null);

public sealed record PolicyGenerationInfo(
    long Generation,
    string PolicyId,
    PolicyGenerationStatus Status,
    string ContentHash,
    DateTimeOffset CreatedAtUtc,
    string Reason = "");

public sealed record PolicyDocument(
    int SchemaVersion,
    long Generation,
    string PolicyId,
    FirewallProtectionMode ProtectionMode,
    TransportMode GlobalTransportMode,
    RouteDecision? GlobalDefaultRoute,
    IReadOnlyList<ProxyProfile> Profiles,
    IReadOnlyList<PolicyGroup> Groups,
    IReadOnlyList<AppPolicyEntry> Apps,
    IReadOnlyList<PolicyRule> Rules,
    IReadOnlyList<BlockOverlayEntry> BlockOverlays,
    IReadOnlyDictionary<string, string>? ManualConflictWinners = null,
    IReadOnlyList<SubscriptionSource>? Subscriptions = null,
    IReadOnlyList<FirewallSystemException>? EnabledSystemExceptions = null,
    PolicyListMode ListMode = PolicyListMode.BlackList,
    string? DefaultProxyProfileId = null,
    RuleApplicationMode RuleApplicationMode = RuleApplicationMode.PendingRestart,
    int LocalProxyPort = 8000,
    CoreEngineKind ActiveCore = CoreEngineKind.SingBox,
    bool DisableIpv6Dns = true,
    string BootstrapDnsServer = "1.1.1.1",
    bool EnableDoh = false,
    string? DohEndpoint = null,
    bool EnableLocalDnsProxy = false,
    int LocalDnsPort = 53,
    IReadOnlyList<PolicyRule>? FirewallRules = null,
    IReadOnlyList<PolicyRule>? ProxyRules = null)
{
    public static PolicyDocument CreateEmpty() => new(
        SchemaVersion: 1,
        Generation: 0,
        PolicyId: Guid.NewGuid().ToString("N"),
        ProtectionMode: FirewallProtectionMode.Normal,
        GlobalTransportMode: TransportMode.ProxyOnly,
        GlobalDefaultRoute: null,
        Profiles: Array.Empty<ProxyProfile>(),
        Groups: Array.Empty<PolicyGroup>(),
        Apps: Array.Empty<AppPolicyEntry>(),
        Rules: Array.Empty<PolicyRule>(),
        BlockOverlays: Array.Empty<BlockOverlayEntry>(),
        ManualConflictWinners: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
        Subscriptions: Array.Empty<SubscriptionSource>(),
        EnabledSystemExceptions: Array.Empty<FirewallSystemException>(),
        ListMode: PolicyListMode.BlackList,
        DefaultProxyProfileId: null,
        RuleApplicationMode: RuleApplicationMode.PendingRestart,
        LocalProxyPort: 8000,
        FirewallRules: Array.Empty<PolicyRule>(),
        ProxyRules: Array.Empty<PolicyRule>());
}

public sealed record ConnectionQuery(
    string AppId,
    string Destination,
    NetworkZone Zone = NetworkZone.Internet,
    bool ViaLocalProxyEndpoint = false,
    TrafficDirection Direction = TrafficDirection.Outbound,
    int? Port = null,
    string? Protocol = null,
    string? ServiceName = null);

public enum FirewallCheckpointDecision
{
    Block = 0,
    Allow = 1
}

public sealed record FirewallEvaluationResult(
    FirewallCheckpointDecision Action,
    PriorityLevel WinningLevel,
    string? WinningRuleId,
    string ReasonCode,
    string Explanation,
    long ActiveGeneration,
    bool AppliedFromBlockOverlay,
    bool IsLanOnly)
{
    public bool IsAllowed => Action == FirewallCheckpointDecision.Allow;
}

public sealed record ProxyEvaluationResult(
    RouteAction Action,
    string? ProfileId,
    PriorityLevel WinningLevel,
    string? WinningRuleId,
    string ReasonCode,
    string Explanation,
    bool AppliedFromBlockOverlay,
    bool IsLanOnly);

public sealed record PolicyEvaluationResult(
    RouteAction Action,
    string? ProfileId,
    TransportMode EffectiveTransport,
    PriorityLevel WinningLevel,
    string? WinningRuleId,
    string ReasonCode,
    string Explanation,
    long ActiveGeneration,
    bool AppliedFromBlockOverlay,
    bool HasPendingRestart,
    bool IsLanOnly,
    FirewallEvaluationResult? Checkpoint1 = null,
    ProxyEvaluationResult? Checkpoint2 = null);

/// <summary>
/// Shared rule-ID and executable naming conventions for Allow Essentials across UI and coordinator.
/// </summary>
public static class EssentialRuleConventions
{
    public const string RuleIdPrefix = "essential-";
    public const string ProxyControlRuleId = "essential-proxycontrol";
    public const string SingBoxRuleId = "essential-sing-box";
    public const string XrayRuleId = "essential-xray";

    public static bool IsEssentialRuleId(string? ruleId) =>
        !string.IsNullOrWhiteSpace(ruleId)
        && ruleId.StartsWith(RuleIdPrefix, StringComparison.OrdinalIgnoreCase);

    public static string GetCoreRuleId(CoreEngineKind core) =>
        core == CoreEngineKind.Xray ? XrayRuleId : SingBoxRuleId;

    public static string GetCoreExecutableName(CoreEngineKind core) =>
        core == CoreEngineKind.Xray ? "xray.exe" : "sing-box.exe";

    public static bool TryGetCoreTarget(
        string? ruleId,
        string? scopeId,
        bool isAppScope,
        out CoreEngineKind targetCore)
    {
        if (IsEssentialRuleId(ruleId))
        {
            if (string.Equals(ruleId, SingBoxRuleId, StringComparison.OrdinalIgnoreCase))
            {
                targetCore = CoreEngineKind.SingBox;
                return true;
            }

            if (string.Equals(ruleId, XrayRuleId, StringComparison.OrdinalIgnoreCase))
            {
                targetCore = CoreEngineKind.Xray;
                return true;
            }

            if (isAppScope && !string.IsNullOrWhiteSpace(scopeId))
            {
                string fileName = Path.GetFileName(scopeId.Trim());
                if (string.Equals(fileName, "sing-box.exe", StringComparison.OrdinalIgnoreCase))
                {
                    targetCore = CoreEngineKind.SingBox;
                    return true;
                }

                if (string.Equals(fileName, "xray.exe", StringComparison.OrdinalIgnoreCase))
                {
                    targetCore = CoreEngineKind.Xray;
                    return true;
                }
            }
        }

        targetCore = default;
        return false;
    }

    public static IReadOnlyList<PolicyRule> PruneInactiveCoreEssentialRules(
        IReadOnlyList<PolicyRule> rules,
        CoreEngineKind activeCore) =>
        rules
            .Where(r => !(TryGetCoreTarget(r.RuleId, r.ScopeId, r.ScopeKind == RuleScopeKind.App, out var targetCore)
                          && targetCore != activeCore))
            .ToList();

    public static string? FindCoreExecutable(string exeName)
    {
        if (string.IsNullOrWhiteSpace(exeName)) return null;

        string baseDir = AppContext.BaseDirectory;
        string direct = Path.Combine(baseDir, "cores", exeName);
        if (File.Exists(direct)) return direct;

        string? dir = baseDir.TrimEnd(Path.DirectorySeparatorChar);
        for (int i = 0; i < 6 && !string.IsNullOrEmpty(dir); i++)
        {
            string? parent = Directory.GetParent(dir)?.FullName;
            if (string.IsNullOrEmpty(parent)) break;

            string sibling = Path.Combine(parent, "cores", exeName);
            if (File.Exists(sibling)) return sibling;

            string artifactsCore = Path.Combine(parent, "artifacts", "cores", exeName);
            if (File.Exists(artifactsCore)) return artifactsCore;

            dir = parent;
        }

        return null;
    }
}

/// <summary>
/// Distinguishes FireWall rules/overlays (fw-, monitor-, essential-) from Proxy rules/overlays (ui-).
/// </summary>
public static class PolicyRuleClassifier
{
    public static bool IsFirewallRuleId(string? ruleId) =>
        !string.IsNullOrWhiteSpace(ruleId)
        && (ruleId.StartsWith("fw-", StringComparison.OrdinalIgnoreCase)
            || ruleId.StartsWith("monitor-", StringComparison.OrdinalIgnoreCase)
            || EssentialRuleConventions.IsEssentialRuleId(ruleId));

    public static bool IsProxyRuleId(string? ruleId) =>
        !string.IsNullOrWhiteSpace(ruleId)
        && ruleId.StartsWith("ui-", StringComparison.OrdinalIgnoreCase);

    public static bool IsFirewallOverlayId(string? overlayId) =>
        !string.IsNullOrWhiteSpace(overlayId)
        && (overlayId.StartsWith("overlay-fw-", StringComparison.OrdinalIgnoreCase)
            || overlayId.StartsWith("overlay-monitor-", StringComparison.OrdinalIgnoreCase)
            || overlayId.StartsWith("overlay-essential-", StringComparison.OrdinalIgnoreCase));

    public static bool IsProxyOverlayId(string? overlayId) =>
        !string.IsNullOrWhiteSpace(overlayId)
        && overlayId.StartsWith("overlay-ui-", StringComparison.OrdinalIgnoreCase);

    public static PolicyRuleOrigin ResolveOrigin(PolicyRule rule)
    {
        if (rule.Origin != PolicyRuleOrigin.Unspecified)
        {
            return rule.Origin;
        }

        if (IsProxyRuleId(rule.RuleId))
        {
            return PolicyRuleOrigin.Proxy;
        }

        return IsFirewallRuleId(rule.RuleId)
            ? PolicyRuleOrigin.Firewall
            : PolicyRuleOrigin.Unspecified;
    }

    public static PolicyRuleOrigin ResolveOverlayOrigin(BlockOverlayEntry overlay)
    {
        if (overlay.Origin != PolicyRuleOrigin.Unspecified)
        {
            return overlay.Origin;
        }

        if (IsProxyOverlayId(overlay.OverlayId))
        {
            return PolicyRuleOrigin.Proxy;
        }

        return IsFirewallOverlayId(overlay.OverlayId)
            ? PolicyRuleOrigin.Firewall
            : PolicyRuleOrigin.Unspecified;
    }

    public static bool IsFirewallScopedRule(PolicyRule rule) =>
        ResolveOrigin(rule) == PolicyRuleOrigin.Firewall;

    public static bool IsFirewallBlockRule(PolicyRule rule) =>
        rule.Decision.Action == RouteAction.Block
        && ResolveOrigin(rule) == PolicyRuleOrigin.Firewall;

    public static bool IsProxyRule(PolicyRule rule) =>
        ResolveOrigin(rule) == PolicyRuleOrigin.Proxy;

    public static bool IsProxyBlockRule(PolicyRule rule) =>
        rule.Decision.Action == RouteAction.Block
        && ResolveOrigin(rule) == PolicyRuleOrigin.Proxy;

    public static bool IsFirewallOverlay(BlockOverlayEntry overlay) =>
        ResolveOverlayOrigin(overlay) == PolicyRuleOrigin.Firewall;

    public static bool IsProxyOverlay(BlockOverlayEntry overlay) =>
        ResolveOverlayOrigin(overlay) == PolicyRuleOrigin.Proxy;
}

/// <summary>
/// Normalizes legacy mixed <see cref="PolicyDocument.Rules"/> into explicit
/// <see cref="PolicyDocument.FirewallRules"/> (КПП 1) and <see cref="PolicyDocument.ProxyRules"/> (КПП 2)
/// while preserving backward compatibility for existing consumers.
/// </summary>
public static class PolicyDocumentSchemaMigrator
{
    public static PolicyRule NormalizeFirewallRule(PolicyRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);

        bool isLegacyMonitorProxy =
            !string.IsNullOrWhiteSpace(rule.RuleId)
            && rule.RuleId.StartsWith("monitor-", StringComparison.OrdinalIgnoreCase)
            && rule.Decision.Action == RouteAction.Proxy;

        RouteDecision normalizedDecision = isLegacyMonitorProxy
            ? rule.Decision with { Action = RouteAction.Direct, ProfileId = null }
            : rule.Decision;

        return rule with
        {
            Decision = normalizedDecision,
            Origin = PolicyRuleOrigin.Firewall
        };
    }

    public static PolicyDocument Normalize(PolicyDocument document)
    {
        ArgumentNullException.ThrowIfNull(document);

        bool hasNonEmptyFirewall = document.FirewallRules is { Count: > 0 };
        bool hasNonEmptyProxy = document.ProxyRules is { Count: > 0 };
        bool hasLegacyMixedRules = !hasNonEmptyFirewall && !hasNonEmptyProxy && document.Rules is { Count: > 0 };

        if (document.FirewallRules != null && document.ProxyRules != null && !hasLegacyMixedRules)
        {
            return document;
        }

        var firewallRules = new List<PolicyRule>();
        var proxyRules = new List<PolicyRule>();

        foreach (PolicyRule rule in document.Rules ?? Array.Empty<PolicyRule>())
        {
            PolicyRuleOrigin origin = PolicyRuleClassifier.ResolveOrigin(rule);
            if (origin == PolicyRuleOrigin.Firewall)
            {
                firewallRules.Add(NormalizeFirewallRule(rule));
            }
            else
            {
                proxyRules.Add(origin == PolicyRuleOrigin.Proxy
                    ? rule with { Origin = PolicyRuleOrigin.Proxy }
                    : rule);
            }
        }

        return document with
        {
            FirewallRules = hasNonEmptyFirewall ? document.FirewallRules : firewallRules,
            ProxyRules = hasNonEmptyProxy ? document.ProxyRules : proxyRules
        };
    }

    public static IReadOnlyList<PolicyRule> GetNormalizedFirewallRules(PolicyDocument document)
    {
        ArgumentNullException.ThrowIfNull(document);
        PolicyDocument normalized = Normalize(document);
        return (normalized.FirewallRules ?? Array.Empty<PolicyRule>())
            .Select(NormalizeFirewallRule)
            .ToList();
    }

    public static IReadOnlyList<PolicyRule> CombineRulesForCompatibility(
        IReadOnlyList<PolicyRule> firewallRules,
        IReadOnlyList<PolicyRule> proxyRules)
    {
        var combined = new List<PolicyRule>(firewallRules.Count + proxyRules.Count);
        var seenIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (PolicyRule rule in proxyRules)
        {
            if (seenIds.Add(rule.RuleId))
            {
                combined.Add(rule);
            }
        }

        foreach (PolicyRule rule in firewallRules)
        {
            if (seenIds.Add(rule.RuleId))
            {
                combined.Add(rule);
            }
        }

        return combined;
    }
}
