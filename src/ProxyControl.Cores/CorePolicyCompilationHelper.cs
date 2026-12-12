using ProxyControl.Contracts;
using ProxyControl.Domain;

namespace ProxyControl.Cores;

internal sealed record CompiledCoreRuleSpec(
    int Rank,
    RuleScopeKind ScopeKind,
    IReadOnlyList<string> AppTargets,
    DestinationMatchKind MatchKind,
    string DestinationPattern,
    string OutboundTag,
    bool LanOnly,
    bool IsGlobalPostAuth);

/// <summary>
/// Shared ADR 0002 / ADR 0007 policy compiler for sing-box and Xray config generators.
/// Avoids duplicating schedule filtering, group hierarchy expansion, default route inheritance,
/// strict path normalization, and port collision avoidance across cores.
/// </summary>
public static class CorePortResolver
{
    public static (int SocksPort, int HttpPort) ResolveRuntimePorts(
        int desiredSocksPort,
        int desiredHttpPort,
        int localProxyPort,
        int localDnsPort = 53) =>
        CorePolicyCompilationHelper.ResolveNonCollidingCorePorts(desiredSocksPort, desiredHttpPort, localProxyPort, localDnsPort);
}

public static class CoreBypassProcessHelper
{
    public static IReadOnlyList<string> BuildCoreBypassProcesses(
        string? proxyControlExePath = null,
        string? singBoxExePath = null,
        string? xrayExePath = null) =>
        CorePolicyCompilationHelper.BuildCoreBypassProcesses(proxyControlExePath, singBoxExePath, xrayExePath);
}

internal static class CorePolicyCompilationHelper
{
    private const int RankConflictBlock = 100;
    private const int RankAppOverlay = 150;
    private const int RankAppExactBase = 200;
    private const int RankAppWildcardBase = 300;
    private const int RankGlobalBlockBase = 400;
    private const int RankAppAnyBase = 500;
    private const int RankAppDefault = 550;
    private const int RankGroupOverlayBase = 595;
    private const int RankGroupDestBase = 600;
    private const int RankGroupAnyBase = 700;
    private const int RankGroupDefaultBase = 705;
    private const int RankModeDefault = 850;
    private const int RankGlobalLanOnlyBase = 900;
    private const int RankGlobalAllowBase = 920;

    public static readonly string[] DefaultCoreBypassProcesses =
    {
        "ProxyControl.exe",
        "ProxyControl.Network.Service.exe",
        "sing-box.exe",
        "xray.exe"
    };

    public static IReadOnlyList<string> BuildCoreBypassProcesses(
        string? proxyControlExePath = null,
        string? singBoxExePath = null,
        string? xrayExePath = null)
    {
        var list = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddNormalizedOrFallback(string? rootedCandidate, string fallbackExe)
        {
            string entry = !string.IsNullOrWhiteSpace(rootedCandidate) && AppPathMatcher.IsRootedPath(rootedCandidate)
                ? AppPathMatcher.NormalizeFullPath(rootedCandidate!)
                : fallbackExe;
            if (seen.Add(entry))
            {
                list.Add(entry);
            }
        }

        AddNormalizedOrFallback(proxyControlExePath, "ProxyControl.exe");
        AddNormalizedOrFallback(null, "ProxyControl.Network.Service.exe");
        AddNormalizedOrFallback(singBoxExePath, "sing-box.exe");
        AddNormalizedOrFallback(xrayExePath, "xray.exe");
        return list;
    }

    public static int NormalizePort(int port, int fallback) =>
        port is >= 1 and <= 65535 ? port : fallback;

    public static (int SocksPort, int HttpPort) ResolveNonCollidingCorePorts(
        int desiredSocksPort,
        int desiredHttpPort,
        int localProxyPort,
        int localDnsPort = 53)
    {
        int socks = NormalizePort(desiredSocksPort, 10808);
        socks = AdvancePastCollisions(socks, localProxyPort, localDnsPort, extraAvoid: -1);

        int http = NormalizePort(desiredHttpPort, socks == 65535 ? 10809 : socks + 1);
        http = AdvancePastCollisions(http, localProxyPort, localDnsPort, extraAvoid: socks);

        return (socks, http);
    }

    private static int AdvancePastCollisions(int port, int localProxyPort, int localDnsPort, int extraAvoid)
    {
        for (int i = 0; i < 1000; i++)
        {
            if (port != localProxyPort && port != localDnsPort && port != extraAvoid)
            {
                return port;
            }
            port = port >= 65535 ? 10240 : port + 1;
        }
        return port;
    }

    public static string EnsureExeSuffix(string appName)
    {
        string trimmed = Path.GetFileName(appName.Trim());
        return trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? trimmed : trimmed + ".exe";
    }

    public static bool IsLanOrMulticastPattern(string pattern)
    {
        if (!WfpFilterPlanCompiler.TryParseEndpointOrCidr(pattern, out System.Net.IPAddress? ip, out byte? prefix, out _))
        {
            return false;
        }
        return ip != null && WfpFilterPlanCompiler.IsLanRange(ip, prefix);
    }

    public static string ResolveOutboundTag(
        RouteDecision? decision,
        PolicyDocument? policy,
        IReadOnlyDictionary<string, string> profileTagMap,
        string fallbackOutbound)
    {
        if (decision == null) return fallbackOutbound;
        if (decision.Action == RouteAction.Block) return "block";
        if (decision.LanOnly || decision.Action == RouteAction.Direct) return "direct";

        if (decision.Action == RouteAction.Proxy)
        {
            string? resolvedProfileId = !string.IsNullOrWhiteSpace(decision.ProfileId)
                ? decision.ProfileId
                : (!string.IsNullOrWhiteSpace(policy?.DefaultProxyProfileId)
                    ? policy!.DefaultProxyProfileId
                    : (policy?.GlobalDefaultRoute?.Action == RouteAction.Proxy && !string.IsNullOrWhiteSpace(policy.GlobalDefaultRoute.ProfileId)
                        ? policy.GlobalDefaultRoute.ProfileId
                        : null));

            if (!string.IsNullOrWhiteSpace(resolvedProfileId))
            {
                if (policy != null)
                {
                    ProxyProfile? profile = policy.Profiles.FirstOrDefault(p =>
                        string.Equals(p.ProfileId, resolvedProfileId, StringComparison.OrdinalIgnoreCase));
                    if (profile != null && !string.IsNullOrEmpty(profile.SubscriptionId) && !profile.IsPinned)
                    {
                        return "block";
                    }
                }

                return profileTagMap.TryGetValue(resolvedProfileId!, out string? mappedTag)
                    ? mappedTag
                    : "block"; // Fail-closed when requested profile is missing/disabled/unsupported
            }

            return policy != null ? "block" : "proxy";
        }

        return fallbackOutbound;
    }

    public static (IReadOnlyList<CompiledCoreRuleSpec> PreAuthRules, IReadOnlyList<CompiledCoreRuleSpec> PostAuthGlobalRules) CompilePolicyRules(
        PolicyDocument policy,
        IReadOnlyDictionary<string, string> profileTagMap,
        DateTimeOffset effectiveNow)
    {
        bool isBlockAll = policy.ProtectionMode == FirewallProtectionMode.BlockAll;
        var preAuth = new List<CompiledCoreRuleSpec>();
        var postAuth = new List<CompiledCoreRuleSpec>();

        Dictionary<string, PolicyGroup> groupsById = policy.Groups
            .GroupBy(g => g.GroupId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        // Level 1: Multiple political parent groups -> Conflict Block
        if (!isBlockAll)
        {
            foreach (AppPolicyEntry app in policy.Apps.Where(a => a.PoliticalParentGroupIds.Count > 1))
            {
                preAuth.Add(new CompiledCoreRuleSpec(
                    Rank: RankConflictBlock,
                    ScopeKind: RuleScopeKind.App,
                    AppTargets: new[] { app.AppId },
                    MatchKind: DestinationMatchKind.Any,
                    DestinationPattern: "*",
                    OutboundTag: "block",
                    LanOnly: false,
                    IsGlobalPostAuth: false));
            }
        }

        // Immediate BlockOverlays (App=150, Global=400, Group=595+depth*10)
        foreach (BlockOverlayEntry overlay in policy.BlockOverlays)
        {
            if (overlay.ExpiresAtUtc.HasValue && effectiveNow >= overlay.ExpiresAtUtc.Value) continue;
            if (overlay.Direction == TrafficDirection.Inbound) continue;

            if (overlay.ScopeKind == RuleScopeKind.Group)
            {
                if (string.IsNullOrWhiteSpace(overlay.ScopeId)) continue;
                foreach (var (depth, appIds) in GetGroupDescendantAppsByDepth(overlay.ScopeId!, policy, groupsById, includeMultiParent: true))
                {
                    if (appIds.Count == 0) continue;
                    preAuth.Add(new CompiledCoreRuleSpec(
                        Rank: RankGroupOverlayBase + depth * 10,
                        ScopeKind: RuleScopeKind.Group,
                        AppTargets: appIds,
                        MatchKind: overlay.MatchKind,
                        DestinationPattern: overlay.DestinationPattern,
                        OutboundTag: "block",
                        LanOnly: false,
                        IsGlobalPostAuth: false));
                }
                continue;
            }

            if (overlay.ScopeKind == RuleScopeKind.App)
            {
                if (string.IsNullOrWhiteSpace(overlay.ScopeId)) continue;
                preAuth.Add(new CompiledCoreRuleSpec(
                    Rank: RankAppOverlay,
                    ScopeKind: RuleScopeKind.App,
                    AppTargets: new[] { overlay.ScopeId! },
                    MatchKind: overlay.MatchKind,
                    DestinationPattern: overlay.DestinationPattern,
                    OutboundTag: "block",
                    LanOnly: false,
                    IsGlobalPostAuth: false));
                continue;
            }

            preAuth.Add(new CompiledCoreRuleSpec(
                Rank: RankGlobalBlockBase,
                ScopeKind: RuleScopeKind.Global,
                AppTargets: Array.Empty<string>(),
                MatchKind: overlay.MatchKind,
                DestinationPattern: overlay.DestinationPattern,
                OutboundTag: "block",
                LanOnly: false,
                IsGlobalPostAuth: false));
        }

        // PolicyRule entries (active at effectiveNow, Outbound/Both)
        foreach (PolicyRule pRule in policy.Rules)
        {
            if (!PolicyRuleSchedule.IsActiveAt(pRule, effectiveNow)) continue;
            if (pRule.Direction == TrafficDirection.Inbound) continue;
            // Only skip ProxyControl/core essential rules (already scoped to tun-in self-bypass) so ProxyControl->mixed-in forwarding doesn't short-circuit
            if (IsCoreOrProxyControlEssentialRule(pRule)) continue;
            if (isBlockAll && pRule.Decision.Action is RouteAction.Direct or RouteAction.Proxy) continue;

            string outboundTag = ResolveOutboundTag(pRule.Decision, policy, profileTagMap, "block");
            int actionTie = pRule.Decision.Action == RouteAction.Block ? 0 : 1;

            if (pRule.ScopeKind == RuleScopeKind.App)
            {
                if (string.IsNullOrWhiteSpace(pRule.ScopeId)) continue;
                int rank = pRule.MatchKind switch
                {
                    DestinationMatchKind.ExactDomain or DestinationMatchKind.ExactIp => RankAppExactBase + actionTie,
                    DestinationMatchKind.WildcardDomain or DestinationMatchKind.Cidr => RankAppWildcardBase + actionTie,
                    _ => RankAppAnyBase + actionTie
                };
                preAuth.Add(new CompiledCoreRuleSpec(
                    Rank: rank,
                    ScopeKind: RuleScopeKind.App,
                    AppTargets: new[] { pRule.ScopeId! },
                    MatchKind: pRule.MatchKind,
                    DestinationPattern: pRule.DestinationPattern,
                    OutboundTag: outboundTag,
                    LanOnly: pRule.Decision.LanOnly,
                    IsGlobalPostAuth: false));
                continue;
            }

            if (pRule.ScopeKind == RuleScopeKind.Group)
            {
                if (string.IsNullOrWhiteSpace(pRule.ScopeId)) continue;
                bool includeMultiParent = pRule.Decision.Action == RouteAction.Block;
                foreach (var (depth, appIds) in GetGroupDescendantAppsByDepth(pRule.ScopeId!, policy, groupsById, includeMultiParent))
                {
                    if (appIds.Count == 0) continue;
                    int rank = pRule.MatchKind == DestinationMatchKind.Any
                        ? RankGroupAnyBase + depth * 10 + actionTie
                        : RankGroupDestBase + depth * 10 + GetDestinationSpecificityOffset(pRule.MatchKind) + actionTie;

                    preAuth.Add(new CompiledCoreRuleSpec(
                        Rank: rank,
                        ScopeKind: RuleScopeKind.Group,
                        AppTargets: appIds,
                        MatchKind: pRule.MatchKind,
                        DestinationPattern: pRule.DestinationPattern,
                        OutboundTag: outboundTag,
                        LanOnly: pRule.Decision.LanOnly,
                        IsGlobalPostAuth: false));
                }
                continue;
            }

            // Global rules
            if (pRule.Decision.Action == RouteAction.Block)
            {
                int rank = RankGlobalBlockBase + GetDestinationSpecificityOffset(pRule.MatchKind);
                preAuth.Add(new CompiledCoreRuleSpec(
                    Rank: rank,
                    ScopeKind: RuleScopeKind.Global,
                    AppTargets: Array.Empty<string>(),
                    MatchKind: pRule.MatchKind,
                    DestinationPattern: pRule.DestinationPattern,
                    OutboundTag: "block",
                    LanOnly: pRule.Decision.LanOnly,
                    IsGlobalPostAuth: false));
            }
            else if (pRule.Decision.LanOnly)
            {
                // Global LanOnly non-Block rules precede auth_user/user forwarding so LAN domains aren't sent to proxy
                int rank = RankGlobalLanOnlyBase + GetDestinationSpecificityOffset(pRule.MatchKind);
                preAuth.Add(new CompiledCoreRuleSpec(
                    Rank: rank,
                    ScopeKind: RuleScopeKind.Global,
                    AppTargets: Array.Empty<string>(),
                    MatchKind: pRule.MatchKind,
                    DestinationPattern: pRule.DestinationPattern,
                    OutboundTag: outboundTag,
                    LanOnly: true,
                    IsGlobalPostAuth: false));
            }
            else
            {
                int rank = RankGlobalAllowBase + GetDestinationSpecificityOffset(pRule.MatchKind) + actionTie;
                postAuth.Add(new CompiledCoreRuleSpec(
                    Rank: rank,
                    ScopeKind: RuleScopeKind.Global,
                    AppTargets: Array.Empty<string>(),
                    MatchKind: pRule.MatchKind,
                    DestinationPattern: pRule.DestinationPattern,
                    OutboundTag: outboundTag,
                    LanOnly: false,
                    IsGlobalPostAuth: true));
            }
        }

        // AppPolicyEntry.DefaultRoute (Level 5b), Group.DefaultRoute (Level 7), and BlackList/WhiteList mode defaults (Rank 850)
        if (!isBlockAll)
        {
            foreach (AppPolicyEntry app in policy.Apps)
            {
                if (app.PoliticalParentGroupIds.Count > 1) continue;

                if (app.DefaultRoute != null)
                {
                    if (app.DefaultRouteDirection != TrafficDirection.Inbound)
                    {
                        string outboundTag = ResolveOutboundTag(app.DefaultRoute, policy, profileTagMap, "block");
                        preAuth.Add(new CompiledCoreRuleSpec(
                            Rank: RankAppDefault,
                            ScopeKind: RuleScopeKind.App,
                            AppTargets: new[] { app.AppId },
                            MatchKind: DestinationMatchKind.Any,
                            DestinationPattern: "*",
                            OutboundTag: outboundTag,
                            LanOnly: app.DefaultRoute.LanOnly,
                            IsGlobalPostAuth: false));
                        continue;
                    }
                }

                (RouteDecision Decision, int Depth)? groupDefault = FindNearestGroupDefaultRoute(app, groupsById);
                if (groupDefault != null)
                {
                    string outboundTag = ResolveOutboundTag(groupDefault.Value.Decision, policy, profileTagMap, "block");
                    preAuth.Add(new CompiledCoreRuleSpec(
                        Rank: RankGroupDefaultBase + groupDefault.Value.Depth * 10,
                        ScopeKind: RuleScopeKind.App,
                        AppTargets: new[] { app.AppId },
                        MatchKind: DestinationMatchKind.Any,
                        DestinationPattern: "*",
                        OutboundTag: outboundTag,
                        LanOnly: groupDefault.Value.Decision.LanOnly,
                        IsGlobalPostAuth: false));
                    continue;
                }

                if (app.DefaultRoute != null || FindNearestGroupDefaultRoute(app, groupsById, includeInbound: true) != null)
                {
                    continue;
                }

                // Mode-derived default for explicitly listed apps without an explicit DefaultRoute (ADR 0002 Level 5 > Level 8, ADR 0007: BlackList -> Proxy, WhiteList -> Direct)
                RouteDecision modeDecision = policy.ListMode == PolicyListMode.BlackList
                    ? new RouteDecision(RouteAction.Proxy, policy.DefaultProxyProfileId ?? policy.GlobalDefaultRoute?.ProfileId)
                    : new RouteDecision(RouteAction.Direct);
                string modeOutbound = ResolveOutboundTag(modeDecision, policy, profileTagMap, "block");

                preAuth.Add(new CompiledCoreRuleSpec(
                    Rank: RankModeDefault,
                    ScopeKind: RuleScopeKind.App,
                    AppTargets: new[] { app.AppId },
                    MatchKind: DestinationMatchKind.Any,
                    DestinationPattern: "*",
                    OutboundTag: modeOutbound,
                    LanOnly: false,
                    IsGlobalPostAuth: false));
            }
        }

        return (
            preAuth.OrderBy(r => r.Rank).ToList(),
            postAuth.OrderBy(r => r.Rank).ToList());
    }

    private static bool IsCoreOrProxyControlEssentialRule(PolicyRule rule) =>
        string.Equals(rule.RuleId, EssentialRuleConventions.ProxyControlRuleId, StringComparison.OrdinalIgnoreCase)
        || EssentialRuleConventions.TryGetCoreTarget(rule.RuleId, rule.ScopeId, rule.ScopeKind == RuleScopeKind.App, out _);

    private static int GetDestinationSpecificityOffset(DestinationMatchKind matchKind) => matchKind switch
    {
        DestinationMatchKind.ExactDomain or DestinationMatchKind.ExactIp => 0,
        DestinationMatchKind.WildcardDomain or DestinationMatchKind.Cidr => 2,
        _ => 4
    };

    private static (RouteDecision Decision, int Depth)? FindNearestGroupDefaultRoute(
        AppPolicyEntry app,
        IReadOnlyDictionary<string, PolicyGroup> groupsById,
        bool includeInbound = false)
    {
        if (app.PoliticalParentGroupIds.Count != 1) return null;

        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string? currentGroupId = app.PoliticalParentGroupIds[0];
        int depth = 0;

        while (!string.IsNullOrWhiteSpace(currentGroupId)
            && visited.Add(currentGroupId!)
            && groupsById.TryGetValue(currentGroupId!, out PolicyGroup? group))
        {
            if (group.DefaultRoute != null
                && (includeInbound || group.DefaultRouteDirection != TrafficDirection.Inbound))
            {
                return (group.DefaultRoute, depth);
            }

            currentGroupId = group.ParentGroupId;
            depth++;
        }

        return null;
    }

    private static IReadOnlyList<(int Depth, List<string> AppIds)> GetGroupDescendantAppsByDepth(
        string targetGroupId,
        PolicyDocument policy,
        IReadOnlyDictionary<string, PolicyGroup> groupsById,
        bool includeMultiParent)
    {
        var resultByDepth = new Dictionary<int, List<string>>();

        foreach (AppPolicyEntry app in policy.Apps)
        {
            if (app.PoliticalParentGroupIds.Count == 0) continue;
            if (!includeMultiParent && app.PoliticalParentGroupIds.Count > 1) continue;

            int? matchedDepth = null;
            foreach (string parentGroupId in app.PoliticalParentGroupIds)
            {
                var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                string? current = parentGroupId;
                int depth = 0;
                while (!string.IsNullOrWhiteSpace(current) && visited.Add(current!))
                {
                    if (string.Equals(current!.Trim(), targetGroupId.Trim(), StringComparison.OrdinalIgnoreCase))
                    {
                        matchedDepth = matchedDepth.HasValue ? Math.Min(matchedDepth.Value, depth) : depth;
                        break;
                    }

                    if (!groupsById.TryGetValue(current!, out PolicyGroup? grp)) break;
                    current = grp.ParentGroupId;
                    depth++;
                }
            }

            if (matchedDepth.HasValue)
            {
                if (!resultByDepth.TryGetValue(matchedDepth.Value, out List<string>? list))
                {
                    list = new List<string>();
                    resultByDepth[matchedDepth.Value] = list;
                }
                list.Add(app.AppId);
            }
        }

        return resultByDepth
            .OrderBy(kv => kv.Key)
            .Select(kv => (kv.Key, kv.Value))
            .ToList();
    }

    public static string ResolveFinalOutboundTag(
        PolicyDocument? policy,
        IReadOnlyDictionary<string, string> profileTagMap)
    {
        if (policy == null)
        {
            return "proxy";
        }

        if (policy.ProtectionMode is FirewallProtectionMode.Normal or FirewallProtectionMode.BlockAll)
        {
            return "block";
        }

        if (policy.ProtectionMode == FirewallProtectionMode.Disabled)
        {
            if (policy.GlobalDefaultRoute == null || policy.GlobalDefaultRoute.Action == RouteAction.Block)
            {
                return "direct";
            }

            string resolved = ResolveOutboundTag(policy.GlobalDefaultRoute, policy, profileTagMap, "direct");
            return string.Equals(resolved, "block", StringComparison.Ordinal) ? "direct" : resolved;
        }

        return policy.GlobalDefaultRoute != null
            ? ResolveOutboundTag(policy.GlobalDefaultRoute, policy, profileTagMap, "block")
            : "direct";
    }

    public static ProxyProfile? ResolveDefaultProfile(
        IReadOnlyList<ProxyProfile> validProfiles,
        IReadOnlyList<ProxyProfile> enabledProfiles,
        IReadOnlyList<string> validationErrors,
        string coreName,
        PolicyDocument? policy,
        string? defaultProfileId)
    {
        bool hasExplicitDefault = !string.IsNullOrWhiteSpace(defaultProfileId);
        ProxyProfile? defaultProfile = hasExplicitDefault
            ? validProfiles.FirstOrDefault(p => string.Equals(p.ProfileId, defaultProfileId, StringComparison.OrdinalIgnoreCase))
            : (policy == null ? validProfiles[0] : null);

        if (hasExplicitDefault && defaultProfile == null)
        {
            string? specificError = validationErrors.FirstOrDefault(e =>
                enabledProfiles.Any(ep => string.Equals(ep.ProfileId, defaultProfileId, StringComparison.OrdinalIgnoreCase) && e.StartsWith(ep.Name + ":", StringComparison.Ordinal)));
            throw new InvalidOperationException(specificError != null
                ? $"Selected server is not supported by {coreName} ({specificError})."
                : $"Selected default profile '{defaultProfileId}' is not available in enabled {coreName} profiles.");
        }

        return defaultProfile;
    }
}
