using ProxyControl.Contracts;
using ProxyControl.Domain;
using ProxyControl.Policy;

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
    private const int RankFirewallBlock = 120;
    private const int RankAppOverlay = 150;
    private const int RankAppExactBase = 200;
    private const int RankAppWildcardBase = 300;
    private const int RankGlobalBlockBase = 400;
    private const int RankAppAnyBase = 500;
    private const int RankAppDefault = 550;
    private const int RankModeDefault = 850;
    private const int RankGlobalLanOnlyBase = 900;
    private const int RankGlobalAllowBase = 920;

    public static readonly string[] ExternalIpv6Cidrs =
        WfpFilterPlanCompiler.ExternalIpv6Subnets.Select(s => $"{s.Address}/{s.Prefix}").ToArray();

    public static bool TryParseDohEndpoint(string? endpoint, out string host, out int port, out string path)
    {
        host = string.Empty;
        port = 443;
        path = "/dns-query";
        if (string.IsNullOrWhiteSpace(endpoint)) return false;

        if (!Uri.TryCreate(endpoint.Trim(), UriKind.Absolute, out Uri? uri)
            || !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
            || string.IsNullOrWhiteSpace(uri.Host))
        {
            return false;
        }

        host = uri.Host;
        port = uri.Port > 0 ? uri.Port : 443;
        path = string.IsNullOrWhiteSpace(uri.AbsolutePath) ? "/dns-query" : uri.AbsolutePath;
        if (!string.IsNullOrEmpty(uri.Query))
        {
            path += uri.Query;
        }
        return true;
    }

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
        bool isDisabled = policy.ProtectionMode == FirewallProtectionMode.Disabled;
        IReadOnlySet<string> loserRuleIds = PolicyEvaluator.GetManualConflictLoserRuleIds(policy, effectiveNow);
        IReadOnlyList<PolicyConflict> conflicts = PolicyEvaluator.DetectConflicts(policy, effectiveNow);
        var unresolvedConflictRuleIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var preAuth = new List<CompiledCoreRuleSpec>();
        var postAuth = new List<CompiledCoreRuleSpec>();

        foreach (PolicyConflict conflict in conflicts)
        {
            if (!string.Equals(conflict.Code, "DuplicateRuleDifferentDecision", StringComparison.Ordinal)
                || !string.IsNullOrWhiteSpace(conflict.ManualWinnerRuleId))
            {
                continue;
            }

            PolicyRule? sample = null;
            foreach (string id in conflict.ConflictingRuleIds)
            {
                unresolvedConflictRuleIds.Add(id);
                sample ??= policy.Rules.FirstOrDefault(r =>
                    string.Equals(r.RuleId, id, StringComparison.OrdinalIgnoreCase)
                    && r.Direction != TrafficDirection.Inbound
                    && !IsCoreOrProxyControlEssentialRule(r));
            }

            if (sample == null || (isDisabled && PolicyRuleClassifier.IsFirewallScopedRule(sample)))
            {
                continue;
            }

            if (sample.ScopeKind == RuleScopeKind.App && !string.IsNullOrWhiteSpace(sample.ScopeId))
            {
                int rank = sample.MatchKind switch
                {
                    DestinationMatchKind.ExactDomain or DestinationMatchKind.ExactIp => RankAppExactBase,
                    DestinationMatchKind.WildcardDomain or DestinationMatchKind.Cidr => RankAppWildcardBase,
                    _ => RankAppAnyBase
                };
                preAuth.Add(new CompiledCoreRuleSpec(
                    Rank: rank,
                    ScopeKind: RuleScopeKind.App,
                    AppTargets: new[] { sample.ScopeId! },
                    MatchKind: sample.MatchKind,
                    DestinationPattern: sample.DestinationPattern,
                    OutboundTag: "block",
                    LanOnly: false,
                    IsGlobalPostAuth: false));
            }
            else if (sample.ScopeKind == RuleScopeKind.Global)
            {
                int rank = RankGlobalBlockBase + GetDestinationSpecificityOffset(sample.MatchKind);
                preAuth.Add(new CompiledCoreRuleSpec(
                    Rank: rank,
                    ScopeKind: RuleScopeKind.Global,
                    AppTargets: Array.Empty<string>(),
                    MatchKind: sample.MatchKind,
                    DestinationPattern: sample.DestinationPattern,
                    OutboundTag: "block",
                    LanOnly: false,
                    IsGlobalPostAuth: false));
            }
        }

        // 15c: PolicyGroup hierarchy and MultiplePoliticalParents conflict blocking are retired from active routing.

        // Immediate BlockOverlays (FireWall=120/150, Proxy App+Any=500, Global=400)
        foreach (BlockOverlayEntry overlay in policy.BlockOverlays)
        {
            if (overlay.ExpiresAtUtc.HasValue && effectiveNow >= overlay.ExpiresAtUtc.Value) continue;
            if (overlay.Direction == TrafficDirection.Inbound) continue;
            if (overlay.ScopeKind == RuleScopeKind.Group) continue;
            if (isDisabled && PolicyRuleClassifier.IsFirewallOverlay(overlay)) continue;

            if (overlay.ScopeKind == RuleScopeKind.App)
            {
                if (string.IsNullOrWhiteSpace(overlay.ScopeId)) continue;
                int appOverlayRank = PolicyRuleClassifier.IsProxyOverlay(overlay)
                    ? overlay.MatchKind switch
                    {
                        DestinationMatchKind.ExactDomain or DestinationMatchKind.ExactIp => RankAppExactBase,
                        DestinationMatchKind.WildcardDomain or DestinationMatchKind.Cidr => RankAppWildcardBase,
                        _ => RankAppAnyBase
                    }
                    : (PolicyRuleClassifier.IsFirewallOverlay(overlay) ? RankFirewallBlock : RankAppOverlay);

                preAuth.Add(new CompiledCoreRuleSpec(
                    Rank: appOverlayRank,
                    ScopeKind: RuleScopeKind.App,
                    AppTargets: new[] { overlay.ScopeId! },
                    MatchKind: overlay.MatchKind,
                    DestinationPattern: overlay.DestinationPattern,
                    OutboundTag: "block",
                    LanOnly: false,
                    IsGlobalPostAuth: false));
                continue;
            }

            int globalOverlayRank = PolicyRuleClassifier.IsFirewallOverlay(overlay)
                ? RankFirewallBlock
                : RankGlobalBlockBase + GetDestinationSpecificityOffset(overlay.MatchKind);

            preAuth.Add(new CompiledCoreRuleSpec(
                Rank: globalOverlayRank,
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
            if (loserRuleIds.Contains(pRule.RuleId) || unresolvedConflictRuleIds.Contains(pRule.RuleId)) continue;
            if (!PolicyRuleSchedule.IsActiveAt(pRule, effectiveNow)) continue;
            if (pRule.Direction == TrafficDirection.Inbound) continue;
            if (pRule.ScopeKind == RuleScopeKind.Group) continue;
            if (isDisabled && PolicyRuleClassifier.IsFirewallScopedRule(pRule)) continue;
            // Only skip ProxyControl/core essential rules (already scoped to tun-in self-bypass) so ProxyControl->mixed-in forwarding doesn't short-circuit
            if (IsCoreOrProxyControlEssentialRule(pRule)) continue;
            if (isBlockAll && pRule.Decision.Action is RouteAction.Direct or RouteAction.Proxy) continue;

            string outboundTag = ResolveOutboundTag(pRule.Decision, policy, profileTagMap, "block");
            int actionTie = pRule.Decision.Action == RouteAction.Block ? 0 : 1;

            // FireWall Block rules (fw-*, monitor-* Block) are absolute and precede all Proxy domain rules.
            if (!isDisabled && PolicyRuleClassifier.IsFirewallBlockRule(pRule))
            {
                if (pRule.ScopeKind == RuleScopeKind.App && string.IsNullOrWhiteSpace(pRule.ScopeId)) continue;
                preAuth.Add(new CompiledCoreRuleSpec(
                    Rank: RankFirewallBlock,
                    ScopeKind: pRule.ScopeKind,
                    AppTargets: pRule.ScopeKind == RuleScopeKind.App ? new[] { pRule.ScopeId! } : Array.Empty<string>(),
                    MatchKind: pRule.MatchKind,
                    DestinationPattern: pRule.DestinationPattern,
                    OutboundTag: "block",
                    LanOnly: false,
                    IsGlobalPostAuth: false));
                continue;
            }

            if (pRule.ScopeKind == RuleScopeKind.App)
            {
                if (string.IsNullOrWhiteSpace(pRule.ScopeId)) continue;
                int fwAllowOffset = PolicyRuleClassifier.IsFirewallScopedRule(pRule) ? 4 : 0;
                int rank = pRule.MatchKind switch
                {
                    DestinationMatchKind.ExactDomain or DestinationMatchKind.ExactIp => RankAppExactBase + actionTie + fwAllowOffset,
                    DestinationMatchKind.WildcardDomain or DestinationMatchKind.Cidr => RankAppWildcardBase + actionTie + fwAllowOffset,
                    _ => RankAppAnyBase + actionTie + fwAllowOffset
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

        // AppPolicyEntry.DefaultRoute (Level 5b) and BlackList/WhiteList mode defaults (Rank 850)
        if (!isBlockAll)
        {
            foreach (AppPolicyEntry app in policy.Apps)
            {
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
                    }
                    continue;
                }

                // Mode-derived default for explicitly listed apps without an explicit DefaultRoute (BlackList -> Proxy, WhiteList -> Direct)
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
