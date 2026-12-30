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
    private const int RankFirewallBlockOverlay = 100;
    private const int RankKpp1AppExactBlock = 104;
    private const int RankKpp1AppWildcardBlock = 116;
    private const int RankKpp1GlobalExactBlock = 128;
    private const int RankKpp1GlobalWildcardBlock = 136;
    private const int RankKpp1AppAnyBlock = 144;
    private const int RankKpp1GlobalAnyBlock = 148;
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
    private const int RankKpp1AdmittedFallback = 940;
    private const int RankKpp2UnclampedCeiling = 960;
    private const string SyntheticGlobalKpp1ProbeAppId = "__global-kpp1__.exe";
    private const string SyntheticWildcardDomainProbePrefix = "_kpp2probe.";

    public static readonly string[] ExternalIpv6Cidrs =
        WfpFilterPlanCompiler.ExternalIpv6Subnets.Select(s => $"{s.Address}/{s.Prefix}").ToArray();

    public static readonly string[] DefaultCoreBypassProcesses =
    {
        "ProxyControl.exe",
        "ProxyControl.Network.Service.exe",
        "sing-box.exe",
        "xray.exe"
    };

    public static DnsManagementMode ResolveDnsManagementMode(
        DnsManagementMode? explicitMode,
        bool enableLocalDnsProxy) =>
        explicitMode ?? (enableLocalDnsProxy ? DnsManagementMode.ProxyControl : DnsManagementMode.ActiveEngine);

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
            bool disabledMode = policy?.ProtectionMode == FirewallProtectionMode.Disabled;
            string missingProfileFallback = disabledMode ? "direct" : "block";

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
                        return missingProfileFallback;
                    }
                }

                return profileTagMap.TryGetValue(resolvedProfileId!, out string? mappedTag)
                    ? mappedTag
                    : missingProfileFallback; // Fail-closed when requested profile is missing/disabled/unsupported (or direct when Firewall is Disabled)
            }

            return policy != null ? missingProfileFallback : "proxy";
        }

        return fallbackOutbound;
    }

    public static (IReadOnlyList<CompiledCoreRuleSpec> PreAuthRules, IReadOnlyList<CompiledCoreRuleSpec> PostAuthGlobalRules) CompilePolicyRules(
        PolicyDocument policy,
        IReadOnlyDictionary<string, string> profileTagMap,
        DateTimeOffset effectiveNow)
    {
        if (policy.ProtectionMode == FirewallProtectionMode.BlockAll)
        {
            return (Array.Empty<CompiledCoreRuleSpec>(), Array.Empty<CompiledCoreRuleSpec>());
        }

        PolicyDocument normalized = PolicyDocumentSchemaMigrator.Normalize(policy);
        bool isDisabled = normalized.ProtectionMode == FirewallProtectionMode.Disabled;
        bool isNormal = normalized.ProtectionMode == FirewallProtectionMode.Normal;

        IReadOnlyList<PolicyRule> firewallRules = PolicyDocumentSchemaMigrator.GetNormalizedFirewallRules(normalized);
        List<PolicyRule> proxyRules = (normalized.ProxyRules ?? Array.Empty<PolicyRule>()).ToList();

        var preAuth = new List<CompiledCoreRuleSpec>();
        var postAuth = new List<CompiledCoreRuleSpec>();

        IReadOnlySet<string> manualLoserIds = PolicyEvaluator.GetManualConflictLoserRuleIds(normalized, effectiveNow);
        var fwLoserIds = new HashSet<string>(manualLoserIds, StringComparer.OrdinalIgnoreCase);
        var fwUnresolvedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var proxyLoserIds = new HashSet<string>(manualLoserIds, StringComparer.OrdinalIgnoreCase);
        var proxyUnresolvedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (!isDisabled)
        {
            CollectStageConflicts(
                FirewallEvaluator.DetectConflicts(normalized, effectiveNow),
                firewallRules,
                fwLoserIds,
                fwUnresolvedIds,
                preAuth,
                isFirewallStage: true);
        }

        CollectStageConflicts(
            ProxyEvaluator.DetectConflicts(normalized, effectiveNow),
            proxyRules,
            proxyLoserIds,
            proxyUnresolvedIds,
            preAuth,
            isFirewallStage: false);

        // Emit active BlockOverlays:
        // - FireWall overlays (skipped when Disabled) precede ALL Stage 2 rules (ranks 100..120).
        // - Proxy overlays run at Stage 2 specificity (App=200/300/500, Global=400).
        foreach (BlockOverlayEntry overlay in normalized.BlockOverlays)
        {
            if (overlay.ExpiresAtUtc.HasValue && effectiveNow >= overlay.ExpiresAtUtc.Value) continue;
            if (overlay.Direction == TrafficDirection.Inbound) continue;
            if (overlay.ScopeKind == RuleScopeKind.Group) continue;

            bool isProxyOverlay = PolicyRuleClassifier.IsProxyOverlay(overlay);
            if (isDisabled && !isProxyOverlay) continue;

            if (overlay.ScopeKind == RuleScopeKind.App)
            {
                if (string.IsNullOrWhiteSpace(overlay.ScopeId)) continue;
                int appOverlayRank = isProxyOverlay
                    ? GetAppRuleBaseRank(overlay.MatchKind)
                    : RankFirewallBlockOverlay + GetDestinationSpecificityOffset(overlay.MatchKind);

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

            int globalOverlayRank = isProxyOverlay
                ? RankGlobalBlockBase + GetDestinationSpecificityOffset(overlay.MatchKind)
                : RankFirewallBlock + 5 + GetDestinationSpecificityOffset(overlay.MatchKind);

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

        // Stage 1 (KPP 1): compile FirewallRules blocks, LanOnly restrictions, and track KPP 1 admissions.
        var activeNonEssentialKpp1Allows = new List<PolicyRule>();
        var kpp1WildcardBlockApps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        bool hasGlobalWildcardFirewallBlock = false;
        bool hasGlobalWildcardFirewallAllow = false;

        if (!isDisabled)
        {
            foreach (BlockOverlayEntry overlay in normalized.BlockOverlays)
            {
                if (overlay.ExpiresAtUtc.HasValue && effectiveNow >= overlay.ExpiresAtUtc.Value) continue;
                if (overlay.Direction == TrafficDirection.Inbound || PolicyRuleClassifier.IsProxyOverlay(overlay)) continue;
                if (overlay.MatchKind != DestinationMatchKind.Any) continue;
                if (overlay.ScopeKind == RuleScopeKind.Global)
                {
                    hasGlobalWildcardFirewallBlock = true;
                }
                else if (overlay.ScopeKind == RuleScopeKind.App && !string.IsNullOrWhiteSpace(overlay.ScopeId))
                {
                    kpp1WildcardBlockApps.Add(NormalizeAppKey(overlay.ScopeId!));
                }
            }

            foreach (PolicyRule fwRule in firewallRules)
            {
                if (fwLoserIds.Contains(fwRule.RuleId) || fwUnresolvedIds.Contains(fwRule.RuleId)) continue;
                if (!PolicyRuleSchedule.IsActiveAt(fwRule, effectiveNow)) continue;
                if (fwRule.Direction == TrafficDirection.Inbound) continue;
                if (fwRule.ScopeKind == RuleScopeKind.Group) continue;
                if (IsCoreOrProxyControlEssentialRule(fwRule)) continue;

                if (fwRule.Decision.Action == RouteAction.Block)
                {
                    if (fwRule.ScopeKind == RuleScopeKind.App && string.IsNullOrWhiteSpace(fwRule.ScopeId)) continue;
                    if (fwRule.MatchKind == DestinationMatchKind.Any)
                    {
                        if (fwRule.ScopeKind == RuleScopeKind.Global) hasGlobalWildcardFirewallBlock = true;
                        else if (fwRule.ScopeKind == RuleScopeKind.App) kpp1WildcardBlockApps.Add(NormalizeAppKey(fwRule.ScopeId!));
                    }

                    preAuth.Add(new CompiledCoreRuleSpec(
                        Rank: ComputeKpp1Rank(fwRule.ScopeKind, fwRule.MatchKind, isLanOnly: false),
                        ScopeKind: fwRule.ScopeKind,
                        AppTargets: fwRule.ScopeKind == RuleScopeKind.App ? new[] { fwRule.ScopeId! } : Array.Empty<string>(),
                        MatchKind: fwRule.MatchKind,
                        DestinationPattern: fwRule.DestinationPattern,
                        OutboundTag: "block",
                        LanOnly: false,
                        IsGlobalPostAuth: false));
                    continue;
                }

                if (fwRule.Decision.LanOnly)
                {
                    if (fwRule.ScopeKind == RuleScopeKind.App && string.IsNullOrWhiteSpace(fwRule.ScopeId)) continue;
                    preAuth.Add(new CompiledCoreRuleSpec(
                        Rank: ComputeKpp1Rank(fwRule.ScopeKind, fwRule.MatchKind, isLanOnly: true),
                        ScopeKind: fwRule.ScopeKind,
                        AppTargets: fwRule.ScopeKind == RuleScopeKind.App ? new[] { fwRule.ScopeId! } : Array.Empty<string>(),
                        MatchKind: fwRule.MatchKind,
                        DestinationPattern: fwRule.DestinationPattern,
                        OutboundTag: "direct",
                        LanOnly: true,
                        IsGlobalPostAuth: false));
                    continue;
                }

                if (fwRule.ScopeKind == RuleScopeKind.App && IsProxyControlOrCoreTarget(fwRule.ScopeId)) continue;
                activeNonEssentialKpp1Allows.Add(fwRule);
            }

            if (!hasGlobalWildcardFirewallBlock)
            {
                hasGlobalWildcardFirewallAllow = activeNonEssentialKpp1Allows.Any(r =>
                    r.ScopeKind == RuleScopeKind.Global && r.MatchKind == DestinationMatchKind.Any);
            }
        }

        // In Disabled, AllowOutgoing, or Normal with explicit Global Firewall Allow *, Stage 2 runs unrestricted
        // (aside from any explicit Stage 1 Block / LanOnly rules already emitted above).
        bool stage2RunsUnrestricted = !isNormal || hasGlobalWildcardFirewallAllow;

        if (stage2RunsUnrestricted)
        {
            CompileUnrestrictedStage2(normalized, proxyRules, proxyLoserIds, proxyUnresolvedIds, profileTagMap, effectiveNow, preAuth, postAuth);
            return (
                preAuth.OrderBy(r => r.Rank).ToList(),
                postAuth.OrderBy(r => r.Rank).ToList());
        }

        // Normal mode without Global Firewall Allow *:
        // Stage 2 (KPP 2) executes ONLY for KPP 1-admitted traffic; all other traffic reaches final = "block".
        var kpp1WildcardApps = new List<string>();
        var kpp1WildcardAppKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var kpp1ScopedAppAllows = new List<PolicyRule>();
        var kpp1GlobalScopedAllows = new List<PolicyRule>();

        foreach (PolicyRule fwAllow in activeNonEssentialKpp1Allows)
        {
            if (fwAllow.ScopeKind == RuleScopeKind.App)
            {
                if (string.IsNullOrWhiteSpace(fwAllow.ScopeId)) continue;
                string key = NormalizeAppKey(fwAllow.ScopeId!);
                if (fwAllow.MatchKind == DestinationMatchKind.Any)
                {
                    if (!kpp1WildcardBlockApps.Contains(key) && kpp1WildcardAppKeys.Add(key))
                    {
                        kpp1WildcardApps.Add(fwAllow.ScopeId!.Trim());
                    }
                }
                else
                {
                    kpp1ScopedAppAllows.Add(fwAllow);
                }
            }
            else if (fwAllow.ScopeKind == RuleScopeKind.Global && fwAllow.MatchKind != DestinationMatchKind.Any)
            {
                kpp1GlobalScopedAllows.Add(fwAllow);
            }
        }

        CompileNormalKpp1AdmittedStage2(
            normalized,
            proxyRules,
            firewallRules,
            proxyLoserIds,
            proxyUnresolvedIds,
            kpp1WildcardApps,
            kpp1WildcardAppKeys,
            kpp1ScopedAppAllows,
            kpp1GlobalScopedAllows,
            profileTagMap,
            effectiveNow,
            preAuth,
            postAuth);

        return (
            preAuth.OrderBy(r => r.Rank).ToList(),
            postAuth.OrderBy(r => r.Rank).ToList());
    }

    private static void CollectStageConflicts(
        IReadOnlyList<PolicyConflict> conflicts,
        IReadOnlyList<PolicyRule> stageRules,
        HashSet<string> loserRuleIds,
        HashSet<string> unresolvedConflictRuleIds,
        List<CompiledCoreRuleSpec> preAuth,
        bool isFirewallStage)
    {
        foreach (PolicyConflict conflict in conflicts)
        {
            if (!string.Equals(conflict.Code, "DuplicateRuleDifferentDecision", StringComparison.Ordinal))
            {
                continue;
            }

            if (!string.IsNullOrWhiteSpace(conflict.ManualWinnerRuleId))
            {
                foreach (string id in conflict.ConflictingRuleIds)
                {
                    if (!string.Equals(id, conflict.ManualWinnerRuleId, StringComparison.OrdinalIgnoreCase))
                    {
                        loserRuleIds.Add(id);
                    }
                }
                continue;
            }

            PolicyRule? sample = null;
            foreach (string id in conflict.ConflictingRuleIds)
            {
                unresolvedConflictRuleIds.Add(id);
                sample ??= stageRules.FirstOrDefault(r =>
                    string.Equals(r.RuleId, id, StringComparison.OrdinalIgnoreCase)
                    && r.Direction != TrafficDirection.Inbound
                    && !IsCoreOrProxyControlEssentialRule(r));
            }

            if (sample == null) continue;

            if (loserRuleIds.Contains(sample.RuleId)) continue;

            if (sample.ScopeKind == RuleScopeKind.App && !string.IsNullOrWhiteSpace(sample.ScopeId))
            {
                int rank = isFirewallStage
                    ? ComputeKpp1Rank(RuleScopeKind.App, sample.MatchKind, isLanOnly: false)
                    : GetAppRuleBaseRank(sample.MatchKind);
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
                int rank = isFirewallStage
                    ? ComputeKpp1Rank(RuleScopeKind.Global, sample.MatchKind, isLanOnly: false)
                    : RankGlobalBlockBase + GetDestinationSpecificityOffset(sample.MatchKind);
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
    }

    private static void CompileUnrestrictedStage2(
        PolicyDocument normalized,
        IReadOnlyList<PolicyRule> proxyRules,
        HashSet<string> proxyLoserIds,
        HashSet<string> proxyUnresolvedIds,
        IReadOnlyDictionary<string, string> profileTagMap,
        DateTimeOffset effectiveNow,
        List<CompiledCoreRuleSpec> preAuth,
        List<CompiledCoreRuleSpec> postAuth)
    {
        foreach (PolicyRule pRule in proxyRules)
        {
            if (proxyLoserIds.Contains(pRule.RuleId) || proxyUnresolvedIds.Contains(pRule.RuleId)) continue;
            if (!PolicyRuleSchedule.IsActiveAt(pRule, effectiveNow)) continue;
            if (pRule.Direction == TrafficDirection.Inbound || pRule.ScopeKind == RuleScopeKind.Group) continue;
            if (IsCoreOrProxyControlEssentialRule(pRule)) continue;

            string outboundTag = ResolveOutboundTag(pRule.Decision, normalized, profileTagMap, "block");
            int actionTie = pRule.Decision.Action == RouteAction.Block ? 0 : 1;

            if (pRule.ScopeKind == RuleScopeKind.App)
            {
                if (string.IsNullOrWhiteSpace(pRule.ScopeId)) continue;
                if (pRule.Decision.Action != RouteAction.Block
                    && pRule.MatchKind == DestinationMatchKind.Any
                    && IsProxyControlOrCoreTarget(pRule.ScopeId))
                {
                    continue;
                }

                preAuth.Add(new CompiledCoreRuleSpec(
                    Rank: GetAppRuleBaseRank(pRule.MatchKind) + actionTie,
                    ScopeKind: RuleScopeKind.App,
                    AppTargets: new[] { pRule.ScopeId! },
                    MatchKind: pRule.MatchKind,
                    DestinationPattern: pRule.DestinationPattern,
                    OutboundTag: outboundTag,
                    LanOnly: pRule.Decision.LanOnly,
                    IsGlobalPostAuth: false));
                continue;
            }

            if (pRule.Decision.Action == RouteAction.Block)
            {
                preAuth.Add(new CompiledCoreRuleSpec(
                    Rank: RankGlobalBlockBase + GetDestinationSpecificityOffset(pRule.MatchKind),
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
                preAuth.Add(new CompiledCoreRuleSpec(
                    Rank: RankGlobalLanOnlyBase + GetDestinationSpecificityOffset(pRule.MatchKind),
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
                postAuth.Add(new CompiledCoreRuleSpec(
                    Rank: RankGlobalAllowBase + GetDestinationSpecificityOffset(pRule.MatchKind) + actionTie,
                    ScopeKind: RuleScopeKind.Global,
                    AppTargets: Array.Empty<string>(),
                    MatchKind: pRule.MatchKind,
                    DestinationPattern: pRule.DestinationPattern,
                    OutboundTag: outboundTag,
                    LanOnly: false,
                    IsGlobalPostAuth: true));
            }
        }

        foreach (AppPolicyEntry app in normalized.Apps)
        {
            if (IsProxyControlOrCoreTarget(app.AppId)) continue;
            EmitAppEntryStage2Rule(normalized, app, profileTagMap, preAuth);
        }
    }

    private static void CompileNormalKpp1AdmittedStage2(
        PolicyDocument normalized,
        IReadOnlyList<PolicyRule> proxyRules,
        IReadOnlyList<PolicyRule> firewallRules,
        HashSet<string> proxyLoserIds,
        HashSet<string> proxyUnresolvedIds,
        List<string> kpp1WildcardApps,
        HashSet<string> kpp1WildcardAppKeys,
        List<PolicyRule> kpp1ScopedAppAllows,
        List<PolicyRule> kpp1GlobalScopedAllows,
        IReadOnlyDictionary<string, string> profileTagMap,
        DateTimeOffset effectiveNow,
        List<CompiledCoreRuleSpec> preAuth,
        List<CompiledCoreRuleSpec> postAuth)
    {
        var activeProxyRules = proxyRules
            .Where(p => !proxyLoserIds.Contains(p.RuleId)
                && !proxyUnresolvedIds.Contains(p.RuleId)
                && PolicyRuleSchedule.IsActiveAt(p, effectiveNow)
                && p.Direction != TrafficDirection.Inbound
                && p.ScopeKind != RuleScopeKind.Group
                && !IsCoreOrProxyControlEssentialRule(p))
            .ToList();

        // Always emit KPP 2 Block rules (never widen access) + collect KPP 2 Allow/Proxy rules.
        var globalProxyAllows = new List<PolicyRule>();
        var appProxyAllows = new List<PolicyRule>();
        foreach (PolicyRule pRule in activeProxyRules)
        {
            if (pRule.Decision.Action == RouteAction.Block)
            {
                if (pRule.ScopeKind == RuleScopeKind.App)
                {
                    if (string.IsNullOrWhiteSpace(pRule.ScopeId)) continue;
                    preAuth.Add(new CompiledCoreRuleSpec(
                        Rank: GetAppRuleBaseRank(pRule.MatchKind),
                        ScopeKind: RuleScopeKind.App,
                        AppTargets: new[] { pRule.ScopeId! },
                        MatchKind: pRule.MatchKind,
                        DestinationPattern: pRule.DestinationPattern,
                        OutboundTag: "block",
                        LanOnly: false,
                        IsGlobalPostAuth: false));
                }
                else
                {
                    preAuth.Add(new CompiledCoreRuleSpec(
                        Rank: RankGlobalBlockBase + GetDestinationSpecificityOffset(pRule.MatchKind),
                        ScopeKind: RuleScopeKind.Global,
                        AppTargets: Array.Empty<string>(),
                        MatchKind: pRule.MatchKind,
                        DestinationPattern: pRule.DestinationPattern,
                        OutboundTag: "block",
                        LanOnly: pRule.Decision.LanOnly,
                        IsGlobalPostAuth: false));
                }
                continue;
            }

            if (pRule.ScopeKind == RuleScopeKind.App)
            {
                appProxyAllows.Add(pRule);
            }
            else
            {
                globalProxyAllows.Add(pRule);
            }
        }

        // Apps explicitly permitted at KPP 1 with wildcard (*): full KPP 2 applies to those apps.
        var wildcardAppsCoveredByAppEntriesOrAnyRules = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (kpp1WildcardApps.Count > 0)
        {
            foreach (PolicyRule pRule in appProxyAllows)
            {
                if (string.IsNullOrWhiteSpace(pRule.ScopeId)) continue;
                string key = NormalizeAppKey(pRule.ScopeId!);
                if (!kpp1WildcardAppKeys.Contains(key)) continue;

                if (pRule.MatchKind == DestinationMatchKind.Any && !pRule.Decision.LanOnly)
                {
                    wildcardAppsCoveredByAppEntriesOrAnyRules.Add(key);
                }

                string outboundTag = ResolveOutboundTag(pRule.Decision, normalized, profileTagMap, "block");
                preAuth.Add(new CompiledCoreRuleSpec(
                    Rank: GetAppRuleBaseRank(pRule.MatchKind) + 1,
                    ScopeKind: RuleScopeKind.App,
                    AppTargets: new[] { pRule.ScopeId! },
                    MatchKind: pRule.MatchKind,
                    DestinationPattern: pRule.DestinationPattern,
                    OutboundTag: outboundTag,
                    LanOnly: pRule.Decision.LanOnly,
                    IsGlobalPostAuth: false));
            }

            foreach (AppPolicyEntry app in normalized.Apps)
            {
                if (IsProxyControlOrCoreTarget(app.AppId)) continue;
                string key = NormalizeAppKey(app.AppId);
                if (!kpp1WildcardAppKeys.Contains(key)) continue;

                wildcardAppsCoveredByAppEntriesOrAnyRules.Add(key);
                EmitAppEntryStage2Rule(normalized, app, profileTagMap, preAuth);
            }

            // Level 8 (Global Direct/Proxy/LanOnly ProxyRules) scoped strictly to KPP 1 wildcard-allowed apps
            // so apps without KPP 1 permission never match them and still fall through to final = "block".
            foreach (PolicyRule gRule in globalProxyAllows)
            {
                string outboundTag = ResolveOutboundTag(gRule.Decision, normalized, profileTagMap, "block");
                int rank = (gRule.Decision.LanOnly ? RankGlobalLanOnlyBase : RankGlobalAllowBase)
                    + GetDestinationSpecificityOffset(gRule.MatchKind) + 1;
                preAuth.Add(new CompiledCoreRuleSpec(
                    Rank: rank,
                    ScopeKind: RuleScopeKind.App,
                    AppTargets: kpp1WildcardApps,
                    MatchKind: gRule.MatchKind,
                    DestinationPattern: gRule.DestinationPattern,
                    OutboundTag: outboundTag,
                    LanOnly: gRule.Decision.LanOnly,
                    IsGlobalPostAuth: false));
            }

            // Level 9 fallback for KPP 1 wildcard-allowed apps without an AppPolicyEntry or unconditional App+* ProxyRule
            List<string> unconfiguredWildcardApps = kpp1WildcardApps
                .Where(a => !wildcardAppsCoveredByAppEntriesOrAnyRules.Contains(NormalizeAppKey(a)))
                .ToList();
            if (unconfiguredWildcardApps.Count > 0)
            {
                string level9Outbound = ResolveStage2Level9OutboundTag(normalized, profileTagMap, disabledMode: false);
                preAuth.Add(new CompiledCoreRuleSpec(
                    Rank: RankKpp1AdmittedFallback,
                    ScopeKind: RuleScopeKind.App,
                    AppTargets: unconfiguredWildcardApps,
                    MatchKind: DestinationMatchKind.Any,
                    DestinationPattern: "*",
                    OutboundTag: level9Outbound,
                    LanOnly: false,
                    IsGlobalPostAuth: false));
            }
        }

        // Emit explicit AppPolicyEntry Block defaults even if the app lacked KPP 1 wildcard allow (harmless fail-closed).
        foreach (AppPolicyEntry app in normalized.Apps)
        {
            if (app.DefaultRoute?.Action == RouteAction.Block
                && app.DefaultRouteDirection != TrafficDirection.Inbound
                && !IsProxyControlOrCoreTarget(app.AppId)
                && !kpp1WildcardAppKeys.Contains(NormalizeAppKey(app.AppId)))
            {
                EmitAppEntryStage2Rule(normalized, app, profileTagMap, preAuth);
            }
        }

        // Destination-scoped KPP 1 Allow rules (e.g. chrome.exe Allow google.com, without Allow *)
        if (kpp1ScopedAppAllows.Count > 0 || kpp1GlobalScopedAllows.Count > 0)
        {
            var proxyEvaluator = new ProxyEvaluator(normalized, new FixedClockTimeProvider(effectiveNow));

            foreach (PolicyRule fwAllow in kpp1ScopedAppAllows)
            {
                EmitScopedKpp1RuleWithKpp2(
                    normalized,
                    proxyEvaluator,
                    firewallRules,
                    activeProxyRules,
                    appProxyAllows,
                    globalProxyAllows,
                    fwAllow,
                    fwAllow.ScopeId!.Trim(),
                    profileTagMap,
                    effectiveNow,
                    preAuth);
            }

            if (kpp1GlobalScopedAllows.Count > 0)
            {
                // Apps with per-app KPP 2 ProxyRules / Apps entries (not in kpp1WildcardApps) must still receive
                // per-app KPP 2 evaluation within each Global destination-scoped KPP 1 Allow rule.
                var kpp2AppTargetsForGlobalScope = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (PolicyRule p in activeProxyRules.Where(r => r.ScopeKind == RuleScopeKind.App && !string.IsNullOrWhiteSpace(r.ScopeId)))
                {
                    string key = NormalizeAppKey(p.ScopeId!);
                    if (!kpp1WildcardAppKeys.Contains(key) && !IsProxyControlOrCoreTarget(p.ScopeId))
                    {
                        kpp2AppTargetsForGlobalScope.TryAdd(key, p.ScopeId!.Trim());
                    }
                }
                foreach (AppPolicyEntry app in normalized.Apps)
                {
                    string key = NormalizeAppKey(app.AppId);
                    if (!kpp1WildcardAppKeys.Contains(key) && !IsProxyControlOrCoreTarget(app.AppId))
                    {
                        kpp2AppTargetsForGlobalScope.TryAdd(key, app.AppId);
                    }
                }

                foreach (PolicyRule fwGlobalAllow in kpp1GlobalScopedAllows)
                {
                    if (fwGlobalAllow.Decision.LanOnly)
                    {
                        preAuth.Add(new CompiledCoreRuleSpec(
                            Rank: RankGlobalLanOnlyBase + GetDestinationSpecificityOffset(fwGlobalAllow.MatchKind),
                            ScopeKind: RuleScopeKind.Global,
                            AppTargets: Array.Empty<string>(),
                            MatchKind: fwGlobalAllow.MatchKind,
                            DestinationPattern: fwGlobalAllow.DestinationPattern,
                            OutboundTag: "direct",
                            LanOnly: true,
                            IsGlobalPostAuth: false));
                        continue;
                    }

                    foreach (string appTarget in kpp2AppTargetsForGlobalScope.Values)
                    {
                        EmitScopedKpp1RuleWithKpp2(
                            normalized,
                            proxyEvaluator,
                            firewallRules,
                            activeProxyRules,
                            appProxyAllows,
                            globalProxyAllows,
                            fwGlobalAllow,
                            appTarget,
                            profileTagMap,
                            effectiveNow,
                            preAuth);
                    }

                    string evaluatedOutbound = EvaluateKpp2OutboundForScopedRule(
                        normalized,
                        proxyEvaluator,
                        SyntheticGlobalKpp1ProbeAppId,
                        fwGlobalAllow,
                        profileTagMap,
                        effectiveNow);
                    int globalRank = RankKpp1AdmittedFallback + GetDestinationSpecificityOffset(fwGlobalAllow.MatchKind);
                    postAuth.Add(new CompiledCoreRuleSpec(
                        Rank: globalRank,
                        ScopeKind: RuleScopeKind.Global,
                        AppTargets: Array.Empty<string>(),
                        MatchKind: fwGlobalAllow.MatchKind,
                        DestinationPattern: fwGlobalAllow.DestinationPattern,
                        OutboundTag: evaluatedOutbound,
                        LanOnly: false,
                        IsGlobalPostAuth: true));
                }
            }
        }
    }

    private static void EmitScopedKpp1RuleWithKpp2(
        PolicyDocument normalized,
        ProxyEvaluator proxyEvaluator,
        IReadOnlyList<PolicyRule> firewallRules,
        IReadOnlyList<PolicyRule> activeProxyRules,
        IReadOnlyList<PolicyRule> appProxyAllows,
        IReadOnlyList<PolicyRule> globalProxyAllows,
        PolicyRule fwAllow,
        string appTarget,
        IReadOnlyDictionary<string, string> profileTagMap,
        DateTimeOffset effectiveNow,
        List<CompiledCoreRuleSpec> preAuth)
    {
        string appKey = NormalizeAppKey(appTarget);
        int ceilingRank = FindMinWeakerKpp1BlockRank(fwAllow, firewallRules, effectiveNow);
        bool isClampedBelowStage2 = ceilingRank < RankKpp2UnclampedCeiling;
        int allowRank = ComputeKpp1Rank(fwAllow.ScopeKind, fwAllow.MatchKind, isLanOnly: false);
        int fallbackRank = isClampedBelowStage2
            ? Math.Min(allowRank + 18 + GetDestinationSpecificityOffset(fwAllow.MatchKind), ceilingRank)
            : RankKpp1AdmittedFallback + GetDestinationSpecificityOffset(fwAllow.MatchKind);

        if (isClampedBelowStage2)
        {
            // When clamped below Stage 2 (e.g. App Block * + App Allow *.google.com), emit matching Stage 2
            // Proxy BlockOverlays & Block rules inside the clamped band so KPP 1 Allow never bypasses KPP 2 Blocks.
            foreach (BlockOverlayEntry overlay in normalized.BlockOverlays)
            {
                if (overlay.ExpiresAtUtc.HasValue && effectiveNow >= overlay.ExpiresAtUtc.Value) continue;
                if (overlay.Direction == TrafficDirection.Inbound || !PolicyRuleClassifier.IsProxyOverlay(overlay)) continue;
                if (overlay.ScopeKind == RuleScopeKind.App
                    && (string.IsNullOrWhiteSpace(overlay.ScopeId) || !string.Equals(NormalizeAppKey(overlay.ScopeId!), appKey, StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }
                if (!OverlapsOrNarrowsFirewallScope(overlay.MatchKind, overlay.DestinationPattern, fwAllow)) continue;

                DestinationMatchKind effectiveMatch = IsNarrowerKind(overlay.MatchKind, fwAllow.MatchKind) ? overlay.MatchKind : fwAllow.MatchKind;
                string effectivePattern = effectiveMatch == fwAllow.MatchKind ? fwAllow.DestinationPattern : overlay.DestinationPattern;
                int clampedBlockRank = Math.Min(allowRank + 1 + GetDestinationSpecificityOffset(effectiveMatch), Math.Max(allowRank + 1, fallbackRank - 1));
                preAuth.Add(new CompiledCoreRuleSpec(
                    Rank: clampedBlockRank,
                    ScopeKind: RuleScopeKind.App,
                    AppTargets: new[] { appTarget },
                    MatchKind: effectiveMatch,
                    DestinationPattern: effectivePattern,
                    OutboundTag: "block",
                    LanOnly: false,
                    IsGlobalPostAuth: false));
            }

            foreach (PolicyRule blkRule in activeProxyRules.Where(r => r.Decision.Action == RouteAction.Block))
            {
                if (blkRule.ScopeKind == RuleScopeKind.App
                    && (string.IsNullOrWhiteSpace(blkRule.ScopeId) || !string.Equals(NormalizeAppKey(blkRule.ScopeId!), appKey, StringComparison.OrdinalIgnoreCase)))
                {
                    continue;
                }
                if (!OverlapsOrNarrowsFirewallScope(blkRule.MatchKind, blkRule.DestinationPattern, fwAllow)) continue;

                DestinationMatchKind effectiveMatch = IsNarrowerKind(blkRule.MatchKind, fwAllow.MatchKind) ? blkRule.MatchKind : fwAllow.MatchKind;
                string effectivePattern = effectiveMatch == fwAllow.MatchKind ? fwAllow.DestinationPattern : blkRule.DestinationPattern;
                int clampedBlockRank = Math.Min(allowRank + 1 + GetDestinationSpecificityOffset(effectiveMatch), Math.Max(allowRank + 1, fallbackRank - 1));
                preAuth.Add(new CompiledCoreRuleSpec(
                    Rank: clampedBlockRank,
                    ScopeKind: RuleScopeKind.App,
                    AppTargets: new[] { appTarget },
                    MatchKind: effectiveMatch,
                    DestinationPattern: effectivePattern,
                    OutboundTag: "block",
                    LanOnly: false,
                    IsGlobalPostAuth: false));
            }
        }

        // Preserve any narrower matching KPP 2 Allow/Proxy rules inside fwAllow's scope with exact specificity ordering.
        foreach (PolicyRule pRule in appProxyAllows.Concat(globalProxyAllows))
        {
            if (pRule.ScopeKind == RuleScopeKind.App
                && (string.IsNullOrWhiteSpace(pRule.ScopeId) || !string.Equals(NormalizeAppKey(pRule.ScopeId!), appKey, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            if (!IsStrictlyNarrowerWithinFirewallScope(pRule, fwAllow)) continue;
            int specOffset = GetDestinationSpecificityOffset(pRule.MatchKind);
            int innerRank = isClampedBelowStage2
                ? Math.Min(allowRank + (pRule.ScopeKind == RuleScopeKind.App ? 6 : 12) + specOffset, Math.Max(allowRank + 2, fallbackRank - 1))
                : (pRule.ScopeKind == RuleScopeKind.App
                    ? GetAppRuleBaseRank(pRule.MatchKind) + 1 + specOffset
                    : RankGlobalAllowBase + 1 + specOffset);
            string innerOutbound = ResolveOutboundTag(pRule.Decision, normalized, profileTagMap, "block");
            preAuth.Add(new CompiledCoreRuleSpec(
                Rank: innerRank,
                ScopeKind: RuleScopeKind.App,
                AppTargets: new[] { appTarget },
                MatchKind: pRule.MatchKind,
                DestinationPattern: pRule.DestinationPattern,
                OutboundTag: innerOutbound,
                LanOnly: pRule.Decision.LanOnly,
                IsGlobalPostAuth: false));
        }

        string fwOutbound = EvaluateKpp2OutboundForScopedRule(normalized, proxyEvaluator, appTarget, fwAllow, profileTagMap, effectiveNow);
        preAuth.Add(new CompiledCoreRuleSpec(
            Rank: fallbackRank,
            ScopeKind: RuleScopeKind.App,
            AppTargets: new[] { appTarget },
            MatchKind: fwAllow.MatchKind,
            DestinationPattern: fwAllow.DestinationPattern,
            OutboundTag: fwOutbound,
            LanOnly: false,
            IsGlobalPostAuth: false));
    }

    private static void EmitAppEntryStage2Rule(
        PolicyDocument normalized,
        AppPolicyEntry app,
        IReadOnlyDictionary<string, string> profileTagMap,
        List<CompiledCoreRuleSpec> preAuth)
    {
        if (app.DefaultRoute != null)
        {
            if (app.DefaultRouteDirection == TrafficDirection.Inbound) return;
            string outboundTag = ResolveOutboundTag(app.DefaultRoute, normalized, profileTagMap, "block");
            preAuth.Add(new CompiledCoreRuleSpec(
                Rank: RankAppDefault,
                ScopeKind: RuleScopeKind.App,
                AppTargets: new[] { app.AppId },
                MatchKind: DestinationMatchKind.Any,
                DestinationPattern: "*",
                OutboundTag: outboundTag,
                LanOnly: app.DefaultRoute.LanOnly,
                IsGlobalPostAuth: false));
            return;
        }

        RouteDecision modeDecision = normalized.ListMode == PolicyListMode.BlackList
            ? new RouteDecision(RouteAction.Proxy, normalized.DefaultProxyProfileId ?? normalized.GlobalDefaultRoute?.ProfileId)
            : new RouteDecision(RouteAction.Direct);
        string modeOutbound = ResolveOutboundTag(modeDecision, normalized, profileTagMap, "block");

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

    private static string EvaluateKpp2OutboundForScopedRule(
        PolicyDocument normalized,
        ProxyEvaluator proxyEvaluator,
        string appTarget,
        PolicyRule fwRule,
        IReadOnlyDictionary<string, string> profileTagMap,
        DateTimeOffset effectiveNow)
    {
        string sampleDest = BuildSampleDestination(fwRule);
        NetworkZone zone = fwRule.MatchKind is DestinationMatchKind.ExactIp or DestinationMatchKind.Cidr
            && IsLanOrMulticastPattern(fwRule.DestinationPattern)
            ? NetworkZone.Lan
            : NetworkZone.Internet;
        ProxyEvaluationResult result = proxyEvaluator.Evaluate(
            new ConnectionQuery(appTarget, sampleDest, zone),
            forceLanOnly: false,
            effectiveNow);

        return result.Action switch
        {
            RouteAction.Block => "block",
            RouteAction.Direct => "direct",
            RouteAction.Proxy => ResolveOutboundTag(new RouteDecision(RouteAction.Proxy, result.ProfileId), normalized, profileTagMap, "block"),
            _ => "block"
        };
    }

    private sealed class FixedClockTimeProvider(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now.ToUniversalTime();
    }

    private static string BuildSampleDestination(PolicyRule rule) =>
        BuildSampleDestination(rule.MatchKind, rule.DestinationPattern);

    private static string BuildSampleDestination(DestinationMatchKind matchKind, string? pattern)
    {
        string trimmed = (pattern ?? string.Empty).Trim();
        return matchKind switch
        {
            DestinationMatchKind.WildcardDomain => SyntheticWildcardDomainProbePrefix + trimmed.TrimStart('*').TrimStart('.'),
            DestinationMatchKind.Cidr => trimmed.Split('/')[0],
            _ => trimmed
        };
    }

    private static bool IsNarrowerKind(DestinationMatchKind candidate, DestinationMatchKind reference) =>
        GetDestinationSpecificityOffset(candidate) < GetDestinationSpecificityOffset(reference);

    private static bool OverlapsOrNarrowsFirewallScope(
        DestinationMatchKind candidateKind,
        string? candidatePattern,
        PolicyRule outerFirewallRule)
    {
        if (candidateKind == DestinationMatchKind.Any) return true;
        if (string.Equals((candidatePattern ?? string.Empty).Trim(), outerFirewallRule.DestinationPattern.Trim(), StringComparison.OrdinalIgnoreCase)
            && candidateKind == outerFirewallRule.MatchKind)
        {
            return true;
        }

        string candidateSample = BuildSampleDestination(candidateKind, candidatePattern);
        if (!string.IsNullOrWhiteSpace(candidateSample)
            && DestinationMatcher.Matches(outerFirewallRule.MatchKind, outerFirewallRule.DestinationPattern, candidateSample))
        {
            return true;
        }

        string outerSample = BuildSampleDestination(outerFirewallRule);
        return !string.IsNullOrWhiteSpace(outerSample)
            && DestinationMatcher.Matches(candidateKind, candidatePattern ?? string.Empty, outerSample);
    }

    private static bool IsStrictlyNarrowerWithinFirewallScope(PolicyRule candidateProxyRule, PolicyRule outerFirewallRule)
    {
        if (!IsNarrowerKind(candidateProxyRule.MatchKind, outerFirewallRule.MatchKind)) return false;
        if (candidateProxyRule.MatchKind is not (DestinationMatchKind.ExactDomain or DestinationMatchKind.WildcardDomain or DestinationMatchKind.ExactIp or DestinationMatchKind.Cidr))
        {
            return false;
        }

        string sample = BuildSampleDestination(candidateProxyRule);
        return !string.IsNullOrWhiteSpace(sample)
            && DestinationMatcher.Matches(outerFirewallRule.MatchKind, outerFirewallRule.DestinationPattern, sample);
    }

    private static int FindMinWeakerKpp1BlockRank(
        PolicyRule fwAllow,
        IReadOnlyList<PolicyRule> firewallRules,
        DateTimeOffset effectiveNow)
    {
        int allowRank = ComputeKpp1Rank(fwAllow.ScopeKind, fwAllow.MatchKind, isLanOnly: false);
        int minBlockRank = int.MaxValue;

        foreach (PolicyRule r in firewallRules)
        {
            if (r.Decision.Action != RouteAction.Block || r.Direction == TrafficDirection.Inbound) continue;
            if (!PolicyRuleSchedule.IsActiveAt(r, effectiveNow)) continue;
            if (r.ScopeKind == RuleScopeKind.App && fwAllow.ScopeKind == RuleScopeKind.App
                && !string.Equals(NormalizeAppKey(r.ScopeId ?? string.Empty), NormalizeAppKey(fwAllow.ScopeId ?? string.Empty), StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            int blockRank = ComputeKpp1Rank(r.ScopeKind, r.MatchKind, isLanOnly: false);
            if (blockRank > allowRank && blockRank < minBlockRank)
            {
                minBlockRank = blockRank;
            }
        }

        return minBlockRank == int.MaxValue ? RankKpp2UnclampedCeiling : Math.Max(RankFirewallBlockOverlay + 1, minBlockRank - 1);
    }

    private static int GetAppRuleBaseRank(DestinationMatchKind matchKind) => matchKind switch
    {
        DestinationMatchKind.ExactDomain or DestinationMatchKind.ExactIp => RankAppExactBase,
        DestinationMatchKind.WildcardDomain or DestinationMatchKind.Cidr => RankAppWildcardBase,
        _ => RankAppAnyBase
    };

    private static int ComputeKpp1Rank(RuleScopeKind scopeKind, DestinationMatchKind matchKind, bool isLanOnly)
    {
        int lanOffset = isLanOnly ? 1 : 0;
        if (scopeKind == RuleScopeKind.App)
        {
            return matchKind switch
            {
                DestinationMatchKind.ExactDomain or DestinationMatchKind.ExactIp => RankKpp1AppExactBlock + lanOffset,
                DestinationMatchKind.WildcardDomain or DestinationMatchKind.Cidr => RankKpp1AppWildcardBlock + lanOffset,
                _ => RankKpp1AppAnyBlock + lanOffset
            };
        }

        return matchKind switch
        {
            DestinationMatchKind.ExactDomain or DestinationMatchKind.ExactIp => RankKpp1GlobalExactBlock + lanOffset,
            DestinationMatchKind.WildcardDomain or DestinationMatchKind.Cidr => RankKpp1GlobalWildcardBlock + lanOffset,
            _ => RankKpp1GlobalAnyBlock + lanOffset
        };
    }

    private static string NormalizeAppKey(string appIdOrPath)
    {
        string trimmed = appIdOrPath.Trim();
        return AppPathMatcher.IsRootedPath(trimmed)
            ? AppPathMatcher.NormalizeFullPath(trimmed).ToLowerInvariant()
            : EnsureExeSuffix(trimmed).ToLowerInvariant();
    }

    private static bool IsProxyControlOrCoreTarget(string? appIdOrPath)
    {
        if (string.IsNullOrWhiteSpace(appIdOrPath)) return false;
        string fileKey = EnsureExeSuffix(Path.GetFileName(appIdOrPath.Trim())).ToLowerInvariant();
        return fileKey is "proxycontrol.exe" or "sing-box.exe" or "xray.exe" or "proxycontrol.network.service.exe";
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

        if (policy.ProtectionMode == FirewallProtectionMode.BlockAll)
        {
            return "block";
        }

        PolicyDocument normalized = PolicyDocumentSchemaMigrator.Normalize(policy);
        if (normalized.ProtectionMode == FirewallProtectionMode.Normal)
        {
            return HasActiveGlobalWildcardFirewallAllow(normalized)
                ? ResolveStage2Level9OutboundTag(normalized, profileTagMap, disabledMode: false)
                : "block";
        }

        return ResolveStage2Level9OutboundTag(
            normalized,
            profileTagMap,
            disabledMode: normalized.ProtectionMode == FirewallProtectionMode.Disabled);
    }

    private static string ResolveStage2Level9OutboundTag(
        PolicyDocument normalized,
        IReadOnlyDictionary<string, string> profileTagMap,
        bool disabledMode)
    {
        if (normalized.GlobalDefaultRoute != null)
        {
            if (disabledMode && normalized.GlobalDefaultRoute.Action == RouteAction.Block)
            {
                return "direct";
            }

            string resolved = ResolveOutboundTag(normalized.GlobalDefaultRoute, normalized, profileTagMap, disabledMode ? "direct" : "block");
            return disabledMode && string.Equals(resolved, "block", StringComparison.Ordinal) ? "direct" : resolved;
        }

        if (normalized.ListMode == PolicyListMode.BlackList)
        {
            string? defaultProxyId = normalized.DefaultProxyProfileId;
            if (string.IsNullOrWhiteSpace(defaultProxyId))
            {
                return disabledMode ? "direct" : "block";
            }

            string resolved = ResolveOutboundTag(
                new RouteDecision(RouteAction.Proxy, defaultProxyId),
                normalized,
                profileTagMap,
                disabledMode ? "direct" : "block");
            return disabledMode && string.Equals(resolved, "block", StringComparison.Ordinal) ? "direct" : resolved;
        }

        return "direct";
    }

    private static bool HasActiveGlobalWildcardFirewallAllow(PolicyDocument normalized)
    {
        IReadOnlyList<PolicyRule> firewallRules = PolicyDocumentSchemaMigrator.GetNormalizedFirewallRules(normalized);
        return firewallRules.Any(r =>
            r.IsEnabled
            && r.Direction != TrafficDirection.Inbound
            && r.ScopeKind == RuleScopeKind.Global
            && r.MatchKind == DestinationMatchKind.Any
            && r.Decision.Action != RouteAction.Block
            && !r.Decision.LanOnly)
            && !firewallRules.Any(r =>
                r.IsEnabled
                && r.Direction != TrafficDirection.Inbound
                && r.ScopeKind == RuleScopeKind.Global
                && r.MatchKind == DestinationMatchKind.Any
                && r.Decision.Action == RouteAction.Block);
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
