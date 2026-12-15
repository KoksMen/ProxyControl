using ProxyControl.Contracts;
using ProxyControl.Domain;

namespace ProxyControl.Policy;

/// <summary>
/// Checkpoint 2 (КПП 2) evaluator: decides routing (Direct / Proxy(profileId) / Block)
/// solely from ProxyRules, Proxy BlockOverlays, Apps, Profiles, GlobalDefaultRoute, and ListMode.
/// Runs only after КПП 1 permits the connection (or when ProtectionMode is Disabled).
/// </summary>
public sealed class ProxyEvaluator
{
    private readonly PolicyDocument _policy;
    private readonly IReadOnlyList<PolicyRule> _proxyRules;
    private readonly TimeProvider _timeProvider;
    private readonly Dictionary<string, ProxyProfile> _profilesById;
    private readonly Dictionary<string, AppPolicyEntry> _appsByRootedPath;
    private readonly Dictionary<string, AppPolicyEntry> _appsByLegacyName;
    private readonly Dictionary<string, PolicyRule> _rulesById;
    private readonly IReadOnlyList<PolicyConflict> _conflicts;
    private readonly IReadOnlySet<string> _loserRuleIds;

    public ProxyEvaluator(PolicyDocument policy, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(policy);
        _policy = PolicyDocumentSchemaMigrator.Normalize(policy);
        _timeProvider = timeProvider ?? TimeProvider.System;
        _proxyRules = (_policy.ProxyRules ?? Array.Empty<PolicyRule>()).ToArray();
        _profilesById = RuleEvaluationHelpers.ToFirstWinsDictionary(_policy.Profiles, p => p.ProfileId);
        _appsByRootedPath = _policy.Apps
            .Where(a => AppPathMatcher.IsRootedPath(a.AppId))
            .Select(a => (Key: AppPathMatcher.NormalizeFullPath(a.AppId), Entry: a))
            .Where(x => !string.IsNullOrWhiteSpace(x.Key))
            .GroupBy(x => x.Key, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First().Entry, StringComparer.OrdinalIgnoreCase);
        _appsByLegacyName = _policy.Apps
            .Where(a => !AppPathMatcher.IsRootedPath(a.AppId))
            .Select(a => (Key: AppPathMatcher.NormalizeLegacyName(a.AppId), Entry: a))
            .Where(x => !string.IsNullOrWhiteSpace(x.Key))
            .GroupBy(x => x.Key, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First().Entry, StringComparer.OrdinalIgnoreCase);
        _rulesById = RuleEvaluationHelpers.ToFirstWinsDictionary(_proxyRules, r => r.RuleId);

        DateTimeOffset now = _timeProvider.GetLocalNow();
        _conflicts = DetectConflicts(_policy, now);
        _loserRuleIds = RuleEvaluationHelpers.CollectManualConflictLosers(
            _proxyRules,
            _policy.ManualConflictWinners,
            _conflicts,
            now);
    }

    public IReadOnlyList<PolicyConflict> Conflicts => _conflicts;

    public TransportMode ResolveEffectiveTransport(string? appId) =>
        ResolveTransport(ResolveAppEntry(appId));

    public TransportMode ResolveEffectiveTransport(AppPolicyEntry app)
    {
        ArgumentNullException.ThrowIfNull(app);
        return ResolveTransport(app);
    }

    public bool AppSupportsProxyProtocol(string? appId) =>
        ResolveAppEntry(appId)?.SupportsProxyProtocol ?? true;

    public bool IsProxyDecisionValid(RouteDecision decision)
    {
        ArgumentNullException.ThrowIfNull(decision);
        if (decision.Action != RouteAction.Proxy || decision.LanOnly)
        {
            return true;
        }

        string? resolvedProfileId = !string.IsNullOrWhiteSpace(decision.ProfileId)
            ? decision.ProfileId
            : ResolveDefaultProxyProfileId();

        return !string.IsNullOrWhiteSpace(resolvedProfileId)
            && _profilesById.TryGetValue(resolvedProfileId!, out ProxyProfile? profile)
            && profile.IsEnabled
            && !IsUnpinnedSubscriptionProfile(profile);
    }

    public ProxyEvaluationResult Evaluate(ConnectionQuery query, bool forceLanOnly = false, DateTimeOffset? now = null)
    {
        ArgumentNullException.ThrowIfNull(query);
        DateTimeOffset effectiveNow = now ?? _timeProvider.GetLocalNow();

        AppPolicyEntry? app = ResolveAppEntry(query.AppId);
        TransportMode transport = ResolveTransport(app);

        // Level 2: App + Exact destination
        ProxyEvaluationResult? proxyAppExactOverlay = TryMatchProxyAppBlockOverlay(
            m => m is DestinationMatchKind.ExactDomain or DestinationMatchKind.ExactIp,
            query,
            PriorityLevel.AppExactDestination,
            effectiveNow);
        if (proxyAppExactOverlay != null)
        {
            return proxyAppExactOverlay;
        }

        var appExact = RuleEvaluationHelpers.FindWinningRule(
            _proxyRules,
            _policy.ManualConflictWinners,
            RuleScopeKind.App,
            query.AppId,
            query.Destination,
            r => r.MatchKind is DestinationMatchKind.ExactDomain or DestinationMatchKind.ExactIp,
            effectiveNow,
            query.Direction);
        if (appExact.Conflict != null)
        {
            return BlockConflict(appExact.Conflict.Code, appExact.Conflict.Description, appExact.Conflict.ConflictId);
        }
        if (appExact.Rule != null)
        {
            return FinalizeDecision(appExact.Rule.Decision, transport, PriorityLevel.AppExactDestination, appExact.Rule.RuleId, "AppExactDestination", query, app, forceLanOnly);
        }

        // Level 3: App + Wildcard / CIDR
        ProxyEvaluationResult? proxyAppWildcardOverlay = TryMatchProxyAppBlockOverlay(
            m => m is DestinationMatchKind.WildcardDomain or DestinationMatchKind.Cidr,
            query,
            PriorityLevel.AppWildcardOrCidr,
            effectiveNow);
        if (proxyAppWildcardOverlay != null)
        {
            return proxyAppWildcardOverlay;
        }

        var appWildcard = RuleEvaluationHelpers.FindWinningRule(
            _proxyRules,
            _policy.ManualConflictWinners,
            RuleScopeKind.App,
            query.AppId,
            query.Destination,
            r => r.MatchKind is DestinationMatchKind.WildcardDomain or DestinationMatchKind.Cidr,
            effectiveNow,
            query.Direction);
        if (appWildcard.Conflict != null)
        {
            return BlockConflict(appWildcard.Conflict.Code, appWildcard.Conflict.Description, appWildcard.Conflict.ConflictId);
        }
        if (appWildcard.Rule != null)
        {
            return FinalizeDecision(appWildcard.Rule.Decision, transport, PriorityLevel.AppWildcardOrCidr, appWildcard.Rule.RuleId, "AppWildcardOrCidr", query, app, forceLanOnly);
        }

        // Level 4: Global Block destination (stronger than App default, weaker than Levels 2-3)
        ProxyEvaluationResult? globalOverlay = TryMatchBlockOverlayCore(
            overlay => overlay.ScopeKind == RuleScopeKind.Global && !PolicyRuleClassifier.IsFirewallOverlay(overlay),
            query,
            PriorityLevel.GlobalBlockDestination,
            effectiveNow);
        if (globalOverlay != null)
        {
            return globalOverlay;
        }

        var globalBlock = RuleEvaluationHelpers.FindWinningRuleBySpecificity(
            _proxyRules,
            _policy.ManualConflictWinners,
            RuleScopeKind.Global,
            null,
            query.Destination,
            r => r.Decision.Action == RouteAction.Block,
            includeAny: true,
            effectiveNow,
            query.Direction);
        if (globalBlock.Conflict != null)
        {
            return BlockConflict(globalBlock.Conflict.Code, globalBlock.Conflict.Description, globalBlock.Conflict.ConflictId);
        }
        if (globalBlock.Rule != null)
        {
            CheckCrossActionGlobalConflict(globalBlock.Rule, effectiveNow, out PolicyConflict? crossConflict, out bool lostToManualWinner);
            if (crossConflict != null)
            {
                return BlockConflict(crossConflict.Code, crossConflict.Description, crossConflict.ConflictId);
            }
            if (!lostToManualWinner)
            {
                return FinalizeDecision(globalBlock.Rule.Decision, transport, PriorityLevel.GlobalBlockDestination, globalBlock.Rule.RuleId, "GlobalBlockOverridesAppDefault", query, app, forceLanOnly);
            }
        }

        // Level 5: App-wide rule (DestinationMatchKind.Any) or App default route / App mode default
        ProxyEvaluationResult? proxyAppAnyOverlay = TryMatchProxyAppBlockOverlay(
            m => m == DestinationMatchKind.Any,
            query,
            PriorityLevel.AppDefault,
            effectiveNow);
        if (proxyAppAnyOverlay != null)
        {
            return proxyAppAnyOverlay;
        }

        var appAny = RuleEvaluationHelpers.FindWinningRule(
            _proxyRules,
            _policy.ManualConflictWinners,
            RuleScopeKind.App,
            query.AppId,
            query.Destination,
            r => r.MatchKind == DestinationMatchKind.Any,
            effectiveNow,
            query.Direction);
        if (appAny.Conflict != null)
        {
            return BlockConflict(appAny.Conflict.Code, appAny.Conflict.Description, appAny.Conflict.ConflictId);
        }
        if (appAny.Rule != null)
        {
            return FinalizeDecision(appAny.Rule.Decision, transport, PriorityLevel.AppDefault, appAny.Rule.RuleId, "AppAnyRule", query, app, forceLanOnly);
        }

        if (app?.DefaultRoute != null && RuleEvaluationHelpers.DirectionMatches(app.DefaultRouteDirection, query.Direction))
        {
            return FinalizeDecision(app.DefaultRoute, transport, PriorityLevel.AppDefault, $"app:{app.AppId}:default", "AppDefaultRoute", query, app, forceLanOnly);
        }

        if (app != null && app.DefaultRoute == null)
        {
            return EvaluateModeDefault(
                transport,
                PriorityLevel.AppDefault,
                $"app:{app.AppId}:",
                query,
                app,
                forceLanOnly);
        }

        // Level 8: Global Direct / Proxy destination (weaker than App default)
        var globalAllow = RuleEvaluationHelpers.FindWinningRuleBySpecificity(
            _proxyRules,
            _policy.ManualConflictWinners,
            RuleScopeKind.Global,
            null,
            query.Destination,
            r => r.Decision.Action != RouteAction.Block,
            includeAny: true,
            effectiveNow,
            query.Direction);
        if (globalAllow.Conflict != null)
        {
            return BlockConflict(globalAllow.Conflict.Code, globalAllow.Conflict.Description, globalAllow.Conflict.ConflictId);
        }
        if (globalAllow.Rule != null)
        {
            return FinalizeDecision(globalAllow.Rule.Decision, transport, PriorityLevel.GlobalDirectOrProxyDestination, globalAllow.Rule.RuleId, "GlobalDirectOrProxyDestination", query, app, forceLanOnly);
        }

        // Level 9: Global default route / ListMode default (КПП 1 already permitted the connection)
        if (_policy.GlobalDefaultRoute != null)
        {
            ProxyEvaluationResult globalDefaultResult = FinalizeDecision(
                _policy.GlobalDefaultRoute,
                transport,
                PriorityLevel.GlobalDefault,
                "global:default",
                "GlobalDefaultRoute",
                query,
                app,
                forceLanOnly);
            if (_policy.ProtectionMode != FirewallProtectionMode.Disabled || globalDefaultResult.Action != RouteAction.Block)
            {
                return globalDefaultResult;
            }
        }

        if (_policy.ProtectionMode == FirewallProtectionMode.Disabled)
        {
            return new ProxyEvaluationResult(
                RouteAction.Direct,
                null,
                PriorityLevel.GlobalDefault,
                null,
                "ProtectionModeDisabled",
                "Firewall protection is disabled; unmatched connections default to Direct at КПП 2.",
                AppliedFromBlockOverlay: false,
                IsLanOnly: forceLanOnly);
        }

        if (_policy.ProtectionMode == FirewallProtectionMode.AllowOutgoing && query.Direction != TrafficDirection.Inbound)
        {
            return new ProxyEvaluationResult(
                RouteAction.Direct,
                null,
                PriorityLevel.GlobalDefault,
                null,
                "ProtectionModeAllowOutgoing",
                "Firewall protection mode (AllowOutgoing) permits unmatched outgoing connections Direct.",
                AppliedFromBlockOverlay: false,
                IsLanOnly: forceLanOnly);
        }

        return EvaluateModeDefault(
            transport,
            PriorityLevel.GlobalDefault,
            "global:",
            query,
            app,
            forceLanOnly);
    }

    private ProxyEvaluationResult EvaluateModeDefault(
        TransportMode transport,
        PriorityLevel level,
        string rulePrefix,
        ConnectionQuery query,
        AppPolicyEntry? app,
        bool forceLanOnly)
    {
        if (_policy.ListMode == PolicyListMode.BlackList)
        {
            string? defaultProxyId = ResolveDefaultProxyProfileId();
            return FinalizeDecision(
                new RouteDecision(RouteAction.Proxy, defaultProxyId),
                transport,
                level,
                $"{rulePrefix}mode-blacklist",
                "BlackListModeDefaultProxy",
                query,
                app,
                forceLanOnly);
        }

        return FinalizeDecision(
            new RouteDecision(RouteAction.Direct),
            transport,
            level,
            $"{rulePrefix}mode-whitelist",
            "WhiteListModeDefaultDirect",
            query,
            app,
            forceLanOnly);
    }

    private ProxyEvaluationResult FinalizeDecision(
        RouteDecision decision,
        TransportMode transport,
        PriorityLevel level,
        string ruleId,
        string reasonCode,
        ConnectionQuery query,
        AppPolicyEntry? app,
        bool forceLanOnly)
    {
        bool effectiveLanOnly = decision.LanOnly || forceLanOnly;
        if (effectiveLanOnly && decision.Action == RouteAction.Proxy)
        {
            decision = decision with { Action = RouteAction.Direct, ProfileId = null };
        }

        if (effectiveLanOnly && query.Zone is NetworkZone.Internet or NetworkZone.Any)
        {
            string extra = query.ViaLocalProxyEndpoint
                ? " Loopback proxy endpoint does not bypass LAN-only restriction."
                : string.Empty;
            return new ProxyEvaluationResult(
                RouteAction.Block,
                null,
                level,
                ruleId,
                "LanOnlyInternetBlocked",
                $"Blocked because effective policy is LAN-only and destination is Internet.{extra}",
                AppliedFromBlockOverlay: false,
                IsLanOnly: true);
        }

        if (decision.Action == RouteAction.Proxy
            && transport == TransportMode.ProxyOnly
            && app is { SupportsProxyProtocol: false })
        {
            return new ProxyEvaluationResult(
                RouteAction.Block,
                null,
                PriorityLevel.ConflictBlock,
                ruleId,
                "IncompatibleProxyOnlyApp",
                $"App '{query.AppId}' does not support proxy protocol in strict ProxyOnly mode; hidden fallback is forbidden.",
                AppliedFromBlockOverlay: false,
                IsLanOnly: effectiveLanOnly);
        }

        string? resolvedProfileId = decision.ProfileId;
        if (decision.Action == RouteAction.Proxy)
        {
            if (string.IsNullOrWhiteSpace(resolvedProfileId))
            {
                resolvedProfileId = ResolveDefaultProxyProfileId();
            }

            if (string.IsNullOrWhiteSpace(resolvedProfileId)
                || !_profilesById.TryGetValue(resolvedProfileId!, out ProxyProfile? profile)
                || !profile.IsEnabled)
            {
                return new ProxyEvaluationResult(
                    RouteAction.Block,
                    null,
                    PriorityLevel.ConflictBlock,
                    ruleId,
                    "MissingOrDisabledProxyProfile",
                    $"Referenced proxy profile '{resolvedProfileId}' is missing or disabled; hidden Direct fallback is forbidden.",
                    AppliedFromBlockOverlay: false,
                    IsLanOnly: effectiveLanOnly);
            }

            if (IsUnpinnedSubscriptionProfile(profile))
            {
                return new ProxyEvaluationResult(
                    RouteAction.Block,
                    null,
                    PriorityLevel.ConflictBlock,
                    ruleId,
                    "UnpinnedSubscriptionProfile",
                    $"Referenced subscription proxy profile '{profile.Name}' ('{resolvedProfileId}') is not pinned; route blocked until pinned or reassigned.",
                    AppliedFromBlockOverlay: false,
                    IsLanOnly: effectiveLanOnly);
            }

            if (!profile.IsHealthy && profile.HealthPolicy == ProxyHealthPolicy.AutoProtect)
            {
                return new ProxyEvaluationResult(
                    RouteAction.Block,
                    profile.ProfileId,
                    PriorityLevel.ConflictBlock,
                    ruleId,
                    "ProxyUnavailableAutoProtect",
                    $"Proxy profile '{profile.Name}' is unhealthy under AutoProtect; route blocked without Direct fallback.",
                    AppliedFromBlockOverlay: false,
                    IsLanOnly: effectiveLanOnly);
            }
        }

        return new ProxyEvaluationResult(
            decision.Action,
            decision.Action == RouteAction.Proxy ? resolvedProfileId : null,
            level,
            ruleId,
            reasonCode,
            $"Matched КПП 2 {level} ({ruleId}) -> {decision.Action}" + (resolvedProfileId != null ? $"({resolvedProfileId})" : string.Empty),
            AppliedFromBlockOverlay: false,
            IsLanOnly: effectiveLanOnly);
    }

    private ProxyEvaluationResult BlockConflict(string code, string description, string? ruleId) =>
        new(
            RouteAction.Block,
            null,
            PriorityLevel.ConflictBlock,
            ruleId,
            code,
            description,
            AppliedFromBlockOverlay: false,
            IsLanOnly: false);

    private ProxyEvaluationResult? TryMatchProxyAppBlockOverlay(
        Func<DestinationMatchKind, bool> matchKindFilter,
        ConnectionQuery query,
        PriorityLevel winningLevel,
        DateTimeOffset now) =>
        TryMatchBlockOverlayCore(
            overlay => !PolicyRuleClassifier.IsFirewallOverlay(overlay)
                && overlay.ScopeKind == RuleScopeKind.App
                && matchKindFilter(overlay.MatchKind),
            query,
            winningLevel,
            now);

    private ProxyEvaluationResult? TryMatchBlockOverlayCore(
        Func<BlockOverlayEntry, bool> predicate,
        ConnectionQuery query,
        PriorityLevel winningLevel,
        DateTimeOffset now)
    {
        foreach (BlockOverlayEntry overlay in _policy.BlockOverlays)
        {
            if (overlay.ExpiresAtUtc.HasValue && now >= overlay.ExpiresAtUtc.Value) continue;
            if (!predicate(overlay)) continue;
            if (RuleEvaluationHelpers.OverlayMatches(overlay, query))
            {
                return new ProxyEvaluationResult(
                    RouteAction.Block,
                    null,
                    winningLevel,
                    overlay.OverlayId,
                    "ImmediateBlockOverlay",
                    $"Blocked immediately at КПП 2 by Proxy Block overlay '{overlay.OverlayId}'.",
                    AppliedFromBlockOverlay: true,
                    IsLanOnly: false);
            }
        }

        return null;
    }

    private void CheckCrossActionGlobalConflict(
        PolicyRule blockRule,
        DateTimeOffset now,
        out PolicyConflict? activeConflict,
        out bool lostToManualWinner)
    {
        activeConflict = null;
        lostToManualWinner = false;

        if (_loserRuleIds.Contains(blockRule.RuleId))
        {
            lostToManualWinner = true;
            return;
        }

        foreach (PolicyConflict conflict in _conflicts)
        {
            if (conflict.ScopeKind != RuleScopeKind.Global) continue;
            if (!string.Equals(conflict.Code, "DuplicateRuleDifferentDecision", StringComparison.Ordinal)) continue;
            if (!conflict.ConflictingRuleIds.Any(id => string.Equals(id, blockRule.RuleId, StringComparison.OrdinalIgnoreCase))) continue;

            var activeRules = conflict.ConflictingRuleIds
                .Select(id => _rulesById.TryGetValue(id, out PolicyRule? r) ? r : null)
                .Where(r => r != null && RuleEvaluationHelpers.IsRuleActiveAt(r, now))
                .ToList();
            if (activeRules.Count < 2 || activeRules.All(r => r!.Decision == activeRules[0]!.Decision))
            {
                continue;
            }

            if (conflict.ManualWinnerRuleId != null)
            {
                if (!string.Equals(conflict.ManualWinnerRuleId, blockRule.RuleId, StringComparison.OrdinalIgnoreCase))
                {
                    lostToManualWinner = true;
                }
                return;
            }

            activeConflict = conflict;
            return;
        }
    }

    public static List<PolicyConflict> DetectConflicts(PolicyDocument policy, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(policy);
        PolicyDocument normalized = PolicyDocumentSchemaMigrator.Normalize(policy);
        IReadOnlyList<PolicyRule> proxyRules = normalized.ProxyRules ?? Array.Empty<PolicyRule>();
        Dictionary<string, ProxyProfile> profiles = RuleEvaluationHelpers.ToFirstWinsDictionary(normalized.Profiles, p => p.ProfileId);

        List<PolicyConflict> conflicts = RuleEvaluationHelpers.DetectDuplicateRuleConflicts(
            proxyRules,
            normalized.ManualConflictWinners,
            now);

        string? defaultProfileId = ResolveDefaultProxyProfileId(normalized);
        foreach (PolicyRule rule in proxyRules.Where(r =>
            r.IsEnabled
            && r.ScopeKind != RuleScopeKind.Group
            && (!r.ExpiresAtUtc.HasValue || now < r.ExpiresAtUtc.Value)
            && r.Decision.Action == RouteAction.Proxy
            && !r.Decision.LanOnly))
        {
            CheckProxyProfileConflict(
                conflicts,
                profiles,
                rule.Decision.ProfileId,
                defaultProfileId,
                conflictId: $"conflict-profile-rule-{rule.RuleId}",
                scopeKind: rule.ScopeKind,
                scopeId: rule.ScopeId,
                destinationPattern: rule.DestinationPattern,
                sourceLabel: $"Rule '{rule.RuleId}'",
                conflictingRuleIds: new[] { rule.RuleId });
        }

        foreach (AppPolicyEntry app in normalized.Apps.Where(a => a.DefaultRoute is { Action: RouteAction.Proxy, LanOnly: false }))
        {
            CheckProxyProfileConflict(
                conflicts,
                profiles,
                app.DefaultRoute!.ProfileId,
                defaultProfileId,
                conflictId: $"conflict-profile-app-{app.AppId}",
                scopeKind: RuleScopeKind.App,
                scopeId: app.AppId,
                destinationPattern: "*",
                sourceLabel: $"App '{app.AppId}' default route",
                conflictingRuleIds: new[] { $"app:{app.AppId}:default" });
        }

        return conflicts;
    }

    private static void CheckProxyProfileConflict(
        List<PolicyConflict> conflicts,
        Dictionary<string, ProxyProfile> profiles,
        string? requestedProfileId,
        string? defaultProfileId,
        string conflictId,
        RuleScopeKind scopeKind,
        string? scopeId,
        string destinationPattern,
        string sourceLabel,
        IReadOnlyList<string> conflictingRuleIds)
    {
        string? effectiveProfileId = !string.IsNullOrWhiteSpace(requestedProfileId)
            ? requestedProfileId
            : defaultProfileId;

        if (string.IsNullOrWhiteSpace(effectiveProfileId)
            || !profiles.TryGetValue(effectiveProfileId!, out ProxyProfile? profile))
        {
            conflicts.Add(new PolicyConflict(
                conflictId,
                scopeKind,
                scopeId,
                destinationPattern,
                "MissingProxyProfile",
                $"{sourceLabel} references missing proxy profile '{requestedProfileId}'.",
                conflictingRuleIds));
            return;
        }

        if (!profile.IsEnabled)
        {
            conflicts.Add(new PolicyConflict(
                conflictId,
                scopeKind,
                scopeId,
                destinationPattern,
                "DisabledProxyProfile",
                $"{sourceLabel} references disabled proxy profile '{profile.Name}' ('{effectiveProfileId}').",
                conflictingRuleIds));
            return;
        }

        if (IsUnpinnedSubscriptionProfile(profile))
        {
            conflicts.Add(new PolicyConflict(
                conflictId,
                scopeKind,
                scopeId,
                destinationPattern,
                "UnpinnedSubscriptionProfile",
                $"{sourceLabel} references unpinned subscription proxy profile '{profile.Name}' ('{effectiveProfileId}').",
                conflictingRuleIds));
        }
    }

    private AppPolicyEntry? ResolveAppEntry(string? queryAppId)
    {
        if (string.IsNullOrWhiteSpace(queryAppId))
        {
            return null;
        }

        if (AppPathMatcher.IsRootedPath(queryAppId))
        {
            string fullPath = AppPathMatcher.NormalizeFullPath(queryAppId);
            if (_appsByRootedPath.TryGetValue(fullPath, out AppPolicyEntry? rootedApp))
            {
                return rootedApp;
            }
        }

        string normalized = AppPathMatcher.NormalizeLegacyName(queryAppId);
        if (!string.IsNullOrWhiteSpace(normalized)
            && _appsByLegacyName.TryGetValue(normalized, out AppPolicyEntry? legacyApp))
        {
            return legacyApp;
        }

        return null;
    }

    private TransportMode ResolveTransport(AppPolicyEntry? app) =>
        app?.TransportOverride ?? _policy.GlobalTransportMode;

    private string? ResolveDefaultProxyProfileId() => ResolveDefaultProxyProfileId(_policy);

    private static string? ResolveDefaultProxyProfileId(PolicyDocument policy)
    {
        if (!string.IsNullOrWhiteSpace(policy.DefaultProxyProfileId))
        {
            return policy.DefaultProxyProfileId;
        }

        if (policy.GlobalDefaultRoute?.Action == RouteAction.Proxy
            && !string.IsNullOrWhiteSpace(policy.GlobalDefaultRoute.ProfileId))
        {
            return policy.GlobalDefaultRoute.ProfileId;
        }

        return null;
    }

    private static bool IsUnpinnedSubscriptionProfile(ProxyProfile profile) =>
        !string.IsNullOrEmpty(profile.SubscriptionId) && !profile.IsPinned;
}
