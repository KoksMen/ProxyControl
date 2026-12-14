using ProxyControl.Contracts;
using ProxyControl.Domain;

namespace ProxyControl.Policy;

public sealed record PolicyValidationResult(
    IReadOnlyList<PolicyConflict> Conflicts,
    bool HasConflicts)
{
    public bool IsClean => !HasConflicts;
}

public sealed record PolicyChangeClassification(
    IReadOnlyList<BlockOverlayEntry> ImmediateBlockChanges,
    bool RequiresTunnelRestart,
    IReadOnlyList<string> PendingRestartReasons);

public sealed class PolicyEvaluator
{
    private readonly PolicyDocument _policy;
    private readonly TimeProvider _timeProvider;
    private readonly Dictionary<string, ProxyProfile> _profilesById;
    private readonly Dictionary<string, AppPolicyEntry> _appsByRootedPath;
    private readonly Dictionary<string, AppPolicyEntry> _appsByLegacyName;
    private readonly Dictionary<string, PolicyRule> _rulesById;
    private readonly IReadOnlyList<PolicyConflict> _conflicts;

    public PolicyEvaluator(PolicyDocument policy, TimeProvider? timeProvider = null)
    {
        _policy = policy ?? throw new ArgumentNullException(nameof(policy));
        _timeProvider = timeProvider ?? TimeProvider.System;
        _profilesById = ToFirstWinsDictionary(policy.Profiles, p => p.ProfileId);
        _appsByRootedPath = policy.Apps
            .Where(a => AppPathMatcher.IsRootedPath(a.AppId))
            .Select(a => (Key: AppPathMatcher.NormalizeFullPath(a.AppId), Entry: a))
            .Where(x => !string.IsNullOrWhiteSpace(x.Key))
            .GroupBy(x => x.Key, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First().Entry, StringComparer.OrdinalIgnoreCase);
        _appsByLegacyName = policy.Apps
            .Where(a => !AppPathMatcher.IsRootedPath(a.AppId))
            .Select(a => (Key: AppPathMatcher.NormalizeLegacyName(a.AppId), Entry: a))
            .Where(x => !string.IsNullOrWhiteSpace(x.Key))
            .GroupBy(x => x.Key, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First().Entry, StringComparer.OrdinalIgnoreCase);
        _rulesById = ToFirstWinsDictionary(policy.Rules, r => r.RuleId);
        _conflicts = DetectConflicts(policy, _timeProvider.GetLocalNow());
    }

    public PolicyValidationResult Validate() => new(_conflicts, _conflicts.Count > 0);

    public TransportMode ResolveEffectiveTransport(string? appId)
    {
        AppPolicyEntry? app = ResolveAppEntry(appId);
        IReadOnlyList<PolicyGroup> groupChain = ResolveGroupChain(app, out _);
        return ResolveTransport(app, groupChain);
    }

    public TransportMode ResolveEffectiveTransport(AppPolicyEntry app)
    {
        ArgumentNullException.ThrowIfNull(app);
        IReadOnlyList<PolicyGroup> groupChain = ResolveGroupChain(app, out _);
        return ResolveTransport(app, groupChain);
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

    public PolicyEvaluationResult Evaluate(ConnectionQuery query, bool hasPendingRestart = false, DateTimeOffset? now = null)
    {
        ArgumentNullException.ThrowIfNull(query);
        DateTimeOffset effectiveNow = now ?? _timeProvider.GetLocalNow();

        AppPolicyEntry? app = ResolveAppEntry(query.AppId);
        IReadOnlyList<PolicyGroup> groupChain = ResolveGroupChain(app, out bool multipleParents);
        TransportMode transport = ResolveTransport(app, groupChain);

        // Global BlockAll mode
        if (_policy.ProtectionMode == FirewallProtectionMode.BlockAll)
        {
            return new PolicyEvaluationResult(
                RouteAction.Block,
                null,
                transport,
                PriorityLevel.GlobalDefault,
                null,
                "ProtectionModeBlockAll",
                "Global firewall protection mode is set to BlockAll.",
                _policy.Generation,
                AppliedFromBlockOverlay: false,
                HasPendingRestart: hasPendingRestart,
                IsLanOnly: false);
        }

        // Level 1: FireWall-level blocks (absolute when FireWall is active — proxy domain rules never pierce them)
        if (_policy.ProtectionMode != FirewallProtectionMode.Disabled)
        {
            PolicyEvaluationResult? firewallOverlay = TryMatchFirewallBlockOverlay(query, transport, hasPendingRestart, effectiveNow);
            if (firewallOverlay != null)
            {
                return firewallOverlay;
            }

            PolicyRule? firewallBlock = FindActiveFirewallBlockRule(query, effectiveNow);
            if (firewallBlock != null)
            {
                return new PolicyEvaluationResult(
                    RouteAction.Block,
                    null,
                    transport,
                    PriorityLevel.ConflictBlock,
                    firewallBlock.RuleId,
                    "FirewallBlockRule",
                    $"Blocked by FireWall rule '{firewallBlock.RuleId}'; proxy domain rules cannot bypass a FireWall block.",
                    _policy.Generation,
                    AppliedFromBlockOverlay: false,
                    HasPendingRestart: hasPendingRestart,
                    IsLanOnly: false);
            }
        }

        // Level 2: App + Exact destination
        PolicyEvaluationResult? proxyAppExactOverlay = TryMatchProxyBlockOverlay(
            RuleScopeKind.App,
            m => m is DestinationMatchKind.ExactDomain or DestinationMatchKind.ExactIp,
            query,
            transport,
            PriorityLevel.AppExactDestination,
            hasPendingRestart,
            effectiveNow);
        if (proxyAppExactOverlay != null)
        {
            return proxyAppExactOverlay;
        }

        var appExact = FindWinningRule(
            RuleScopeKind.App,
            query.AppId,
            query.Destination,
            r => r.MatchKind is DestinationMatchKind.ExactDomain or DestinationMatchKind.ExactIp,
            effectiveNow,
            query.Direction);
        if (appExact.Conflict != null)
        {
            return BlockConflict(transport, appExact.Conflict.Code, appExact.Conflict.Description, hasPendingRestart, appExact.Conflict.ConflictId);
        }
        if (appExact.Rule != null)
        {
            return FinalizeDecision(appExact.Rule.Decision, transport, PriorityLevel.AppExactDestination, appExact.Rule.RuleId, "AppExactDestination", query, app, hasPendingRestart);
        }

        // Level 3: App + Wildcard / CIDR
        PolicyEvaluationResult? proxyAppWildcardOverlay = TryMatchProxyBlockOverlay(
            RuleScopeKind.App,
            m => m is DestinationMatchKind.WildcardDomain or DestinationMatchKind.Cidr,
            query,
            transport,
            PriorityLevel.AppWildcardOrCidr,
            hasPendingRestart,
            effectiveNow);
        if (proxyAppWildcardOverlay != null)
        {
            return proxyAppWildcardOverlay;
        }

        var appWildcard = FindWinningRule(
            RuleScopeKind.App,
            query.AppId,
            query.Destination,
            r => r.MatchKind is DestinationMatchKind.WildcardDomain or DestinationMatchKind.Cidr,
            effectiveNow,
            query.Direction);
        if (appWildcard.Conflict != null)
        {
            return BlockConflict(transport, appWildcard.Conflict.Code, appWildcard.Conflict.Description, hasPendingRestart, appWildcard.Conflict.ConflictId);
        }
        if (appWildcard.Rule != null)
        {
            return FinalizeDecision(appWildcard.Rule.Decision, transport, PriorityLevel.AppWildcardOrCidr, appWildcard.Rule.RuleId, "AppWildcardOrCidr", query, app, hasPendingRestart);
        }

        // Level 4: Global Block destination (intentionally stronger than App default, weaker than Levels 2-3!)
        PolicyEvaluationResult? globalOverlay = TryMatchBlockOverlay(
            RuleScopeKind.Global,
            query,
            groupChain,
            transport,
            PriorityLevel.GlobalBlockDestination,
            hasPendingRestart,
            effectiveNow);
        if (globalOverlay != null)
        {
            return globalOverlay;
        }

        var globalBlock = FindWinningRuleBySpecificity(
            RuleScopeKind.Global,
            null,
            query.Destination,
            r => r.Decision.Action == RouteAction.Block,
            includeAny: true,
            effectiveNow,
            query.Direction);
        if (globalBlock.Conflict != null)
        {
            return BlockConflict(transport, globalBlock.Conflict.Code, globalBlock.Conflict.Description, hasPendingRestart, globalBlock.Conflict.ConflictId);
        }
        if (globalBlock.Rule != null)
        {
            CheckCrossActionGlobalConflict(globalBlock.Rule, effectiveNow, out PolicyConflict? crossConflict, out bool lostToManualWinner);
            if (crossConflict != null)
            {
                return BlockConflict(transport, crossConflict.Code, crossConflict.Description, hasPendingRestart, crossConflict.ConflictId);
            }
            if (!lostToManualWinner)
            {
                return FinalizeDecision(globalBlock.Rule.Decision, transport, PriorityLevel.GlobalBlockDestination, globalBlock.Rule.RuleId, "GlobalBlockOverridesAppDefault", query, app, hasPendingRestart);
            }
        }

        // Level 5: App-wide rule (DestinationMatchKind.Any) or App default route
        PolicyEvaluationResult? proxyAppAnyOverlay = TryMatchProxyBlockOverlay(
            RuleScopeKind.App,
            m => m == DestinationMatchKind.Any,
            query,
            transport,
            PriorityLevel.AppDefault,
            hasPendingRestart,
            effectiveNow);
        if (proxyAppAnyOverlay != null)
        {
            return proxyAppAnyOverlay;
        }

        var appAny = FindWinningRule(
            RuleScopeKind.App,
            query.AppId,
            query.Destination,
            r => r.MatchKind == DestinationMatchKind.Any,
            effectiveNow,
            query.Direction);
        if (appAny.Conflict != null)
        {
            return BlockConflict(transport, appAny.Conflict.Code, appAny.Conflict.Description, hasPendingRestart, appAny.Conflict.ConflictId);
        }
        if (appAny.Rule != null)
        {
            return FinalizeDecision(appAny.Rule.Decision, transport, PriorityLevel.AppDefault, appAny.Rule.RuleId, "AppAnyRule", query, app, hasPendingRestart);
        }

        if (app?.DefaultRoute != null && DirectionMatches(app.DefaultRouteDirection, query.Direction))
        {
            return FinalizeDecision(app.DefaultRoute, transport, PriorityLevel.AppDefault, $"app:{app.AppId}:default", "AppDefaultRoute", query, app, hasPendingRestart);
        }

        // Level 6: Group destination rules (nearest -> farthest)
        foreach (PolicyGroup group in groupChain)
        {
            PolicyEvaluationResult? groupOverlay = TryMatchGroupBlockOverlay(
                group.GroupId,
                query,
                transport,
                hasPendingRestart,
                effectiveNow);
            if (groupOverlay != null)
            {
                return groupOverlay;
            }

            var groupDest = FindWinningRuleBySpecificity(
                RuleScopeKind.Group,
                group.GroupId,
                query.Destination,
                _ => true,
                includeAny: false,
                effectiveNow,
                query.Direction);
            if (groupDest.Conflict != null)
            {
                return BlockConflict(transport, groupDest.Conflict.Code, groupDest.Conflict.Description, hasPendingRestart, groupDest.Conflict.ConflictId);
            }
            if (groupDest.Rule != null)
            {
                return FinalizeDecision(groupDest.Rule.Decision, transport, PriorityLevel.GroupDestination, groupDest.Rule.RuleId, $"GroupDestination:{group.GroupId}", query, app, hasPendingRestart);
            }
        }

        // Level 7: Group-wide rule (Any) or Group defaults (nearest -> farthest)
        foreach (PolicyGroup group in groupChain)
        {
            var groupAny = FindWinningRule(
                RuleScopeKind.Group,
                group.GroupId,
                query.Destination,
                r => r.MatchKind == DestinationMatchKind.Any,
                effectiveNow,
                query.Direction);
            if (groupAny.Conflict != null)
            {
                return BlockConflict(transport, groupAny.Conflict.Code, groupAny.Conflict.Description, hasPendingRestart, groupAny.Conflict.ConflictId);
            }
            if (groupAny.Rule != null)
            {
                return FinalizeDecision(groupAny.Rule.Decision, transport, PriorityLevel.GroupDefault, groupAny.Rule.RuleId, $"GroupAnyRule:{group.GroupId}", query, app, hasPendingRestart);
            }

            if (group.DefaultRoute != null && DirectionMatches(group.DefaultRouteDirection, query.Direction))
            {
                return FinalizeDecision(group.DefaultRoute, transport, PriorityLevel.GroupDefault, $"group:{group.GroupId}:default", $"GroupDefault:{group.GroupId}", query, app, hasPendingRestart);
            }
        }

        // Mode-derived default for explicitly allowed apps without an explicit App or Group DefaultRoute (ADR 0002 Level 5 > Level 8, ADR 0007: BlackList -> Proxy, WhiteList -> Direct)
        if (app != null && app.DefaultRoute == null && !groupChain.Any(g => g.DefaultRoute != null))
        {
            if (_policy.ListMode == PolicyListMode.BlackList)
            {
                string? defaultProxyId = ResolveDefaultProxyProfileId();
                return FinalizeDecision(
                    new RouteDecision(RouteAction.Proxy, defaultProxyId),
                    transport,
                    PriorityLevel.AppDefault,
                    $"app:{app.AppId}:mode-blacklist",
                    "BlackListModeDefaultProxy",
                    query,
                    app,
                    hasPendingRestart);
            }

            return FinalizeDecision(
                new RouteDecision(RouteAction.Direct),
                transport,
                PriorityLevel.AppDefault,
                $"app:{app.AppId}:mode-whitelist",
                "WhiteListModeDefaultDirect",
                query,
                app,
                hasPendingRestart);
        }

        // Level 8: Global Direct / Proxy destination (weaker than App default and Group rules)
        var globalAllow = FindWinningRuleBySpecificity(
            RuleScopeKind.Global,
            null,
            query.Destination,
            r => r.Decision.Action != RouteAction.Block,
            includeAny: true,
            effectiveNow,
            query.Direction);
        if (globalAllow.Conflict != null)
        {
            return BlockConflict(transport, globalAllow.Conflict.Code, globalAllow.Conflict.Description, hasPendingRestart, globalAllow.Conflict.ConflictId);
        }
        if (globalAllow.Rule != null)
        {
            return FinalizeDecision(globalAllow.Rule.Decision, transport, PriorityLevel.GlobalDirectOrProxyDestination, globalAllow.Rule.RuleId, "GlobalDirectOrProxyDestination", query, app, hasPendingRestart);
        }

        // Level 9: Global default route (only when not in strict Default Deny / BlockAll; Disabled never blocks via GlobalDefaultRoute)
        if (_policy.ProtectionMode is not (FirewallProtectionMode.Normal or FirewallProtectionMode.BlockAll)
            && _policy.GlobalDefaultRoute != null)
        {
            PolicyEvaluationResult globalDefaultResult = FinalizeDecision(
                _policy.GlobalDefaultRoute,
                transport,
                PriorityLevel.GlobalDefault,
                "global:default",
                "GlobalDefaultRoute",
                query,
                app,
                hasPendingRestart);
            if (_policy.ProtectionMode != FirewallProtectionMode.Disabled || globalDefaultResult.Action != RouteAction.Block)
            {
                return globalDefaultResult;
            }
        }

        // AllowOutgoing permits unmatched outgoing connections Direct (inbound still falls through to DefaultDeny);
        // Disabled mode permits all unmatched connections Direct.
        if (_policy.ProtectionMode == FirewallProtectionMode.Disabled ||
            (_policy.ProtectionMode == FirewallProtectionMode.AllowOutgoing && query.Direction != TrafficDirection.Inbound))
        {
            string modeReason = _policy.ProtectionMode == FirewallProtectionMode.AllowOutgoing
                ? "ProtectionModeAllowOutgoing"
                : "ProtectionModeDisabled";
            return new PolicyEvaluationResult(
                RouteAction.Direct,
                null,
                transport,
                PriorityLevel.GlobalDefault,
                null,
                modeReason,
                $"Firewall protection mode '{_policy.ProtectionMode}' permits unmatched outgoing connection Direct.",
                _policy.Generation,
                AppliedFromBlockOverlay: false,
                HasPendingRestart: hasPendingRestart,
                IsLanOnly: false);
        }

        // Level 10: Default deny
        return new PolicyEvaluationResult(
            RouteAction.Block,
            null,
            transport,
            PriorityLevel.DefaultDeny,
            null,
            "DefaultDeny",
            "No matching allow rule; blocked by Default Deny.",
            _policy.Generation,
            AppliedFromBlockOverlay: false,
            HasPendingRestart: hasPendingRestart,
            IsLanOnly: false);
    }

    public static bool IsEligibleForBlockOverlay(PolicyRule rule, DateTimeOffset now) =>
        rule.IsEnabled
        && rule.Decision.Action == RouteAction.Block
        && !rule.IsScheduleEnabled
        && (!rule.ExpiresAtUtc.HasValue || now < rule.ExpiresAtUtc.Value);

    public static PolicyChangeClassification ClassifyChanges(PolicyDocument active, PolicyDocument proposed) =>
        ClassifyChanges(active, proposed, now: null);

    public static PolicyChangeClassification ClassifyChanges(PolicyDocument active, PolicyDocument proposed, DateTimeOffset? now)
    {
        ArgumentNullException.ThrowIfNull(active);
        ArgumentNullException.ThrowIfNull(proposed);

        DateTimeOffset effectiveNow = now ?? DateTimeOffset.Now;
        var immediateBlocks = new List<BlockOverlayEntry>();
        var pendingReasons = new List<string>();

        if (active.ProtectionMode != proposed.ProtectionMode)
        {
            pendingReasons.Add($"ProtectionMode changed: {active.ProtectionMode} -> {proposed.ProtectionMode}");
        }

        if (active.GlobalTransportMode != proposed.GlobalTransportMode)
        {
            pendingReasons.Add($"GlobalTransportMode changed: {active.GlobalTransportMode} -> {proposed.GlobalTransportMode}");
        }

        if (active.GlobalDefaultRoute != proposed.GlobalDefaultRoute)
        {
            pendingReasons.Add("GlobalDefaultRoute changed (requires tunnel restart).");
        }

        if (active.ListMode != proposed.ListMode)
        {
            pendingReasons.Add($"ListMode changed: {active.ListMode} -> {proposed.ListMode}");
        }

        if (!string.Equals(active.DefaultProxyProfileId, proposed.DefaultProxyProfileId, StringComparison.OrdinalIgnoreCase))
        {
            pendingReasons.Add("DefaultProxyProfileId changed (requires tunnel restart).");
        }

        if (active.LocalProxyPort != proposed.LocalProxyPort)
        {
            pendingReasons.Add($"LocalProxyPort changed: {active.LocalProxyPort} -> {proposed.LocalProxyPort}");
        }

        if (active.ActiveCore != proposed.ActiveCore)
        {
            pendingReasons.Add($"ActiveCore changed: {active.ActiveCore} -> {proposed.ActiveCore}");
        }

        if (active.DisableIpv6Dns != proposed.DisableIpv6Dns
            || !string.Equals(active.BootstrapDnsServer, proposed.BootstrapDnsServer, StringComparison.OrdinalIgnoreCase)
            || active.EnableDoh != proposed.EnableDoh
            || !string.Equals(active.DohEndpoint, proposed.DohEndpoint, StringComparison.OrdinalIgnoreCase)
            || active.EnableLocalDnsProxy != proposed.EnableLocalDnsProxy
            || active.LocalDnsPort != proposed.LocalDnsPort)
        {
            pendingReasons.Add("DNS / IPv6 configuration changed (requires tunnel restart).");
        }

        if (!SystemExceptionsEqual(active.EnabledSystemExceptions, proposed.EnabledSystemExceptions))
        {
            pendingReasons.Add("EnabledSystemExceptions changed (requires tunnel restart).");
        }

        if (!ConflictWinnersEqual(active.ManualConflictWinners, proposed.ManualConflictWinners))
        {
            pendingReasons.Add("Manual conflict resolutions changed (requires tunnel restart).");
        }

        var activeRulesById = active.Rules
            .GroupBy(r => r.RuleId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        var proposedRulesById = proposed.Rules
            .GroupBy(r => r.RuleId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        foreach (PolicyRule rule in proposed.Rules)
        {
            if (!rule.IsEnabled)
            {
                if (activeRulesById.TryGetValue(rule.RuleId, out PolicyRule? wasEnabled) && wasEnabled.IsEnabled)
                {
                    pendingReasons.Add($"Rule '{rule.RuleId}' disabled (requires tunnel restart).");
                }
                continue;
            }

            bool isNewOrChanged = !activeRulesById.TryGetValue(rule.RuleId, out PolicyRule? oldRule)
                || !PolicyRulesEqual(oldRule, rule);
            if (!isNewOrChanged) continue;

            bool isExpired = rule.ExpiresAtUtc.HasValue && effectiveNow >= rule.ExpiresAtUtc.Value;
            bool wasActive = oldRule != null
                && oldRule.IsEnabled
                && (!oldRule.ExpiresAtUtc.HasValue || effectiveNow < oldRule.ExpiresAtUtc.Value);

            if (rule.Decision.Action == RouteAction.Block)
            {
                if (isExpired)
                {
                    if (wasActive)
                    {
                        pendingReasons.Add($"Rule '{rule.RuleId}' expired (requires tunnel restart).");
                    }
                    continue;
                }

                if (rule.IsScheduleEnabled)
                {
                    pendingReasons.Add($"Scheduled block rule '{rule.RuleId}' requires tunnel restart.");
                    continue;
                }

                immediateBlocks.Add(new BlockOverlayEntry(
                    $"overlay-{rule.RuleId}",
                    rule.ScopeKind,
                    rule.ScopeId,
                    rule.MatchKind,
                    rule.DestinationPattern,
                    effectiveNow.ToUniversalTime(),
                    $"ImmediateBlock:{rule.RuleId}",
                    rule.Direction,
                    rule.ExpiresAtUtc,
                    PolicyRuleClassifier.ResolveOrigin(rule)));
            }
            else
            {
                if (isExpired)
                {
                    if (wasActive)
                    {
                        pendingReasons.Add($"Rule '{rule.RuleId}' expired (requires tunnel restart).");
                    }
                    continue;
                }

                pendingReasons.Add($"Rule '{rule.RuleId}' ({rule.Decision.Action}) requires tunnel restart.");
            }
        }

        // Detect deleted rules
        foreach (PolicyRule oldRule in active.Rules.Where(r => r.IsEnabled))
        {
            if (!proposedRulesById.ContainsKey(oldRule.RuleId))
            {
                pendingReasons.Add($"Rule '{oldRule.RuleId}' deleted (requires tunnel restart).");
            }
        }

        // Detect Profiles changes (order-independent); PolicyGroup hierarchy is dormant for backward compat only
        if (!UnorderedEqual(active.Profiles, proposed.Profiles, p => p.ProfileId))
        {
            pendingReasons.Add("Proxy profiles changed (requires tunnel restart).");
        }

        var activeAppsById = active.Apps
            .GroupBy(a => a.AppId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        var proposedAppsById = proposed.Apps
            .GroupBy(a => a.AppId, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        foreach (AppPolicyEntry app in active.Apps)
        {
            if (!proposedAppsById.TryGetValue(app.AppId, out AppPolicyEntry? newApp) || !AppEntriesEqual(app, newApp))
            {
                pendingReasons.Add($"App policy '{app.AppId}' changed (requires tunnel restart).");
            }
        }

        foreach (AppPolicyEntry newApp in proposed.Apps)
        {
            if (!activeAppsById.ContainsKey(newApp.AppId))
            {
                pendingReasons.Add($"App policy '{newApp.AppId}' added (requires tunnel restart).");
            }
        }

        return new PolicyChangeClassification(
            immediateBlocks,
            RequiresTunnelRestart: pendingReasons.Count > 0,
            PendingRestartReasons: pendingReasons);
    }

    private static bool PolicyRulesEqual(PolicyRule a, PolicyRule b) =>
        string.Equals(a.RuleId, b.RuleId, StringComparison.OrdinalIgnoreCase)
        && a.ScopeKind == b.ScopeKind
        && string.Equals(a.ScopeId, b.ScopeId, StringComparison.OrdinalIgnoreCase)
        && a.MatchKind == b.MatchKind
        && string.Equals(a.DestinationPattern, b.DestinationPattern, StringComparison.Ordinal)
        && a.Decision == b.Decision
        && a.Direction == b.Direction
        && a.IsEnabled == b.IsEnabled
        && string.Equals(a.Notes, b.Notes, StringComparison.Ordinal)
        && a.IsScheduleEnabled == b.IsScheduleEnabled
        && a.ScheduleStart == b.ScheduleStart
        && a.ScheduleEnd == b.ScheduleEnd
        && a.ExpiresAtUtc == b.ExpiresAtUtc
        && (a.ScheduleDays ?? Array.Empty<DayOfWeek>()).ToHashSet()
            .SetEquals(b.ScheduleDays ?? Array.Empty<DayOfWeek>());

    private static bool AppEntriesEqual(AppPolicyEntry a, AppPolicyEntry b) =>
        string.Equals(a.AppId, b.AppId, StringComparison.OrdinalIgnoreCase)
        && string.Equals(a.DisplayName, b.DisplayName, StringComparison.Ordinal)
        && a.DefaultRoute == b.DefaultRoute
        && a.DefaultRouteDirection == b.DefaultRouteDirection
        && a.TransportOverride == b.TransportOverride
        && a.SupportsProxyProtocol == b.SupportsProxyProtocol
        && a.PoliticalParentGroupIds.OrderBy(id => id, StringComparer.OrdinalIgnoreCase)
            .SequenceEqual(b.PoliticalParentGroupIds.OrderBy(id => id, StringComparer.OrdinalIgnoreCase), StringComparer.OrdinalIgnoreCase);

    private static bool SystemExceptionsEqual(
        IReadOnlyList<FirewallSystemException>? a,
        IReadOnlyList<FirewallSystemException>? b)
    {
        var setA = new HashSet<FirewallSystemException>(a ?? Array.Empty<FirewallSystemException>());
        var setB = new HashSet<FirewallSystemException>(b ?? Array.Empty<FirewallSystemException>());
        return setA.SetEquals(setB);
    }

    private static bool ConflictWinnersEqual(
        IReadOnlyDictionary<string, string>? a,
        IReadOnlyDictionary<string, string>? b)
    {
        var normA = NormalizeConflictWinners(a);
        var normB = NormalizeConflictWinners(b);
        if (normA.Count != normB.Count) return false;
        foreach (var kv in normA)
        {
            if (!normB.TryGetValue(kv.Key, out string? otherWinner)
                || !string.Equals(kv.Value, otherWinner, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }
        return true;
    }

    private static Dictionary<string, string> NormalizeConflictWinners(IReadOnlyDictionary<string, string>? source)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (source == null) return result;
        foreach (var kv in source)
        {
            if (!string.IsNullOrWhiteSpace(kv.Key) && !string.IsNullOrWhiteSpace(kv.Value))
            {
                result[kv.Key.Trim()] = kv.Value.Trim();
            }
        }
        return result;
    }

    private static bool UnorderedEqual<T>(
        IReadOnlyList<T> a,
        IReadOnlyList<T> b,
        Func<T, string> keySelector)
    {
        if (a.Count != b.Count) return false;
        if (a.Count == 0) return true;
        return a.OrderBy(keySelector, StringComparer.OrdinalIgnoreCase)
            .SequenceEqual(b.OrderBy(keySelector, StringComparer.OrdinalIgnoreCase));
    }

    private PolicyEvaluationResult FinalizeDecision(
        RouteDecision decision,
        TransportMode transport,
        PriorityLevel level,
        string ruleId,
        string reasonCode,
        ConnectionQuery query,
        AppPolicyEntry? app,
        bool hasPendingRestart)
    {
        if (decision.LanOnly && decision.Action == RouteAction.Proxy)
        {
            decision = decision with { Action = RouteAction.Direct, ProfileId = null };
        }

        // LAN-only invariant: Internet or Any MUST NOT grant Internet access (even via local proxy endpoint)
        if (decision.LanOnly && query.Zone is NetworkZone.Internet or NetworkZone.Any)
        {
            string extra = query.ViaLocalProxyEndpoint
                ? " Loopback proxy endpoint does not bypass LAN-only restriction."
                : string.Empty;
            return new PolicyEvaluationResult(
                RouteAction.Block,
                null,
                transport,
                level,
                ruleId,
                "LanOnlyInternetBlocked",
                $"Blocked because effective policy is LAN-only and destination is Internet.{extra}",
                _policy.Generation,
                AppliedFromBlockOverlay: false,
                HasPendingRestart: hasPendingRestart,
                IsLanOnly: true);
        }

        // Strict ProxyOnly compatibility check (no hidden fallback to TUN or Direct)
        if (decision.Action == RouteAction.Proxy
            && transport == TransportMode.ProxyOnly
            && app is { SupportsProxyProtocol: false })
        {
            return new PolicyEvaluationResult(
                RouteAction.Block,
                null,
                transport,
                PriorityLevel.ConflictBlock,
                ruleId,
                "IncompatibleProxyOnlyApp",
                $"App '{query.AppId}' does not support proxy protocol in strict ProxyOnly mode; hidden fallback is forbidden.",
                _policy.Generation,
                AppliedFromBlockOverlay: false,
                HasPendingRestart: hasPendingRestart,
                IsLanOnly: decision.LanOnly);
        }

        // Proxy profile availability & health policy check (NO hidden Direct fallback!)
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
                return new PolicyEvaluationResult(
                    RouteAction.Block,
                    null,
                    transport,
                    PriorityLevel.ConflictBlock,
                    ruleId,
                    "MissingOrDisabledProxyProfile",
                    $"Referenced proxy profile '{resolvedProfileId}' is missing or disabled; hidden Direct fallback is forbidden.",
                    _policy.Generation,
                    AppliedFromBlockOverlay: false,
                    HasPendingRestart: hasPendingRestart,
                    IsLanOnly: decision.LanOnly);
            }

            if (IsUnpinnedSubscriptionProfile(profile))
            {
                return new PolicyEvaluationResult(
                    RouteAction.Block,
                    null,
                    transport,
                    PriorityLevel.ConflictBlock,
                    ruleId,
                    "UnpinnedSubscriptionProfile",
                    $"Referenced subscription proxy profile '{profile.Name}' ('{resolvedProfileId}') is not pinned; route blocked until pinned or reassigned.",
                    _policy.Generation,
                    AppliedFromBlockOverlay: false,
                    HasPendingRestart: hasPendingRestart,
                    IsLanOnly: decision.LanOnly);
            }

            if (!profile.IsHealthy && profile.HealthPolicy == ProxyHealthPolicy.AutoProtect)
            {
                return new PolicyEvaluationResult(
                    RouteAction.Block,
                    profile.ProfileId,
                    transport,
                    PriorityLevel.ConflictBlock,
                    ruleId,
                    "ProxyUnavailableAutoProtect",
                    $"Proxy profile '{profile.Name}' is unhealthy under AutoProtect; route blocked without Direct fallback.",
                    _policy.Generation,
                    AppliedFromBlockOverlay: false,
                    HasPendingRestart: hasPendingRestart,
                    IsLanOnly: decision.LanOnly);
            }
        }

        return new PolicyEvaluationResult(
            decision.Action,
            decision.Action == RouteAction.Proxy ? resolvedProfileId : null,
            transport,
            level,
            ruleId,
            reasonCode,
            $"Matched {level} ({ruleId}) -> {decision.Action}" + (resolvedProfileId != null ? $"({resolvedProfileId})" : string.Empty),
            _policy.Generation,
            AppliedFromBlockOverlay: false,
            HasPendingRestart: hasPendingRestart,
            IsLanOnly: decision.LanOnly);
    }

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

    private (PolicyRule? Rule, PolicyConflict? Conflict) FindWinningRuleBySpecificity(
        RuleScopeKind scopeKind,
        string? scopeId,
        string destination,
        Func<PolicyRule, bool> actionFilter,
        bool includeAny,
        DateTimeOffset now,
        TrafficDirection queryDirection)
    {
        var exact = FindWinningRule(
            scopeKind,
            scopeId,
            destination,
            r => actionFilter(r) && r.MatchKind is DestinationMatchKind.ExactDomain or DestinationMatchKind.ExactIp,
            now,
            queryDirection);
        if (exact.Conflict != null || exact.Rule != null)
        {
            return exact;
        }

        var wildcardOrCidr = FindWinningRule(
            scopeKind,
            scopeId,
            destination,
            r => actionFilter(r) && r.MatchKind is DestinationMatchKind.WildcardDomain or DestinationMatchKind.Cidr,
            now,
            queryDirection);
        if (wildcardOrCidr.Conflict != null || wildcardOrCidr.Rule != null)
        {
            return wildcardOrCidr;
        }

        if (includeAny)
        {
            return FindWinningRule(
                scopeKind,
                scopeId,
                destination,
                r => actionFilter(r) && r.MatchKind == DestinationMatchKind.Any,
                now,
                queryDirection);
        }

        return (null, null);
    }

    private (PolicyRule? Rule, PolicyConflict? Conflict) FindWinningRule(
        RuleScopeKind scopeKind,
        string? scopeId,
        string destination,
        Func<PolicyRule, bool> filter,
        DateTimeOffset now,
        TrafficDirection queryDirection)
    {
        var matches = _policy.Rules
            .Where(r => IsRuleActiveAt(r, now)
                && !ShouldIgnoreRuleInCurrentMode(_policy, r)
                && r.ScopeKind == scopeKind
                && (scopeKind == RuleScopeKind.Global
                    || (scopeKind == RuleScopeKind.Group && string.Equals(r.ScopeId?.Trim(), scopeId?.Trim(), StringComparison.OrdinalIgnoreCase))
                    || (scopeKind == RuleScopeKind.App && AppIdMatches(r.ScopeId, scopeId)))
                && DirectionMatches(r.Direction, queryDirection)
                && filter(r)
                && DestinationMatcher.Matches(r.MatchKind, r.DestinationPattern, destination))
            .ToList();

        if (matches.Count > 1)
        {
            // Explicit Proxy rules (ui-*) win over FireWall Allow/Direct permits at the same level
            // so e.g. a FireWall App Allow + Proxy App * Block does not raise a false same-level conflict.
            var proxyMatches = matches.Where(PolicyRuleClassifier.IsProxyRule).ToList();
            if (proxyMatches.Count > 0 && proxyMatches.Count < matches.Count
                && matches.All(m => PolicyRuleClassifier.IsProxyRule(m)
                    || (PolicyRuleClassifier.IsFirewallScopedRule(m) && m.Decision.Action != RouteAction.Block)))
            {
                matches = proxyMatches;
            }
        }

        if (matches.Count == 0)
        {
            return (null, null);
        }

        if (matches.Count == 1)
        {
            return (matches[0], null);
        }

        // Check if all matching rules agree on the exact same decision
        RouteDecision firstDecision = matches[0].Decision;
        if (matches.All(m => m.Decision == firstDecision))
        {
            PolicyRule preferred = queryDirection != TrafficDirection.Both
                ? matches.FirstOrDefault(m => m.Direction == queryDirection) ?? matches[0]
                : matches[0];
            return (preferred, null);
        }

        // Cross-direction matches with no internal conflict within any single direction:
        // mirror WFP filter weights (Block beats Allow/Direct/Proxy regardless of Both vs exact direction;
        // otherwise exact direction overrides Both).
        bool hasSameDirectionConflict = matches
            .GroupBy(m => m.Direction)
            .Any(g => g.Select(r => r.Decision).Distinct().Count() > 1);
        if (!hasSameDirectionConflict && matches.Select(m => m.Direction).Distinct().Count() > 1)
        {
            var blockMatches = matches.Where(m => m.Decision.Action == RouteAction.Block).ToList();
            if (blockMatches.Count > 0)
            {
                PolicyRule preferredBlock = queryDirection != TrafficDirection.Both
                    ? blockMatches.FirstOrDefault(m => m.Direction == queryDirection) ?? blockMatches[0]
                    : blockMatches[0];
                return (preferredBlock, null);
            }

            if (queryDirection != TrafficDirection.Both)
            {
                var exactMatches = matches.Where(m => m.Direction == queryDirection).ToList();
                if (exactMatches.Count == 1 ||
                    (exactMatches.Count > 1 && exactMatches.All(m => m.Decision == exactMatches[0].Decision)))
                {
                    return (exactMatches[0], null);
                }
            }
        }

        // Check if the user manually selected a winner for this conflict key
        string conflictKey = BuildConflictKey(scopeKind, scopeId, matches.Select(m => m.RuleId));
        if (_policy.ManualConflictWinners != null)
        {
            string? winnerId = null;
            if (!_policy.ManualConflictWinners.TryGetValue(conflictKey, out winnerId)
                && scopeKind == RuleScopeKind.App)
            {
                string ruleScopeKey = BuildConflictKey(scopeKind, matches[0].ScopeId, matches.Select(m => m.RuleId));
                _policy.ManualConflictWinners.TryGetValue(ruleScopeKey, out winnerId);
            }

            if (winnerId != null)
            {
                PolicyRule? winner = matches.FirstOrDefault(m => string.Equals(m.RuleId, winnerId, StringComparison.OrdinalIgnoreCase));
                if (winner != null)
                {
                    return (winner, null);
                }
            }
        }

        var conflict = new PolicyConflict(
            conflictKey,
            scopeKind,
            scopeId,
            destination,
            "AmbiguousSameLevelRules",
            $"Multiple same-level rules ({string.Join(", ", matches.Select(m => m.RuleId))}) assign conflicting routes for '{destination}'.",
            matches.Select(m => m.RuleId).ToArray());
        return (null, conflict);
    }

    private PolicyEvaluationResult BlockConflict(
        TransportMode transport,
        string code,
        string description,
        bool hasPendingRestart,
        string? ruleId = null) =>
        new(
            RouteAction.Block,
            null,
            transport,
            PriorityLevel.ConflictBlock,
            ruleId,
            code,
            description,
            _policy.Generation,
            AppliedFromBlockOverlay: false,
            HasPendingRestart: hasPendingRestart,
            IsLanOnly: false);

    private IReadOnlyList<PolicyGroup> ResolveGroupChain(AppPolicyEntry? app, out bool multipleParents)
    {
        // 15c: Hierarchical PolicyGroup routing and MultiplePoliticalParents conflict blocking are retired;
        // PolicyGroup remains in the model purely for backward-compatible policy deserialization.
        multipleParents = false;
        return Array.Empty<PolicyGroup>();
    }

    private TransportMode ResolveTransport(AppPolicyEntry? app, IReadOnlyList<PolicyGroup> groupChain)
    {
        if (app?.TransportOverride != null)
        {
            return app.TransportOverride.Value;
        }

        foreach (PolicyGroup group in groupChain)
        {
            if (group.TransportOverride != null)
            {
                return group.TransportOverride.Value;
            }
        }

        return _policy.GlobalTransportMode;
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

    private static bool AppIdMatches(string? policyScopeId, string? queryAppId) =>
        AppPathMatcher.Matches(policyScopeId, queryAppId);

    private static string NormalizeScopeIdForKey(RuleScopeKind scopeKind, string? scopeId)
    {
        if (scopeKind == RuleScopeKind.Global || string.IsNullOrWhiteSpace(scopeId))
        {
            return "global";
        }

        string trimmed = scopeId!.Trim();
        if (scopeKind == RuleScopeKind.App)
        {
            return AppPathMatcher.IsRootedPath(trimmed)
                ? AppPathMatcher.NormalizeFullPath(trimmed).ToLowerInvariant()
                : AppPathMatcher.NormalizeLegacyName(trimmed).ToLowerInvariant();
        }

        return trimmed.ToLowerInvariant();
    }

    private static Dictionary<string, T> ToFirstWinsDictionary<T>(IEnumerable<T> items, Func<T, string> keySelector) =>
        items
            .GroupBy(keySelector, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

    private PolicyEvaluationResult? TryMatchGroupBlockOverlay(
        string groupId,
        ConnectionQuery query,
        TransportMode transport,
        bool hasPendingRestart,
        DateTimeOffset now)
    {
        foreach (BlockOverlayEntry overlay in _policy.BlockOverlays)
        {
            if (overlay.ExpiresAtUtc.HasValue && now >= overlay.ExpiresAtUtc.Value) continue;
            if (overlay.ScopeKind == RuleScopeKind.Group
                && string.Equals(overlay.ScopeId, groupId, StringComparison.OrdinalIgnoreCase)
                && DirectionMatches(overlay.Direction, query.Direction)
                && DestinationMatcher.Matches(overlay.MatchKind, overlay.DestinationPattern, query.Destination))
            {
                return new PolicyEvaluationResult(
                    RouteAction.Block,
                    null,
                    transport,
                    PriorityLevel.GroupDestination,
                    overlay.OverlayId,
                    "ImmediateBlockOverlay",
                    $"Blocked immediately by persistent Block overlay '{overlay.OverlayId}'.",
                    _policy.Generation,
                    AppliedFromBlockOverlay: true,
                    HasPendingRestart: hasPendingRestart,
                    IsLanOnly: false);
            }
        }

        return null;
    }

    private static bool ShouldIgnoreRuleInCurrentMode(PolicyDocument policy, PolicyRule rule) =>
        policy.ProtectionMode == FirewallProtectionMode.Disabled
        && PolicyRuleClassifier.IsFirewallScopedRule(rule);

    private static bool ShouldIgnoreOverlayInCurrentMode(PolicyDocument policy, BlockOverlayEntry overlay) =>
        policy.ProtectionMode == FirewallProtectionMode.Disabled
        && PolicyRuleClassifier.IsFirewallOverlay(overlay);

    private PolicyRule? FindActiveFirewallBlockRule(ConnectionQuery query, DateTimeOffset now)
    {
        PolicyRule? appMatch = _policy.Rules.FirstOrDefault(r =>
            IsRuleActiveAt(r, now)
            && PolicyRuleClassifier.IsFirewallBlockRule(r)
            && r.ScopeKind == RuleScopeKind.App
            && AppIdMatches(r.ScopeId, query.AppId)
            && DirectionMatches(r.Direction, query.Direction)
            && DestinationMatcher.Matches(r.MatchKind, r.DestinationPattern, query.Destination));
        if (appMatch != null)
        {
            return appMatch;
        }

        return _policy.Rules.FirstOrDefault(r =>
            IsRuleActiveAt(r, now)
            && PolicyRuleClassifier.IsFirewallBlockRule(r)
            && r.ScopeKind == RuleScopeKind.Global
            && DirectionMatches(r.Direction, query.Direction)
            && DestinationMatcher.Matches(r.MatchKind, r.DestinationPattern, query.Destination));
    }

    private PolicyEvaluationResult? TryMatchFirewallBlockOverlay(
        ConnectionQuery query,
        TransportMode transport,
        bool hasPendingRestart,
        DateTimeOffset now)
    {
        foreach (BlockOverlayEntry overlay in _policy.BlockOverlays)
        {
            if (overlay.ExpiresAtUtc.HasValue && now >= overlay.ExpiresAtUtc.Value) continue;
            if (PolicyRuleClassifier.IsProxyOverlay(overlay)) continue;
            if (overlay.ScopeKind == RuleScopeKind.Group) continue;

            // Global Unspecified (legacy ov-*) overlays remain at Level 4 so Level 2/3 App rules still outrank them.
            if (overlay.ScopeKind == RuleScopeKind.Global && !PolicyRuleClassifier.IsFirewallOverlay(overlay))
            {
                continue;
            }

            if (OverlayMatches(overlay, query, Array.Empty<PolicyGroup>()))
            {
                return new PolicyEvaluationResult(
                    RouteAction.Block,
                    null,
                    transport,
                    PriorityLevel.ConflictBlock,
                    overlay.OverlayId,
                    "ImmediateBlockOverlay",
                    $"Blocked immediately by persistent Block overlay '{overlay.OverlayId}'.",
                    _policy.Generation,
                    AppliedFromBlockOverlay: true,
                    HasPendingRestart: hasPendingRestart,
                    IsLanOnly: false);
            }
        }

        return null;
    }

    private PolicyEvaluationResult? TryMatchProxyBlockOverlay(
        RuleScopeKind scopeKind,
        Func<DestinationMatchKind, bool> matchKindFilter,
        ConnectionQuery query,
        TransportMode transport,
        PriorityLevel winningLevel,
        bool hasPendingRestart,
        DateTimeOffset now)
    {
        foreach (BlockOverlayEntry overlay in _policy.BlockOverlays)
        {
            if (overlay.ExpiresAtUtc.HasValue && now >= overlay.ExpiresAtUtc.Value) continue;
            if (!PolicyRuleClassifier.IsProxyOverlay(overlay)) continue;
            if (overlay.ScopeKind == scopeKind
                && matchKindFilter(overlay.MatchKind)
                && OverlayMatches(overlay, query, Array.Empty<PolicyGroup>()))
            {
                return new PolicyEvaluationResult(
                    RouteAction.Block,
                    null,
                    transport,
                    winningLevel,
                    overlay.OverlayId,
                    "ImmediateBlockOverlay",
                    $"Blocked immediately by persistent Block overlay '{overlay.OverlayId}'.",
                    _policy.Generation,
                    AppliedFromBlockOverlay: true,
                    HasPendingRestart: hasPendingRestart,
                    IsLanOnly: false);
            }
        }

        return null;
    }

    private PolicyEvaluationResult? TryMatchBlockOverlay(
        RuleScopeKind scopeKind,
        ConnectionQuery query,
        IReadOnlyList<PolicyGroup> groupChain,
        TransportMode transport,
        PriorityLevel winningLevel,
        bool hasPendingRestart,
        DateTimeOffset now)
    {
        foreach (BlockOverlayEntry overlay in _policy.BlockOverlays)
        {
            if (overlay.ExpiresAtUtc.HasValue && now >= overlay.ExpiresAtUtc.Value) continue;
            if (ShouldIgnoreOverlayInCurrentMode(_policy, overlay)) continue;
            if (overlay.ScopeKind == scopeKind && OverlayMatches(overlay, query, groupChain))
            {
                return new PolicyEvaluationResult(
                    RouteAction.Block,
                    null,
                    transport,
                    winningLevel,
                    overlay.OverlayId,
                    "ImmediateBlockOverlay",
                    $"Blocked immediately by persistent Block overlay '{overlay.OverlayId}'.",
                    _policy.Generation,
                    AppliedFromBlockOverlay: true,
                    HasPendingRestart: hasPendingRestart,
                    IsLanOnly: false);
            }
        }

        return null;
    }

    private static bool OverlayMatches(BlockOverlayEntry overlay, ConnectionQuery query, IReadOnlyList<PolicyGroup> groupChain)
    {
        bool scopeMatches = overlay.ScopeKind switch
        {
            RuleScopeKind.Global => true,
            RuleScopeKind.App => AppIdMatches(overlay.ScopeId, query.AppId),
            RuleScopeKind.Group => groupChain.Any(g => string.Equals(g.GroupId, overlay.ScopeId, StringComparison.OrdinalIgnoreCase)),
            _ => false
        };

        return scopeMatches
            && DirectionMatches(overlay.Direction, query.Direction)
            && DestinationMatcher.Matches(overlay.MatchKind, overlay.DestinationPattern, query.Destination);
    }

    private static bool DirectionMatches(TrafficDirection ruleDirection, TrafficDirection queryDirection) =>
        ruleDirection == TrafficDirection.Both
        || queryDirection == TrafficDirection.Both
        || ruleDirection == queryDirection;

    private static bool IsRuleActiveAt(PolicyRule rule, DateTimeOffset now) =>
        PolicyRuleSchedule.IsActiveAt(rule, now);

    private void CheckCrossActionGlobalConflict(
        PolicyRule blockRule,
        DateTimeOffset now,
        out PolicyConflict? activeConflict,
        out bool lostToManualWinner)
    {
        activeConflict = null;
        lostToManualWinner = false;

        foreach (PolicyConflict conflict in _conflicts)
        {
            if (conflict.ScopeKind != RuleScopeKind.Global) continue;
            if (!string.Equals(conflict.Code, "DuplicateRuleDifferentDecision", StringComparison.Ordinal)) continue;
            if (!conflict.ConflictingRuleIds.Any(id => string.Equals(id, blockRule.RuleId, StringComparison.OrdinalIgnoreCase))) continue;

            var activeRules = conflict.ConflictingRuleIds
                .Select(id => _rulesById.TryGetValue(id, out PolicyRule? r) ? r : null)
                .Where(r => r != null && IsRuleActiveAt(r, now))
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

    private static List<PolicyConflict> DetectConflicts(PolicyDocument policy, DateTimeOffset now)
    {
        var conflicts = new List<PolicyConflict>();
        var profiles = ToFirstWinsDictionary(policy.Profiles, p => p.ProfileId);

        // 1. Duplicate exact same scope + matchKind + pattern with different decisions and overlapping active schedules/lifetimes
        var groups = policy.Rules
            .Where(r => r.IsEnabled
                && (!r.ExpiresAtUtc.HasValue || now < r.ExpiresAtUtc.Value)
                && r.ScopeKind != RuleScopeKind.Group
                && !ShouldIgnoreRuleInCurrentMode(policy, r))
            .GroupBy(r => (
                r.ScopeKind,
                ScopeId: r.ScopeKind == RuleScopeKind.Global ? string.Empty : NormalizeScopeIdForKey(r.ScopeKind, r.ScopeId),
                r.MatchKind,
                Pattern: r.DestinationPattern.Trim().ToLowerInvariant(),
                r.Direction));

        foreach (var grp in groups)
        {
            var items = grp.ToList();
            if (items.Count <= 1) continue;

            if (items.Any(PolicyRuleClassifier.IsProxyRule)
                && items.All(r => PolicyRuleClassifier.IsProxyRule(r)
                    || (PolicyRuleClassifier.IsFirewallScopedRule(r) && r.Decision.Action != RouteAction.Block)))
            {
                items = items.Where(PolicyRuleClassifier.IsProxyRule).ToList();
                if (items.Count <= 1) continue;
            }

            foreach (List<PolicyRule> cluster in FindOverlappingConflictClusters(items, now))
            {
                string key = BuildConflictKey(grp.Key.ScopeKind, grp.Key.ScopeId, cluster.Select(i => i.RuleId));
                string? winner = null;
                policy.ManualConflictWinners?.TryGetValue(key, out winner);

                conflicts.Add(new PolicyConflict(
                    key,
                    grp.Key.ScopeKind,
                    string.IsNullOrEmpty(grp.Key.ScopeId) ? null : grp.Key.ScopeId,
                    grp.Key.Pattern,
                    "DuplicateRuleDifferentDecision",
                    $"Rules ({string.Join(", ", cluster.Select(i => i.RuleId))}) conflict on '{grp.Key.Pattern}'.",
                    cluster.Select(i => i.RuleId).ToArray(),
                    winner));
            }
        }

        // 2. Missing or disabled profile references (Rules, App.DefaultRoute)
        string? defaultProfileId = ResolveDefaultProxyProfileId(policy);
        foreach (PolicyRule rule in policy.Rules.Where(r =>
            r.IsEnabled
            && r.ScopeKind != RuleScopeKind.Group
            && !ShouldIgnoreRuleInCurrentMode(policy, r)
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

        foreach (AppPolicyEntry app in policy.Apps.Where(a => a.DefaultRoute is { Action: RouteAction.Proxy, LanOnly: false }))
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

    private static List<List<PolicyRule>> FindOverlappingConflictClusters(List<PolicyRule> items, DateTimeOffset now)
    {
        int n = items.Count;
        var visited = new bool[n];
        var clusters = new List<List<PolicyRule>>();

        for (int start = 0; start < n; start++)
        {
            if (visited[start]) continue;

            var component = new List<PolicyRule>();
            var queue = new Queue<int>();
            visited[start] = true;
            queue.Enqueue(start);

            while (queue.Count > 0)
            {
                int i = queue.Dequeue();
                component.Add(items[i]);

                for (int j = 0; j < n; j++)
                {
                    if (visited[j]) continue;
                    if (items[i].Decision != items[j].Decision
                        && PolicyRuleSchedule.RulesOverlap(items[i], items[j], now))
                    {
                        visited[j] = true;
                        queue.Enqueue(j);
                    }
                }
            }

            if (component.Count > 1)
            {
                clusters.Add(component);
            }
        }

        return clusters;
    }

    public static string BuildConflictKey(RuleScopeKind scopeKind, string? scopeId, IEnumerable<string> ruleIds)
    {
        string sortedIds = string.Join("+", ruleIds.OrderBy(id => id, StringComparer.OrdinalIgnoreCase));
        string normScope = NormalizeScopeIdForKey(scopeKind, scopeId);
        return $"{scopeKind}:{normScope}:{sortedIds}";
    }

    /// <summary>
    /// Transitions any rule/group/app/global-default referencing removed or unpinned profile IDs
    /// (and any implicit <see cref="RouteAction.Proxy"/> route when the default proxy profile is removed)
    /// into <see cref="RouteAction.Block"/> (ConflictBlock semantics), clearing stale
    /// <see cref="PolicyDocument.DefaultProxyProfileId"/> when affected.
    /// </summary>
    public static PolicyDocument TransitionReferencingRulesToConflictBlock(
        PolicyDocument draft,
        IEnumerable<string> removedOrUnpinnedProfileIds,
        out int affectedCount,
        bool includeImplicitDefault = false)
    {
        var ids = new HashSet<string>(
            removedOrUnpinnedProfileIds.Where(id => !string.IsNullOrWhiteSpace(id)),
            StringComparer.OrdinalIgnoreCase);

        bool defaultProxyAffected = includeImplicitDefault
            || (!string.IsNullOrWhiteSpace(draft.DefaultProxyProfileId) && ids.Contains(draft.DefaultProxyProfileId));

        affectedCount = 0;
        if (ids.Count == 0 && !defaultProxyAffected)
        {
            return draft;
        }

        int count = 0;
        RouteDecision? TryBlockDecision(RouteDecision? decision)
        {
            bool isAffected = decision?.Action == RouteAction.Proxy
                && ((decision.ProfileId != null && ids.Contains(decision.ProfileId))
                    || (string.IsNullOrWhiteSpace(decision.ProfileId) && defaultProxyAffected));
            if (!isAffected) return null;
            count++;
            return new RouteDecision(RouteAction.Block, null, decision!.LanOnly);
        }

        var updatedGroups = (draft.Groups ?? Array.Empty<PolicyGroup>())
            .Select(g => TryBlockDecision(g.DefaultRoute) is RouteDecision blocked ? g with { DefaultRoute = blocked } : g)
            .ToArray();

        var updatedApps = (draft.Apps ?? Array.Empty<AppPolicyEntry>())
            .Select(a => TryBlockDecision(a.DefaultRoute) is RouteDecision blocked ? a with { DefaultRoute = blocked } : a)
            .ToArray();

        var updatedRules = (draft.Rules ?? Array.Empty<PolicyRule>())
            .Select(r => r.IsEnabled && TryBlockDecision(r.Decision) is RouteDecision blocked ? r with { Decision = blocked } : r)
            .ToArray();

        RouteDecision nextGlobalDefault = TryBlockDecision(draft.GlobalDefaultRoute) ?? draft.GlobalDefaultRoute!;
        string? nextDefaultProxyId = defaultProxyAffected ? null : draft.DefaultProxyProfileId;

        affectedCount = count;
        if (affectedCount == 0 && !defaultProxyAffected)
        {
            return draft;
        }

        return draft with
        {
            Groups = updatedGroups,
            Apps = updatedApps,
            Rules = updatedRules,
            DefaultProxyProfileId = nextDefaultProxyId,
            GlobalDefaultRoute = draft.GlobalDefaultRoute == null ? null : nextGlobalDefault
        };
    }
}
