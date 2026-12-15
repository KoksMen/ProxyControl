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

/// <summary>
/// Two-checkpoint policy orchestrator: evaluates КПП 1 (<see cref="FirewallEvaluator"/>) first,
/// and only when КПП 1 returns <see cref="FirewallCheckpointDecision.Allow"/> (or ProtectionMode is Disabled)
/// runs КПП 2 (<see cref="ProxyEvaluator"/>).
/// </summary>
public sealed class PolicyEvaluator
{
    private readonly PolicyDocument _policy;
    private readonly TimeProvider _timeProvider;
    private readonly FirewallEvaluator _firewallEvaluator;
    private readonly ProxyEvaluator _proxyEvaluator;
    private readonly IReadOnlyList<PolicyConflict> _conflicts;

    public PolicyEvaluator(PolicyDocument policy, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(policy);
        _policy = PolicyDocumentSchemaMigrator.Normalize(policy);
        _timeProvider = timeProvider ?? TimeProvider.System;
        _firewallEvaluator = new FirewallEvaluator(_policy, _timeProvider);
        _proxyEvaluator = new ProxyEvaluator(_policy, _timeProvider);
        _conflicts = _firewallEvaluator.Conflicts
            .Concat(_proxyEvaluator.Conflicts)
            .ToList();
    }

    public PolicyValidationResult Validate() => new(_conflicts, _conflicts.Count > 0);

    public TransportMode ResolveEffectiveTransport(string? appId) =>
        _proxyEvaluator.ResolveEffectiveTransport(appId);

    public TransportMode ResolveEffectiveTransport(AppPolicyEntry app) =>
        _proxyEvaluator.ResolveEffectiveTransport(app);

    public bool AppSupportsProxyProtocol(string? appId) =>
        _proxyEvaluator.AppSupportsProxyProtocol(appId);

    public bool IsProxyDecisionValid(RouteDecision decision) =>
        _proxyEvaluator.IsProxyDecisionValid(decision);

    public PolicyEvaluationResult Evaluate(ConnectionQuery query, bool hasPendingRestart = false, DateTimeOffset? now = null)
    {
        ArgumentNullException.ThrowIfNull(query);
        DateTimeOffset effectiveNow = now ?? _timeProvider.GetLocalNow();
        TransportMode transport = _proxyEvaluator.ResolveEffectiveTransport(query.AppId);

        // КПП 1: FireWall gate
        FirewallEvaluationResult checkpoint1 = _firewallEvaluator.Evaluate(query, effectiveNow);
        if (!checkpoint1.IsAllowed)
        {
            return new PolicyEvaluationResult(
                RouteAction.Block,
                ProfileId: null,
                transport,
                checkpoint1.WinningLevel,
                checkpoint1.WinningRuleId,
                checkpoint1.ReasonCode,
                checkpoint1.Explanation,
                _policy.Generation,
                checkpoint1.AppliedFromBlockOverlay,
                HasPendingRestart: hasPendingRestart,
                checkpoint1.IsLanOnly,
                Checkpoint1: checkpoint1,
                Checkpoint2: null);
        }

        // КПП 2: Proxy routing gate (runs only after КПП 1 Allow)
        ProxyEvaluationResult checkpoint2 = _proxyEvaluator.Evaluate(
            query,
            forceLanOnly: checkpoint1.IsLanOnly,
            effectiveNow);

        return new PolicyEvaluationResult(
            checkpoint2.Action,
            checkpoint2.ProfileId,
            transport,
            checkpoint2.WinningLevel,
            checkpoint2.WinningRuleId,
            checkpoint2.ReasonCode,
            checkpoint2.Explanation,
            _policy.Generation,
            checkpoint2.AppliedFromBlockOverlay,
            HasPendingRestart: hasPendingRestart,
            checkpoint2.IsLanOnly,
            Checkpoint1: checkpoint1,
            Checkpoint2: checkpoint2);
    }

    public static IReadOnlySet<string> GetManualConflictLoserRuleIds(PolicyDocument policy, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(policy);
        PolicyDocument normalized = PolicyDocumentSchemaMigrator.Normalize(policy);

        IReadOnlyList<PolicyRule> fwRules = (normalized.FirewallRules ?? Array.Empty<PolicyRule>())
            .Select(PolicyDocumentSchemaMigrator.NormalizeFirewallRule)
            .ToArray();
        IReadOnlyList<PolicyRule> proxyRules = normalized.ProxyRules ?? Array.Empty<PolicyRule>();

        HashSet<string> losers = RuleEvaluationHelpers.CollectManualConflictLosers(
            fwRules,
            normalized.ManualConflictWinners,
            FirewallEvaluator.DetectConflicts(normalized, now),
            now,
            FirewallEvaluator.AreFirewallDecisionsEqual);

        foreach (string proxyLoser in RuleEvaluationHelpers.CollectManualConflictLosers(
            proxyRules,
            normalized.ManualConflictWinners,
            ProxyEvaluator.DetectConflicts(normalized, now),
            now))
        {
            losers.Add(proxyLoser);
        }

        return losers;
    }

    public static List<PolicyConflict> DetectConflicts(PolicyDocument policy, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(policy);
        PolicyDocument normalized = PolicyDocumentSchemaMigrator.Normalize(policy);
        var combined = new List<PolicyConflict>();
        combined.AddRange(FirewallEvaluator.DetectConflicts(normalized, now));
        combined.AddRange(ProxyEvaluator.DetectConflicts(normalized, now));
        return combined;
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

        PolicyDocument normActive = PolicyDocumentSchemaMigrator.Normalize(active);
        PolicyDocument normProposed = PolicyDocumentSchemaMigrator.Normalize(proposed);

        DateTimeOffset effectiveNow = now ?? DateTimeOffset.Now;
        var immediateBlocks = new List<BlockOverlayEntry>();
        var pendingReasons = new List<string>();

        if (normActive.ProtectionMode != normProposed.ProtectionMode)
        {
            pendingReasons.Add($"ProtectionMode changed: {normActive.ProtectionMode} -> {normProposed.ProtectionMode}");
        }

        if (normActive.GlobalTransportMode != normProposed.GlobalTransportMode)
        {
            pendingReasons.Add($"GlobalTransportMode changed: {normActive.GlobalTransportMode} -> {normProposed.GlobalTransportMode}");
        }

        if (normActive.GlobalDefaultRoute != normProposed.GlobalDefaultRoute)
        {
            pendingReasons.Add("GlobalDefaultRoute changed (requires tunnel restart).");
        }

        if (normActive.ListMode != normProposed.ListMode)
        {
            pendingReasons.Add($"ListMode changed: {normActive.ListMode} -> {normProposed.ListMode}");
        }

        if (!string.Equals(normActive.DefaultProxyProfileId, normProposed.DefaultProxyProfileId, StringComparison.OrdinalIgnoreCase))
        {
            pendingReasons.Add("DefaultProxyProfileId changed (requires tunnel restart).");
        }

        if (normActive.LocalProxyPort != normProposed.LocalProxyPort)
        {
            pendingReasons.Add($"LocalProxyPort changed: {normActive.LocalProxyPort} -> {normProposed.LocalProxyPort}");
        }

        if (normActive.ActiveCore != normProposed.ActiveCore)
        {
            pendingReasons.Add($"ActiveCore changed: {normActive.ActiveCore} -> {normProposed.ActiveCore}");
        }

        if (normActive.DisableIpv6Dns != normProposed.DisableIpv6Dns
            || !string.Equals(normActive.BootstrapDnsServer, normProposed.BootstrapDnsServer, StringComparison.OrdinalIgnoreCase)
            || normActive.EnableDoh != normProposed.EnableDoh
            || !string.Equals(normActive.DohEndpoint, normProposed.DohEndpoint, StringComparison.OrdinalIgnoreCase)
            || normActive.EnableLocalDnsProxy != normProposed.EnableLocalDnsProxy
            || normActive.LocalDnsPort != normProposed.LocalDnsPort)
        {
            pendingReasons.Add("DNS / IPv6 configuration changed (requires tunnel restart).");
        }

        if (!SystemExceptionsEqual(normActive.EnabledSystemExceptions, normProposed.EnabledSystemExceptions))
        {
            pendingReasons.Add("EnabledSystemExceptions changed (requires tunnel restart).");
        }

        if (!ConflictWinnersEqual(normActive.ManualConflictWinners, normProposed.ManualConflictWinners))
        {
            pendingReasons.Add("Manual conflict resolutions changed (requires tunnel restart).");
        }

        IReadOnlyList<PolicyRule> activeRules = PolicyDocumentSchemaMigrator.CombineRulesForCompatibility(
            (normActive.FirewallRules ?? Array.Empty<PolicyRule>()).Select(PolicyDocumentSchemaMigrator.NormalizeFirewallRule).ToArray(),
            normActive.ProxyRules ?? Array.Empty<PolicyRule>());
        IReadOnlyList<PolicyRule> proposedRules = PolicyDocumentSchemaMigrator.CombineRulesForCompatibility(
            (normProposed.FirewallRules ?? Array.Empty<PolicyRule>()).Select(PolicyDocumentSchemaMigrator.NormalizeFirewallRule).ToArray(),
            normProposed.ProxyRules ?? Array.Empty<PolicyRule>());

        Dictionary<string, PolicyRule> activeRulesById = RuleEvaluationHelpers.ToFirstWinsDictionary(activeRules, r => r.RuleId);
        Dictionary<string, PolicyRule> proposedRulesById = RuleEvaluationHelpers.ToFirstWinsDictionary(proposedRules, r => r.RuleId);

        foreach (PolicyRule rule in proposedRules)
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

        foreach (PolicyRule oldRule in activeRules.Where(r => r.IsEnabled))
        {
            if (!proposedRulesById.ContainsKey(oldRule.RuleId))
            {
                pendingReasons.Add($"Rule '{oldRule.RuleId}' deleted (requires tunnel restart).");
            }
        }

        if (!UnorderedEqual(normActive.Profiles, normProposed.Profiles, p => p.ProfileId))
        {
            pendingReasons.Add("Proxy profiles changed (requires tunnel restart).");
        }

        Dictionary<string, AppPolicyEntry> activeAppsById = RuleEvaluationHelpers.ToFirstWinsDictionary(normActive.Apps, a => a.AppId);
        Dictionary<string, AppPolicyEntry> proposedAppsById = RuleEvaluationHelpers.ToFirstWinsDictionary(normProposed.Apps, a => a.AppId);

        foreach (AppPolicyEntry app in normActive.Apps)
        {
            if (!proposedAppsById.TryGetValue(app.AppId, out AppPolicyEntry? newApp) || !AppEntriesEqual(app, newApp))
            {
                pendingReasons.Add($"App policy '{app.AppId}' changed (requires tunnel restart).");
            }
        }

        foreach (AppPolicyEntry newApp in normProposed.Apps)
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

    public static string BuildConflictKey(RuleScopeKind scopeKind, string? scopeId, IEnumerable<string> ruleIds) =>
        RuleEvaluationHelpers.BuildConflictKey(scopeKind, scopeId, ruleIds);

    /// <summary>
    /// Transitions any proxy rule/group/app/global-default referencing removed or unpinned profile IDs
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
        var countedRuleIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        RouteDecision? TryBlockDecision(RouteDecision? decision, string? ruleIdForDedupe = null)
        {
            bool isAffected = decision?.Action == RouteAction.Proxy
                && ((decision.ProfileId != null && ids.Contains(decision.ProfileId))
                    || (string.IsNullOrWhiteSpace(decision.ProfileId) && defaultProxyAffected));
            if (!isAffected) return null;
            if (ruleIdForDedupe == null || countedRuleIds.Add(ruleIdForDedupe))
            {
                count++;
            }
            return new RouteDecision(RouteAction.Block, null, decision!.LanOnly);
        }

        var updatedGroups = (draft.Groups ?? Array.Empty<PolicyGroup>())
            .Select(g => TryBlockDecision(g.DefaultRoute) is RouteDecision blocked ? g with { DefaultRoute = blocked } : g)
            .ToArray();

        var updatedApps = (draft.Apps ?? Array.Empty<AppPolicyEntry>())
            .Select(a => TryBlockDecision(a.DefaultRoute) is RouteDecision blocked ? a with { DefaultRoute = blocked } : a)
            .ToArray();

        var updatedProxyRules = (draft.ProxyRules ?? Array.Empty<PolicyRule>())
            .Select(r => r.IsEnabled && TryBlockDecision(r.Decision, r.RuleId) is RouteDecision blocked ? r with { Decision = blocked } : r)
            .ToArray();

        var updatedRules = (draft.Rules ?? Array.Empty<PolicyRule>())
            .Select(r => r.IsEnabled && !PolicyRuleClassifier.IsFirewallScopedRule(r) && TryBlockDecision(r.Decision, r.RuleId) is RouteDecision blocked ? r with { Decision = blocked } : r)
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
            ProxyRules = draft.ProxyRules == null ? null : updatedProxyRules,
            DefaultProxyProfileId = nextDefaultProxyId,
            GlobalDefaultRoute = draft.GlobalDefaultRoute == null ? null : nextGlobalDefault
        };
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
}
