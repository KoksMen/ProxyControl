using ProxyControl.Contracts;
using ProxyControl.Domain;

namespace ProxyControl.Policy;

/// <summary>
/// Shared rule-matching, conflict-detection, and normalization helpers used by
/// <see cref="FirewallEvaluator"/>, <see cref="ProxyEvaluator"/>, and <see cref="PolicyEvaluator"/>.
/// </summary>
internal static class RuleEvaluationHelpers
{
    public static Dictionary<string, T> ToFirstWinsDictionary<T>(IEnumerable<T> items, Func<T, string> keySelector) =>
        items
            .GroupBy(keySelector, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

    public static bool AppIdMatches(string? policyScopeId, string? queryAppId) =>
        AppPathMatcher.Matches(policyScopeId, queryAppId);

    public static bool DirectionMatches(TrafficDirection ruleDirection, TrafficDirection queryDirection) =>
        ruleDirection == TrafficDirection.Both
        || queryDirection == TrafficDirection.Both
        || ruleDirection == queryDirection;

    public static bool IsRuleActiveAt(PolicyRule rule, DateTimeOffset now) =>
        PolicyRuleSchedule.IsActiveAt(rule, now);

    public static string NormalizeScopeIdForKey(RuleScopeKind scopeKind, string? scopeId)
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

    public static string BuildConflictKey(RuleScopeKind scopeKind, string? scopeId, IEnumerable<string> ruleIds)
    {
        string sortedIds = string.Join("+", ruleIds.OrderBy(id => id, StringComparer.OrdinalIgnoreCase));
        string normScope = NormalizeScopeIdForKey(scopeKind, scopeId);
        return $"{scopeKind}:{normScope}:{sortedIds}";
    }

    public static string? LookupManualWinner(
        IReadOnlyDictionary<string, string>? winners,
        RuleScopeKind scopeKind,
        string? normalizedScopeId,
        string? rawScopeId,
        IEnumerable<string> ruleIds)
    {
        if (winners == null || winners.Count == 0)
        {
            return null;
        }

        var idList = ruleIds as IReadOnlyCollection<string> ?? ruleIds.ToList();
        string key = BuildConflictKey(scopeKind, normalizedScopeId, idList);
        if (winners.TryGetValue(key, out string? winner))
        {
            return winner;
        }

        if (scopeKind == RuleScopeKind.App)
        {
            string rawKey = BuildConflictKey(scopeKind, rawScopeId, idList);
            if (winners.TryGetValue(rawKey, out winner))
            {
                return winner;
            }
        }

        return null;
    }

    public static bool OverlayMatches(BlockOverlayEntry overlay, ConnectionQuery query)
    {
        bool scopeMatches = overlay.ScopeKind switch
        {
            RuleScopeKind.Global => true,
            RuleScopeKind.App => AppIdMatches(overlay.ScopeId, query.AppId),
            _ => false
        };

        return scopeMatches
            && DirectionMatches(overlay.Direction, query.Direction)
            && DestinationMatcher.Matches(overlay.MatchKind, overlay.DestinationPattern, query.Destination);
    }

    public static List<List<PolicyRule>> FindOverlappingConflictClusters(
        List<PolicyRule> items,
        DateTimeOffset now,
        Func<PolicyRule, PolicyRule, bool>? areDecisionsEqual = null)
    {
        areDecisionsEqual ??= (a, b) => a.Decision == b.Decision;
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
                    if (!areDecisionsEqual(items[i], items[j])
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

    public static (PolicyRule? Rule, PolicyConflict? Conflict) FindWinningRule(
        IEnumerable<PolicyRule> sourceRules,
        IReadOnlyDictionary<string, string>? manualConflictWinners,
        RuleScopeKind scopeKind,
        string? scopeId,
        string destination,
        Func<PolicyRule, bool> filter,
        DateTimeOffset now,
        TrafficDirection queryDirection,
        Func<PolicyRule, PolicyRule, bool>? areDecisionsEqual = null)
    {
        areDecisionsEqual ??= (a, b) => a.Decision == b.Decision;

        var matches = sourceRules
            .Where(r => IsRuleActiveAt(r, now)
                && r.ScopeKind == scopeKind
                && (scopeKind == RuleScopeKind.Global
                    || (scopeKind == RuleScopeKind.Group && string.Equals(r.ScopeId?.Trim(), scopeId?.Trim(), StringComparison.OrdinalIgnoreCase))
                    || (scopeKind == RuleScopeKind.App && AppIdMatches(r.ScopeId, scopeId)))
                && DirectionMatches(r.Direction, queryDirection)
                && filter(r)
                && DestinationMatcher.Matches(r.MatchKind, r.DestinationPattern, destination))
            .ToList();

        if (matches.Count == 0)
        {
            return (null, null);
        }

        if (matches.Count == 1)
        {
            return (matches[0], null);
        }

        PolicyRule firstMatch = matches[0];
        if (matches.All(m => areDecisionsEqual(m, firstMatch)))
        {
            PolicyRule preferred = queryDirection != TrafficDirection.Both
                ? matches.FirstOrDefault(m => m.Direction == queryDirection) ?? firstMatch
                : firstMatch;
            return (preferred, null);
        }

        string conflictKey = BuildConflictKey(scopeKind, scopeId, matches.Select(m => m.RuleId));
        string? winnerId = LookupManualWinner(
            manualConflictWinners,
            scopeKind,
            scopeId,
            firstMatch.ScopeId,
            matches.Select(m => m.RuleId));
        if (winnerId != null)
        {
            PolicyRule? winner = matches.FirstOrDefault(m => string.Equals(m.RuleId, winnerId, StringComparison.OrdinalIgnoreCase));
            if (winner != null)
            {
                return (winner, null);
            }
        }

        // Cross-direction matches with no internal conflict within any single direction:
        // mirror WFP filter weights (Block beats Allow/Direct/Proxy regardless of Both vs exact direction;
        // otherwise exact direction overrides Both).
        bool hasSameDirectionConflict = matches
            .GroupBy(m => m.Direction)
            .Any(g =>
            {
                PolicyRule? gFirst = g.FirstOrDefault();
                return gFirst != null && g.Any(r => !areDecisionsEqual(r, gFirst));
            });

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
                if (exactMatches.Count == 1
                    || (exactMatches.Count > 1 && exactMatches.All(m => areDecisionsEqual(m, exactMatches[0]))))
                {
                    return (exactMatches[0], null);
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

    public static (PolicyRule? Rule, PolicyConflict? Conflict) FindWinningRuleBySpecificity(
        IEnumerable<PolicyRule> sourceRules,
        IReadOnlyDictionary<string, string>? manualConflictWinners,
        RuleScopeKind scopeKind,
        string? scopeId,
        string destination,
        Func<PolicyRule, bool> actionFilter,
        bool includeAny,
        DateTimeOffset now,
        TrafficDirection queryDirection,
        Func<PolicyRule, PolicyRule, bool>? areDecisionsEqual = null)
    {
        var ruleList = sourceRules as IReadOnlyCollection<PolicyRule> ?? sourceRules.ToList();

        var exact = FindWinningRule(
            ruleList,
            manualConflictWinners,
            scopeKind,
            scopeId,
            destination,
            r => actionFilter(r) && r.MatchKind is DestinationMatchKind.ExactDomain or DestinationMatchKind.ExactIp,
            now,
            queryDirection,
            areDecisionsEqual);
        if (exact.Conflict != null || exact.Rule != null)
        {
            return exact;
        }

        var wildcardOrCidr = FindWinningRule(
            ruleList,
            manualConflictWinners,
            scopeKind,
            scopeId,
            destination,
            r => actionFilter(r) && r.MatchKind is DestinationMatchKind.WildcardDomain or DestinationMatchKind.Cidr,
            now,
            queryDirection,
            areDecisionsEqual);
        if (wildcardOrCidr.Conflict != null || wildcardOrCidr.Rule != null)
        {
            return wildcardOrCidr;
        }

        if (includeAny)
        {
            return FindWinningRule(
                ruleList,
                manualConflictWinners,
                scopeKind,
                scopeId,
                destination,
                r => actionFilter(r) && r.MatchKind == DestinationMatchKind.Any,
                now,
                queryDirection,
                areDecisionsEqual);
        }

        return (null, null);
    }

    public static bool IsRuleExpiredAt(PolicyRule rule, DateTimeOffset now, DateTimeOffset? currentBootTimeUtc = null)
    {
        if (rule.ExpirationMode == RuleExpirationMode.UntilSystemReboot)
        {
            DateTimeOffset bootTimeUtc = currentBootTimeUtc
                ?? (DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64));
            return !rule.ExpiresAtUtc.HasValue || rule.ExpiresAtUtc.Value < bootTimeUtc.AddSeconds(-30);
        }

        return rule.ExpiresAtUtc.HasValue && now >= rule.ExpiresAtUtc.Value;
    }

    public static bool IsActiveGlobalOrAppRuleCandidate(PolicyRule r, DateTimeOffset now) =>
        r.IsEnabled
        && !IsRuleExpiredAt(r, now)
        && r.ScopeKind != RuleScopeKind.Group;

    public static bool IsLanOnlyBlockedForZone(bool isLanOnly, NetworkZone zone) =>
        isLanOnly && zone is NetworkZone.Internet or NetworkZone.Any;

    public static string BuildLanOnlyBlockedExplanation(string context, bool viaLocalProxyEndpoint) =>
        viaLocalProxyEndpoint
            ? $"Blocked {context} because effective policy is LAN-only and destination is Internet. Loopback proxy endpoint does not bypass LAN-only restriction."
            : $"Blocked {context} because effective policy is LAN-only and destination is Internet.";

    public static HashSet<string> CollectManualConflictLosers(
        IReadOnlyList<PolicyRule> rules,
        IReadOnlyDictionary<string, string>? manualConflictWinners,
        IReadOnlyList<PolicyConflict> conflicts,
        DateTimeOffset now,
        Func<PolicyRule, PolicyRule, bool>? areDecisionsEqual = null)
    {
        var losers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (PolicyConflict conflict in conflicts)
        {
            if (!string.Equals(conflict.Code, "DuplicateRuleDifferentDecision", StringComparison.Ordinal)
                || string.IsNullOrWhiteSpace(conflict.ManualWinnerRuleId))
            {
                continue;
            }

            foreach (string id in conflict.ConflictingRuleIds)
            {
                if (!string.Equals(id, conflict.ManualWinnerRuleId, StringComparison.OrdinalIgnoreCase))
                {
                    losers.Add(id);
                }
            }
        }

        if (manualConflictWinners is { Count: > 0 })
        {
            var crossDirGroups = rules
                .Where(r => IsActiveGlobalOrAppRuleCandidate(r, now))
                .GroupBy(r => (
                    r.ScopeKind,
                    ScopeId: r.ScopeKind == RuleScopeKind.Global ? string.Empty : NormalizeScopeIdForKey(r.ScopeKind, r.ScopeId),
                    r.MatchKind,
                    Pattern: r.DestinationPattern.Trim().ToLowerInvariant()));

            foreach (var grp in crossDirGroups)
            {
                var items = grp.ToList();
                if (items.Count <= 1) continue;

                foreach (List<PolicyRule> cluster in FindOverlappingConflictClusters(items, now, areDecisionsEqual))
                {
                    if (!cluster.Any(a => cluster.Any(b =>
                        a.Direction != b.Direction
                        && (a.Direction == TrafficDirection.Both || b.Direction == TrafficDirection.Both))))
                    {
                        continue;
                    }

                    string? winner = LookupManualWinner(
                        manualConflictWinners,
                        grp.Key.ScopeKind,
                        grp.Key.ScopeId,
                        cluster[0].ScopeId,
                        cluster.Select(i => i.RuleId));

                    if (!string.IsNullOrWhiteSpace(winner)
                        && cluster.Any(i => string.Equals(i.RuleId, winner, StringComparison.OrdinalIgnoreCase)))
                    {
                        foreach (PolicyRule item in cluster)
                        {
                            if (!string.Equals(item.RuleId, winner, StringComparison.OrdinalIgnoreCase))
                            {
                                losers.Add(item.RuleId);
                            }
                        }
                    }
                }
            }
        }

        return losers;
    }

    public static List<PolicyConflict> DetectDuplicateRuleConflicts(
        IReadOnlyList<PolicyRule> rules,
        IReadOnlyDictionary<string, string>? manualConflictWinners,
        DateTimeOffset now,
        Func<PolicyRule, PolicyRule, bool>? areDecisionsEqual = null)
    {
        var conflicts = new List<PolicyConflict>();
        var groups = rules
            .Where(r => IsActiveGlobalOrAppRuleCandidate(r, now))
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

            foreach (List<PolicyRule> cluster in FindOverlappingConflictClusters(items, now, areDecisionsEqual))
            {
                string key = BuildConflictKey(grp.Key.ScopeKind, grp.Key.ScopeId, cluster.Select(i => i.RuleId));
                string? winner = null;
                manualConflictWinners?.TryGetValue(key, out winner);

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

        // Also detect conflicts where a bare process name rule (e.g. "browser.exe") overlaps a rooted path rule
        // (e.g. "C:\...\browser.exe") for the same executable filename, destination, and overlapping direction.
        var bareVsRootedAppGroups = rules
            .Where(r => r.ScopeKind == RuleScopeKind.App
                && !string.IsNullOrWhiteSpace(r.ScopeId)
                && IsActiveGlobalOrAppRuleCandidate(r, now))
            .GroupBy(r => (
                FileName: Path.GetFileName(AppPathMatcher.NormalizeLegacyName(r.ScopeId!)).ToLowerInvariant(),
                r.MatchKind,
                Pattern: r.DestinationPattern.Trim().ToLowerInvariant(),
                r.Direction));

        var emittedClusterSignatures = new HashSet<string>(
            conflicts.Select(c => string.Join("|", c.ConflictingRuleIds.OrderBy(id => id, StringComparer.OrdinalIgnoreCase))),
            StringComparer.OrdinalIgnoreCase);

        foreach (var grp in bareVsRootedAppGroups)
        {
            var items = grp.ToList();
            bool hasBare = items.Any(i => !AppPathMatcher.IsRootedPath(i.ScopeId));
            bool hasRooted = items.Any(i => AppPathMatcher.IsRootedPath(i.ScopeId));
            if (!hasBare || !hasRooted) continue;

            foreach (PolicyRule bareRule in items.Where(i => !AppPathMatcher.IsRootedPath(i.ScopeId)))
            {
                foreach (PolicyRule rootedRule in items.Where(i => AppPathMatcher.IsRootedPath(i.ScopeId)))
                {
                    var pair = new List<PolicyRule> { bareRule, rootedRule };
                    foreach (List<PolicyRule> cluster in FindOverlappingConflictClusters(pair, now, areDecisionsEqual))
                    {
                        string signature = string.Join("|", cluster.Select(i => i.RuleId).OrderBy(id => id, StringComparer.OrdinalIgnoreCase));
                        if (!emittedClusterSignatures.Add(signature)) continue;

                        string scopeKey = NormalizeScopeIdForKey(RuleScopeKind.App, rootedRule.ScopeId);
                        string key = BuildConflictKey(RuleScopeKind.App, scopeKey, cluster.Select(i => i.RuleId));
                        string? winner = null;
                        manualConflictWinners?.TryGetValue(key, out winner);

                        conflicts.Add(new PolicyConflict(
                            key,
                            RuleScopeKind.App,
                            rootedRule.ScopeId,
                            grp.Key.Pattern,
                            "DuplicateRuleDifferentDecision",
                            $"Rules ({string.Join(", ", cluster.Select(i => i.RuleId))}) conflict across bare and full path on '{grp.Key.Pattern}'.",
                            cluster.Select(i => i.RuleId).ToArray(),
                            winner));
                    }
                }
            }
        }

        return conflicts;
    }
}
