using ProxyControl.Contracts;
using ProxyControl.Domain;

namespace ProxyControl.Policy;

/// <summary>
/// Checkpoint 1 (КПП 1) evaluator: decides binary FireWall access (Allow / Block, with LanOnly)
/// solely from ProtectionMode, FirewallRules, FireWall BlockOverlays, essential rules,
/// and EnabledSystemExceptions. Completely ignores ProxyRules, proxy profiles, ListMode, and Apps.
/// </summary>
public sealed class FirewallEvaluator
{
    public delegate FirewallRuleHashStatus FirewallHashVerifier(string? filePath, string? expectedHash, out string? actualHash);

    private readonly PolicyDocument _policy;
    private readonly IReadOnlyList<PolicyRule> _firewallRules;
    private readonly TimeProvider _timeProvider;
    private readonly FirewallHashVerifier _hashVerifier;
    private readonly IReadOnlyList<PolicyConflict> _conflicts;

    public FirewallEvaluator(PolicyDocument policy, TimeProvider? timeProvider = null, FirewallHashVerifier? hashVerifier = null)
    {
        ArgumentNullException.ThrowIfNull(policy);
        _policy = PolicyDocumentSchemaMigrator.Normalize(policy);
        _timeProvider = timeProvider ?? TimeProvider.System;
        _hashVerifier = hashVerifier ?? ExecutableHashHelper.VerifyFileHash;
        _firewallRules = (_policy.FirewallRules ?? Array.Empty<PolicyRule>())
            .Select(PolicyDocumentSchemaMigrator.NormalizeFirewallRule)
            .ToArray();

        DateTimeOffset now = _timeProvider.GetLocalNow();
        _conflicts = DetectConflicts(_policy, now);
    }

    public IReadOnlyList<PolicyConflict> Conflicts => _conflicts;

    internal static bool AreFirewallDecisionsEqual(PolicyRule a, PolicyRule b)
    {
        bool aBlock = a.Decision.Action == RouteAction.Block;
        bool bBlock = b.Decision.Action == RouteAction.Block;
        if (aBlock != bBlock) return false;
        return aBlock || a.Decision.LanOnly == b.Decision.LanOnly;
    }

    public static IReadOnlyList<PolicyConflict> DetectConflicts(PolicyDocument policy, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(policy);
        if (policy.ProtectionMode == FirewallProtectionMode.Disabled)
        {
            return Array.Empty<PolicyConflict>();
        }

        PolicyDocument normalized = PolicyDocumentSchemaMigrator.Normalize(policy);
        PolicyRule[] fwRules = (normalized.FirewallRules ?? Array.Empty<PolicyRule>())
            .Select(PolicyDocumentSchemaMigrator.NormalizeFirewallRule)
            .ToArray();

        return RuleEvaluationHelpers.DetectDuplicateRuleConflicts(
            fwRules,
            normalized.ManualConflictWinners,
            now,
            AreFirewallDecisionsEqual);
    }

    public FirewallEvaluationResult Evaluate(ConnectionQuery query, DateTimeOffset? now = null)
    {
        ArgumentNullException.ThrowIfNull(query);
        DateTimeOffset effectiveNow = now ?? _timeProvider.GetLocalNow();

        if (_policy.ProtectionMode == FirewallProtectionMode.BlockAll)
        {
            return new FirewallEvaluationResult(
                FirewallCheckpointDecision.Block,
                PriorityLevel.GlobalDefault,
                null,
                "ProtectionModeBlockAll",
                "Global firewall protection mode is set to BlockAll.",
                _policy.Generation,
                AppliedFromBlockOverlay: false,
                IsLanOnly: false);
        }

        if (_policy.ProtectionMode == FirewallProtectionMode.Disabled)
        {
            return new FirewallEvaluationResult(
                FirewallCheckpointDecision.Allow,
                PriorityLevel.GlobalDefault,
                null,
                "ProtectionModeDisabled",
                "Firewall protection is disabled; Checkpoint 1 permits connection to Checkpoint 2.",
                _policy.Generation,
                AppliedFromBlockOverlay: false,
                IsLanOnly: false);
        }

        // Level 2: App + Exact destination (overlay -> rule)
        FirewallEvaluationResult? appExactOverlay = TryMatchFirewallBlockOverlay(
            o => o.ScopeKind == RuleScopeKind.App && o.MatchKind is DestinationMatchKind.ExactDomain or DestinationMatchKind.ExactIp,
            query,
            PriorityLevel.AppExactDestination,
            effectiveNow);
        if (appExactOverlay != null) return appExactOverlay;

        FirewallEvaluationResult? appExact = EvaluateRuleLevel(
            RuleScopeKind.App,
            query.AppId,
            r => r.MatchKind is DestinationMatchKind.ExactDomain or DestinationMatchKind.ExactIp,
            PriorityLevel.AppExactDestination,
            query,
            effectiveNow);
        if (appExact != null) return appExact;

        // Level 3: App + Wildcard / CIDR (overlay -> rule)
        FirewallEvaluationResult? appWildOverlay = TryMatchFirewallBlockOverlay(
            o => o.ScopeKind == RuleScopeKind.App && o.MatchKind is DestinationMatchKind.WildcardDomain or DestinationMatchKind.Cidr,
            query,
            PriorityLevel.AppWildcardOrCidr,
            effectiveNow);
        if (appWildOverlay != null) return appWildOverlay;

        FirewallEvaluationResult? appWild = EvaluateRuleLevel(
            RuleScopeKind.App,
            query.AppId,
            r => r.MatchKind is DestinationMatchKind.WildcardDomain or DestinationMatchKind.Cidr,
            PriorityLevel.AppWildcardOrCidr,
            query,
            effectiveNow);
        if (appWild != null) return appWild;

        // Level 4: Global FireWall Block (overlay -> rule by specificity; stronger than App+*, weaker than App+Exact/Wildcard)
        FirewallEvaluationResult? globalOverlay = TryMatchFirewallBlockOverlay(
            o => o.ScopeKind == RuleScopeKind.Global,
            query,
            PriorityLevel.GlobalBlockDestination,
            effectiveNow);
        if (globalOverlay != null) return globalOverlay;

        (PolicyRule? Rule, PolicyConflict? Conflict) globalBlock = RuleEvaluationHelpers.FindWinningRuleBySpecificity(
            _firewallRules,
            _policy.ManualConflictWinners,
            RuleScopeKind.Global,
            null,
            query.Destination,
            r => r.Decision.Action == RouteAction.Block,
            includeAny: true,
            effectiveNow,
            query.Direction,
            AreFirewallDecisionsEqual);
        if (globalBlock.Conflict != null) return BlockConflict(globalBlock.Conflict);
        if (globalBlock.Rule != null)
        {
            // Check whether a same-level Global Allow rule conflicts with this Global Block rule
            (PolicyRule? Rule, PolicyConflict? Conflict) globalSamePattern = RuleEvaluationHelpers.FindWinningRule(
                _firewallRules,
                _policy.ManualConflictWinners,
                RuleScopeKind.Global,
                null,
                query.Destination,
                r => r.MatchKind == globalBlock.Rule.MatchKind
                     && string.Equals(r.DestinationPattern.Trim(), globalBlock.Rule.DestinationPattern.Trim(), StringComparison.OrdinalIgnoreCase),
                effectiveNow,
                query.Direction,
                AreFirewallDecisionsEqual);
            if (globalSamePattern.Conflict != null) return BlockConflict(globalSamePattern.Conflict);
            if (globalSamePattern.Rule == null || globalSamePattern.Rule.Decision.Action == RouteAction.Block)
            {
                return BlockRule(globalBlock.Rule, PriorityLevel.GlobalBlockDestination);
            }
        }

        // Level 5: App + Any ("*") (overlay -> rule)
        FirewallEvaluationResult? appAnyOverlay = TryMatchFirewallBlockOverlay(
            o => o.ScopeKind == RuleScopeKind.App && o.MatchKind == DestinationMatchKind.Any,
            query,
            PriorityLevel.AppDefault,
            effectiveNow);
        if (appAnyOverlay != null) return appAnyOverlay;

        FirewallEvaluationResult? appAny = EvaluateRuleLevel(
            RuleScopeKind.App,
            query.AppId,
            r => r.MatchKind == DestinationMatchKind.Any,
            PriorityLevel.AppDefault,
            query,
            effectiveNow);
        if (appAny != null) return appAny;

        // Level 8: Global FireWall Allow (by specificity)
        (PolicyRule? Rule, PolicyConflict? Conflict) globalAllow = RuleEvaluationHelpers.FindWinningRuleBySpecificity(
            _firewallRules,
            _policy.ManualConflictWinners,
            RuleScopeKind.Global,
            null,
            query.Destination,
            static _ => true,
            includeAny: true,
            effectiveNow,
            query.Direction,
            AreFirewallDecisionsEqual);
        if (globalAllow.Conflict != null) return BlockConflict(globalAllow.Conflict);
        if (globalAllow.Rule != null)
        {
            return globalAllow.Rule.Decision.Action == RouteAction.Block
                ? BlockRule(globalAllow.Rule, PriorityLevel.GlobalDirectOrProxyDestination)
                : FinalizeFirewallAllow(globalAllow.Rule, PriorityLevel.GlobalDirectOrProxyDestination, query);
        }

        // System exceptions (narrowly scoped DNS, DHCP, ICMP, NCSI)
        FirewallEvaluationResult? systemExceptionResult = TryMatchSystemException(query);
        if (systemExceptionResult != null)
        {
            return systemExceptionResult;
        }

        // AllowLocalTraffic permits LAN and loopback connections (below explicit Block rules, above DefaultDeny)
        if (_policy.AllowLocalTraffic && query.Zone is NetworkZone.Lan or NetworkZone.Loopback)
        {
            return new FirewallEvaluationResult(
                FirewallCheckpointDecision.Allow,
                PriorityLevel.GlobalDefault,
                null,
                "AllowLocalTraffic",
                "Global AllowLocalTraffic setting permits local/loopback connection.",
                _policy.Generation,
                AppliedFromBlockOverlay: false,
                IsLanOnly: true);
        }

        // Minimal mode permits all unmatched connections (explicit Block rules and overlays already evaluated above)
        if (_policy.ProtectionMode == FirewallProtectionMode.Minimal)
        {
            return new FirewallEvaluationResult(
                FirewallCheckpointDecision.Allow,
                PriorityLevel.GlobalDefault,
                null,
                "ProtectionModeMinimal",
                "Firewall protection mode 'Minimal' permits unmatched connection.",
                _policy.Generation,
                AppliedFromBlockOverlay: false,
                IsLanOnly: false);
        }

        // AllowOutgoing permits unmatched outbound connections (inbound still falls through to DefaultDeny)
        if (_policy.ProtectionMode == FirewallProtectionMode.AllowOutgoing && query.Direction != TrafficDirection.Inbound)
        {
            return new FirewallEvaluationResult(
                FirewallCheckpointDecision.Allow,
                PriorityLevel.GlobalDefault,
                null,
                "ProtectionModeAllowOutgoing",
                "Firewall protection mode 'AllowOutgoing' permits unmatched outgoing connection.",
                _policy.Generation,
                AppliedFromBlockOverlay: false,
                IsLanOnly: false);
        }

        // Default Deny
        return new FirewallEvaluationResult(
            FirewallCheckpointDecision.Block,
            PriorityLevel.DefaultDeny,
            null,
            "DefaultDeny",
            "No matching FireWall allow rule; blocked by Default Deny at Checkpoint 1.",
            _policy.Generation,
            AppliedFromBlockOverlay: false,
            IsLanOnly: false);
    }

    private FirewallEvaluationResult? EvaluateRuleLevel(
        RuleScopeKind scopeKind,
        string? scopeId,
        Func<PolicyRule, bool> filter,
        PriorityLevel level,
        ConnectionQuery query,
        DateTimeOffset now)
    {
        (PolicyRule? Rule, PolicyConflict? Conflict) match = RuleEvaluationHelpers.FindWinningRule(
            _firewallRules,
            _policy.ManualConflictWinners,
            scopeKind,
            scopeId,
            query.Destination,
            filter,
            now,
            query.Direction,
            AreFirewallDecisionsEqual);
        if (match.Conflict != null)
        {
            return BlockConflict(match.Conflict);
        }
        if (match.Rule == null
            && scopeKind == RuleScopeKind.App
            && !string.IsNullOrWhiteSpace(query.ParentAppId))
        {
            match = RuleEvaluationHelpers.FindWinningRule(
                _firewallRules,
                _policy.ManualConflictWinners,
                scopeKind,
                query.ParentAppId,
                query.Destination,
                r => r.InheritToChildren && filter(r),
                now,
                query.Direction,
                AreFirewallDecisionsEqual);
            if (match.Conflict != null)
            {
                return BlockConflict(match.Conflict);
            }
        }
        if (match.Rule == null)
        {
            return null;
        }

        return match.Rule.Decision.Action == RouteAction.Block
            ? BlockRule(match.Rule, level)
            : FinalizeFirewallAllow(match.Rule, level, query);
    }

    private FirewallEvaluationResult? TryMatchFirewallBlockOverlay(
        Func<BlockOverlayEntry, bool> predicate,
        ConnectionQuery query,
        PriorityLevel level,
        DateTimeOffset now)
    {
        foreach (BlockOverlayEntry overlay in _policy.BlockOverlays)
        {
            if (overlay.ExpiresAtUtc.HasValue && now >= overlay.ExpiresAtUtc.Value) continue;
            if (!PolicyRuleClassifier.IsFirewallOverlay(overlay)) continue;
            if (overlay.ScopeKind == RuleScopeKind.Group) continue;
            if (!predicate(overlay)) continue;
            if (RuleEvaluationHelpers.OverlayMatches(overlay, query))
            {
                return new FirewallEvaluationResult(
                    FirewallCheckpointDecision.Block,
                    level,
                    overlay.OverlayId,
                    "ImmediateBlockOverlay",
                    $"Blocked immediately at Checkpoint 1 by FireWall Block overlay '{overlay.OverlayId}'.",
                    _policy.Generation,
                    AppliedFromBlockOverlay: true,
                    IsLanOnly: false);
            }
        }

        return null;
    }

    private FirewallEvaluationResult BlockRule(PolicyRule rule, PriorityLevel level) =>
        new(
            FirewallCheckpointDecision.Block,
            level,
            rule.RuleId,
            "FirewallBlockRule",
            $"Blocked at Checkpoint 1 by FireWall rule '{rule.RuleId}'.",
            _policy.Generation,
            AppliedFromBlockOverlay: false,
            IsLanOnly: false);

    private FirewallEvaluationResult FinalizeFirewallAllow(PolicyRule rule, PriorityLevel level, ConnectionQuery query)
    {
        if (rule.ScopeKind == RuleScopeKind.App && !string.IsNullOrWhiteSpace(rule.ExpectedFileHashSha256))
        {
            string? targetPath = !string.IsNullOrWhiteSpace(rule.ScopeId) ? rule.ScopeId : query.AppId;
            FirewallRuleHashStatus hashStatus = _hashVerifier(targetPath, rule.ExpectedFileHashSha256, out string? actualHash);
            if (hashStatus is FirewallRuleHashStatus.Mismatch or FirewallRuleHashStatus.MissingFile)
            {
                return new FirewallEvaluationResult(
                    FirewallCheckpointDecision.Block,
                    level,
                    rule.RuleId,
                    "ExecutableHashMismatch",
                    hashStatus == FirewallRuleHashStatus.MissingFile
                        ? $"Blocked at Checkpoint 1: executable '{targetPath}' for FireWall rule '{rule.RuleId}' is missing or unreadable."
                        : $"Blocked at Checkpoint 1: executable '{targetPath}' SHA-256 mismatch for FireWall rule '{rule.RuleId}' (expected '{rule.ExpectedFileHashSha256}', actual '{actualHash}').",
                    _policy.Generation,
                    AppliedFromBlockOverlay: false,
                    IsLanOnly: false);
            }
        }

        if (RuleEvaluationHelpers.IsLanOnlyBlockedForZone(rule.Decision.LanOnly, query.Zone))
        {
            return new FirewallEvaluationResult(
                FirewallCheckpointDecision.Block,
                level,
                rule.RuleId,
                "LanOnlyInternetBlocked",
                RuleEvaluationHelpers.BuildLanOnlyBlockedExplanation("at Checkpoint 1", query.ViaLocalProxyEndpoint),
                _policy.Generation,
                AppliedFromBlockOverlay: false,
                IsLanOnly: true);
        }

        return new FirewallEvaluationResult(
            FirewallCheckpointDecision.Allow,
            level,
            rule.RuleId,
            "FirewallAllowRule",
            $"Allowed at Checkpoint 1 by FireWall rule '{rule.RuleId}'" + (rule.Decision.LanOnly ? " (LAN-only)." : "."),
            _policy.Generation,
            AppliedFromBlockOverlay: false,
            IsLanOnly: rule.Decision.LanOnly);
    }

    private FirewallEvaluationResult BlockConflict(PolicyConflict conflict) =>
        new(
            FirewallCheckpointDecision.Block,
            PriorityLevel.ConflictBlock,
            conflict.ConflictId,
            conflict.Code,
            conflict.Description,
            _policy.Generation,
            AppliedFromBlockOverlay: false,
            IsLanOnly: false);

    private FirewallEvaluationResult? TryMatchSystemException(ConnectionQuery query)
    {
        IReadOnlyList<FirewallSystemException>? exceptions = _policy.EnabledSystemExceptions;
        if (exceptions == null || exceptions.Count == 0 || string.IsNullOrWhiteSpace(query.AppId))
        {
            return null;
        }

        string fileName = Path.GetFileName(query.AppId.Trim());
        string service = query.ServiceName?.Trim() ?? string.Empty;
        string proto = query.Protocol?.Trim() ?? string.Empty;

        if (exceptions.Contains(FirewallSystemException.Icmp)
            && (string.Equals(fileName, "PING.EXE", StringComparison.OrdinalIgnoreCase)
                || string.Equals(fileName, "System", StringComparison.OrdinalIgnoreCase))
            && (string.IsNullOrEmpty(proto)
                || proto.StartsWith("ICMP", StringComparison.OrdinalIgnoreCase)))
        {
            return AllowSystemException("sys:Icmp", "SystemExceptionIcmp", "Allowed at Checkpoint 1 by ICMP system exception.");
        }

        if (exceptions.Contains(FirewallSystemException.Dhcp)
            && string.Equals(fileName, "svchost.exe", StringComparison.OrdinalIgnoreCase)
            && string.Equals(service, "dhcp", StringComparison.OrdinalIgnoreCase)
            && (string.IsNullOrEmpty(proto) || string.Equals(proto, "UDP", StringComparison.OrdinalIgnoreCase))
            && query.Port is 67 or 68 or 546 or 547)
        {
            return AllowSystemException("sys:Dhcp", "SystemExceptionDhcp", "Allowed at Checkpoint 1 by DHCP system exception.");
        }

        if (exceptions.Contains(FirewallSystemException.Dns))
        {
            bool isDnsTarget = (string.Equals(fileName, "svchost.exe", StringComparison.OrdinalIgnoreCase)
                                && string.Equals(service, "dnscache", StringComparison.OrdinalIgnoreCase))
                               || string.Equals(fileName, "ProxyControl.exe", StringComparison.OrdinalIgnoreCase)
                               || string.Equals(fileName, "sing-box.exe", StringComparison.OrdinalIgnoreCase)
                               || string.Equals(fileName, "xray.exe", StringComparison.OrdinalIgnoreCase);

            bool isDnsPort = query.Port is 53 or 853 || (query.Port == 443 && _policy.EnableDoh);
            if (isDnsTarget && isDnsPort)
            {
                return AllowSystemException("sys:Dns", "SystemExceptionDns", "Allowed at Checkpoint 1 by DNS system exception.");
            }
        }

        if (exceptions.Contains(FirewallSystemException.Ncsi)
            && string.Equals(fileName, "svchost.exe", StringComparison.OrdinalIgnoreCase)
            && string.Equals(service, "nlasvc", StringComparison.OrdinalIgnoreCase)
            && (string.IsNullOrEmpty(proto) || string.Equals(proto, "TCP", StringComparison.OrdinalIgnoreCase))
            && query.Port is 80 or 443)
        {
            return AllowSystemException("sys:Ncsi", "SystemExceptionNcsi", "Allowed at Checkpoint 1 by NCSI system exception.");
        }

        return null;
    }

    private FirewallEvaluationResult AllowSystemException(string ruleId, string reasonCode, string explanation) =>
        new(
            FirewallCheckpointDecision.Allow,
            PriorityLevel.GlobalDefault,
            ruleId,
            reasonCode,
            explanation,
            _policy.Generation,
            AppliedFromBlockOverlay: false,
            IsLanOnly: false);
}
