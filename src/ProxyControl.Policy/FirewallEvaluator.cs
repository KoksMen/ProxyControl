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
    private readonly PolicyDocument _policy;
    private readonly IReadOnlyList<PolicyRule> _firewallRules;
    private readonly TimeProvider _timeProvider;
    private readonly IReadOnlyList<PolicyConflict> _conflicts;
    private readonly IReadOnlySet<string> _loserRuleIds;

    public FirewallEvaluator(PolicyDocument policy, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(policy);
        _policy = PolicyDocumentSchemaMigrator.Normalize(policy);
        _timeProvider = timeProvider ?? TimeProvider.System;
        _firewallRules = (_policy.FirewallRules ?? Array.Empty<PolicyRule>())
            .Select(PolicyDocumentSchemaMigrator.NormalizeFirewallRule)
            .ToArray();

        DateTimeOffset now = _timeProvider.GetLocalNow();
        _conflicts = DetectConflicts(_policy, now);
        _loserRuleIds = RuleEvaluationHelpers.CollectManualConflictLosers(
            _firewallRules,
            _policy.ManualConflictWinners,
            _conflicts,
            now,
            AreFirewallDecisionsEqual);
    }

    public IReadOnlyList<PolicyConflict> Conflicts => _conflicts;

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
                "Firewall protection is disabled; КПП 1 permits connection to КПП 2.",
                _policy.Generation,
                AppliedFromBlockOverlay: false,
                IsLanOnly: false);
        }

        // 1. FireWall-scoped immediate BlockOverlays
        FirewallEvaluationResult? overlayBlock = TryMatchFirewallBlockOverlay(query, effectiveNow);
        if (overlayBlock != null)
        {
            return overlayBlock;
        }

        // 2. Check unresolved same-level FireWall conflicts at App/Global scopes (or explicit FireWall Block rules)
        PolicyRule? fwBlock = FindActiveFirewallBlockRule(query, effectiveNow);
        if (fwBlock != null)
        {
            return new FirewallEvaluationResult(
                FirewallCheckpointDecision.Block,
                PriorityLevel.ConflictBlock,
                fwBlock.RuleId,
                "FirewallBlockRule",
                $"Blocked by FireWall rule '{fwBlock.RuleId}'.",
                _policy.Generation,
                AppliedFromBlockOverlay: false,
                IsLanOnly: false);
        }

        // 3. FireWall Allow rules (App specificity order, then Global specificity order)
        (PolicyRule? Rule, PolicyConflict? Conflict) appMatch = RuleEvaluationHelpers.FindWinningRuleBySpecificity(
            _firewallRules,
            _policy.ManualConflictWinners,
            RuleScopeKind.App,
            query.AppId,
            query.Destination,
            actionFilter: static _ => true,
            includeAny: true,
            effectiveNow,
            query.Direction,
            AreFirewallDecisionsEqual);
        if (appMatch.Conflict != null)
        {
            return BlockConflict(appMatch.Conflict);
        }
        if (appMatch.Rule != null)
        {
            return FinalizeFirewallAllow(appMatch.Rule, query);
        }

        (PolicyRule? Rule, PolicyConflict? Conflict) globalMatch = RuleEvaluationHelpers.FindWinningRuleBySpecificity(
            _firewallRules,
            _policy.ManualConflictWinners,
            RuleScopeKind.Global,
            null,
            query.Destination,
            actionFilter: static _ => true,
            includeAny: true,
            effectiveNow,
            query.Direction,
            AreFirewallDecisionsEqual);
        if (globalMatch.Conflict != null)
        {
            return BlockConflict(globalMatch.Conflict);
        }
        if (globalMatch.Rule != null)
        {
            return FinalizeFirewallAllow(globalMatch.Rule, query);
        }

        // 4. Narrowly scoped EnabledSystemExceptions (DNS, DHCP, ICMP, NCSI)
        FirewallEvaluationResult? systemExceptionResult = TryMatchSystemException(query);
        if (systemExceptionResult != null)
        {
            return systemExceptionResult;
        }

        // 5. AllowOutgoing permits unmatched outbound connections (inbound still falls through to DefaultDeny)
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

        // 6. Default Deny
        return new FirewallEvaluationResult(
            FirewallCheckpointDecision.Block,
            PriorityLevel.DefaultDeny,
            null,
            "DefaultDeny",
            "No matching FireWall allow rule; blocked by Default Deny at КПП 1.",
            _policy.Generation,
            AppliedFromBlockOverlay: false,
            IsLanOnly: false);
    }

    private static bool AreFirewallDecisionsEqual(PolicyRule a, PolicyRule b)
    {
        bool aBlock = a.Decision.Action == RouteAction.Block;
        bool bBlock = b.Decision.Action == RouteAction.Block;
        if (aBlock != bBlock) return false;
        return aBlock || a.Decision.LanOnly == b.Decision.LanOnly;
    }

    private FirewallEvaluationResult? TryMatchFirewallBlockOverlay(ConnectionQuery query, DateTimeOffset now)
    {
        foreach (BlockOverlayEntry overlay in _policy.BlockOverlays)
        {
            if (overlay.ExpiresAtUtc.HasValue && now >= overlay.ExpiresAtUtc.Value) continue;
            if (!PolicyRuleClassifier.IsFirewallOverlay(overlay)) continue;
            if (overlay.ScopeKind == RuleScopeKind.Group) continue;
            if (RuleEvaluationHelpers.OverlayMatches(overlay, query))
            {
                return new FirewallEvaluationResult(
                    FirewallCheckpointDecision.Block,
                    PriorityLevel.ConflictBlock,
                    overlay.OverlayId,
                    "ImmediateBlockOverlay",
                    $"Blocked immediately at КПП 1 by FireWall Block overlay '{overlay.OverlayId}'.",
                    _policy.Generation,
                    AppliedFromBlockOverlay: true,
                    IsLanOnly: false);
            }
        }

        return null;
    }

    private PolicyRule? FindActiveFirewallBlockRule(ConnectionQuery query, DateTimeOffset now)
    {
        PolicyRule? appMatch = _firewallRules.FirstOrDefault(r =>
            RuleEvaluationHelpers.IsRuleActiveAt(r, now)
            && !_loserRuleIds.Contains(r.RuleId)
            && r.Decision.Action == RouteAction.Block
            && r.ScopeKind == RuleScopeKind.App
            && RuleEvaluationHelpers.AppIdMatches(r.ScopeId, query.AppId)
            && RuleEvaluationHelpers.DirectionMatches(r.Direction, query.Direction)
            && DestinationMatcher.Matches(r.MatchKind, r.DestinationPattern, query.Destination));
        if (appMatch != null)
        {
            return appMatch;
        }

        return _firewallRules.FirstOrDefault(r =>
            RuleEvaluationHelpers.IsRuleActiveAt(r, now)
            && !_loserRuleIds.Contains(r.RuleId)
            && r.Decision.Action == RouteAction.Block
            && r.ScopeKind == RuleScopeKind.Global
            && RuleEvaluationHelpers.DirectionMatches(r.Direction, query.Direction)
            && DestinationMatcher.Matches(r.MatchKind, r.DestinationPattern, query.Destination));
    }

    private FirewallEvaluationResult FinalizeFirewallAllow(PolicyRule rule, ConnectionQuery query)
    {
        PriorityLevel level = rule.ScopeKind switch
        {
            RuleScopeKind.App => rule.MatchKind switch
            {
                DestinationMatchKind.ExactDomain or DestinationMatchKind.ExactIp => PriorityLevel.AppExactDestination,
                DestinationMatchKind.WildcardDomain or DestinationMatchKind.Cidr => PriorityLevel.AppWildcardOrCidr,
                _ => PriorityLevel.AppDefault
            },
            _ => PriorityLevel.GlobalDirectOrProxyDestination
        };

        if (rule.Decision.LanOnly && query.Zone is NetworkZone.Internet or NetworkZone.Any)
        {
            string extra = query.ViaLocalProxyEndpoint
                ? " Loopback proxy endpoint does not bypass LAN-only restriction."
                : string.Empty;
            return new FirewallEvaluationResult(
                FirewallCheckpointDecision.Block,
                level,
                rule.RuleId,
                "LanOnlyInternetBlocked",
                $"Blocked at КПП 1 because FireWall rule '{rule.RuleId}' is LAN-only and destination is Internet.{extra}",
                _policy.Generation,
                AppliedFromBlockOverlay: false,
                IsLanOnly: true);
        }

        return new FirewallEvaluationResult(
            FirewallCheckpointDecision.Allow,
            level,
            rule.RuleId,
            "FirewallAllowRule",
            $"Allowed at КПП 1 by FireWall rule '{rule.RuleId}'" + (rule.Decision.LanOnly ? " (LAN-only)." : "."),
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
            return AllowSystemException("sys:Icmp", "SystemExceptionIcmp", "Allowed at КПП 1 by ICMP system exception.");
        }

        if (exceptions.Contains(FirewallSystemException.Dhcp)
            && string.Equals(fileName, "svchost.exe", StringComparison.OrdinalIgnoreCase)
            && string.Equals(service, "dhcp", StringComparison.OrdinalIgnoreCase)
            && (string.IsNullOrEmpty(proto) || string.Equals(proto, "UDP", StringComparison.OrdinalIgnoreCase))
            && query.Port is 67 or 68 or 546 or 547)
        {
            return AllowSystemException("sys:Dhcp", "SystemExceptionDhcp", "Allowed at КПП 1 by DHCP system exception.");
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
                return AllowSystemException("sys:Dns", "SystemExceptionDns", "Allowed at КПП 1 by DNS system exception.");
            }
        }

        if (exceptions.Contains(FirewallSystemException.Ncsi)
            && string.Equals(fileName, "svchost.exe", StringComparison.OrdinalIgnoreCase)
            && string.Equals(service, "nlasvc", StringComparison.OrdinalIgnoreCase)
            && (string.IsNullOrEmpty(proto) || string.Equals(proto, "TCP", StringComparison.OrdinalIgnoreCase))
            && query.Port is 80 or 443)
        {
            return AllowSystemException("sys:Ncsi", "SystemExceptionNcsi", "Allowed at КПП 1 by NCSI system exception.");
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
