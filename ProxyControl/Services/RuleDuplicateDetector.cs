using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using ProxyControl.Contracts;
using ProxyControl.Domain;
using ProxyControl.Models;

namespace ProxyControl.Services;

internal sealed record RuleOverlapCheckResult(
    bool HasOverlap,
    bool IsSameAction,
    string ExistingActionDisplay,
    string? ExistingRuleId);

internal static class RuleDuplicateDetector
{
    public static string NormalizeDestination(string? hostOrPattern)
    {
        string normalized = UiPolicySynchronizer.NormalizeUiHostPattern(hostOrPattern);
        return string.IsNullOrWhiteSpace(normalized) ? "*" : normalized.Trim().ToLowerInvariant();
    }

    public static string NormalizeAppToken(string? rawApp)
    {
        string trimmed = (rawApp ?? string.Empty).Trim().Trim('"');
        if (string.IsNullOrEmpty(trimmed) || trimmed == "*")
        {
            return "*";
        }

        if (AppPathMatcher.IsRootedPath(trimmed))
        {
            return AppPathMatcher.NormalizeFullPath(trimmed);
        }

        return trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            ? trimmed
            : $"{trimmed}.exe";
    }

    public static bool AreAppsOverlapping(string? firstApp, string? secondApp)
    {
        string a = NormalizeAppToken(firstApp);
        string b = NormalizeAppToken(secondApp);

        if (a == "*" || b == "*")
        {
            return a == "*" && b == "*";
        }

        bool aRooted = AppPathMatcher.IsRootedPath(a);
        bool bRooted = AppPathMatcher.IsRootedPath(b);
        if (aRooted && bRooted)
        {
            return string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
        }

        // Bare process name (e.g. browser.exe) overlaps a rooted path with the same filename (C:\...\browser.exe)
        string fileA = Path.GetFileName(a);
        string fileB = Path.GetFileName(b);
        return !string.IsNullOrWhiteSpace(fileA)
            && string.Equals(fileA, fileB, StringComparison.OrdinalIgnoreCase);
    }

    public static bool DirectionsOverlap(TrafficDirection a, TrafficDirection b) =>
        a == b || a == TrafficDirection.Both || b == TrafficDirection.Both;

    public static RuleOverlapCheckResult FindProxyRuleOverlap(
        IEnumerable<TrafficRule> existingRules,
        string appToken,
        string hostPattern,
        RuleAction candidateAction,
        string? candidateProxyId,
        TrafficDirection candidateDirection,
        string? excludeRuleId = null)
    {
        string normalizedDest = NormalizeDestination(hostPattern);

        foreach (TrafficRule existing in existingRules)
        {
            if (existing == null) continue;
            if (!string.IsNullOrWhiteSpace(excludeRuleId)
                && string.Equals(existing.Id, excludeRuleId, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            TrafficDirection existingDir = existing.BlockDirection switch
            {
                BlockDirection.Inbound => TrafficDirection.Inbound,
                BlockDirection.Outbound => TrafficDirection.Outbound,
                _ => TrafficDirection.Both
            };

            if (!DirectionsOverlap(existingDir, candidateDirection))
            {
                continue;
            }

            IReadOnlyList<string> apps = existing.TargetApps is { Count: > 0 } ? existing.TargetApps : new[] { "*" };
            IReadOnlyList<string> hosts = existing.TargetHosts is { Count: > 0 } ? existing.TargetHosts : new[] { "*" };

            bool appMatches = apps.Any(a => AreAppsOverlapping(a, appToken));
            bool destMatches = hosts.Any(h => string.Equals(NormalizeDestination(h), normalizedDest, StringComparison.OrdinalIgnoreCase));
            if (!appMatches || !destMatches)
            {
                continue;
            }

            bool sameAction = existing.Action == candidateAction
                && (candidateAction != RuleAction.Proxy
                    || string.Equals(existing.ProxyId ?? string.Empty, candidateProxyId ?? string.Empty, StringComparison.OrdinalIgnoreCase));

            return new RuleOverlapCheckResult(
                HasOverlap: true,
                IsSameAction: sameAction,
                ExistingActionDisplay: existing.Action.ToString(),
                ExistingRuleId: existing.Id);
        }

        return new RuleOverlapCheckResult(false, false, string.Empty, null);
    }

    public static RuleOverlapCheckResult FindPolicyRuleOverlap(
        IEnumerable<PolicyRule> existingRules,
        string appToken,
        string hostPattern,
        RouteAction candidateAction,
        bool candidateLanOnly,
        string? candidateProfileId,
        TrafficDirection candidateDirection,
        string? excludeRuleId = null)
    {
        string normalizedDest = NormalizeDestination(hostPattern);

        foreach (PolicyRule existing in existingRules)
        {
            if (existing == null) continue;
            if (!string.IsNullOrWhiteSpace(excludeRuleId)
                && string.Equals(existing.RuleId, excludeRuleId, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (existing.ScopeKind == RuleScopeKind.Group) continue;
            if (!DirectionsOverlap(existing.Direction, candidateDirection)) continue;

            string existingScope = existing.ScopeKind == RuleScopeKind.Global || string.IsNullOrWhiteSpace(existing.ScopeId)
                ? "*"
                : existing.ScopeId!;
            if (!AreAppsOverlapping(existingScope, appToken)) continue;

            string existingDest = NormalizeDestination(existing.DestinationPattern);
            if (!string.Equals(existingDest, normalizedDest, StringComparison.OrdinalIgnoreCase)) continue;

            bool sameAction = existing.Decision.Action == candidateAction
                && existing.Decision.LanOnly == candidateLanOnly
                && (candidateAction != RouteAction.Proxy
                    || string.Equals(existing.Decision.ProfileId ?? string.Empty, candidateProfileId ?? string.Empty, StringComparison.OrdinalIgnoreCase));

            string actionLabel = existing.Decision.LanOnly
                ? "LanOnly"
                : (existing.Origin == PolicyRuleOrigin.Firewall && existing.Decision.Action == RouteAction.Direct
                    ? "Allow"
                    : existing.Decision.Action.ToString());

            return new RuleOverlapCheckResult(
                HasOverlap: true,
                IsSameAction: sameAction,
                ExistingActionDisplay: actionLabel,
                ExistingRuleId: existing.RuleId);
        }

        return new RuleOverlapCheckResult(false, false, string.Empty, null);
    }
}
