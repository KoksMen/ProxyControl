using System.Net;
using ProxyControl.Contracts;
using ProxyControl.Cores;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Policy;

namespace ProxyControl.Network.Service;

public sealed record FirewallPlanBuildOptions
{
    public bool SimulateFailure { get; init; }
    public string? ActiveCoreExePath { get; init; }
    public IReadOnlyList<SystemExceptionKind>? EnabledSystemExceptions { get; init; }
    public int? CoreInternalMixedPort { get; init; }
    public string? ProxyControlExePath { get; init; }
    public Func<string, IPAddress[]>? HostResolver { get; init; }
    public DateTimeOffset? Now { get; init; }
}

/// <summary>
/// Compiles a <see cref="PolicyDocument"/> into an explicit <see cref="FirewallPlanDto"/> for WFP enforcement.
/// Separated from <see cref="PolicyCoordinator"/> lifecycle orchestration for direct testability and clear
/// FireWall-vs-Proxy rule boundaries (15c).
/// </summary>
public static class FirewallPlanBuilder
{
    private const int DefaultLocalProxyPort = 8000;
    private const int DefaultLocalDnsPort = 53;

    public static FirewallPlanDto Build(PolicyDocument policy, FirewallPlanBuildOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(policy);
        options ??= new FirewallPlanBuildOptions();

        DateTimeOffset effectiveNow = options.Now ?? DateTimeOffset.Now;
        var rules = new List<FirewallRuleEntryDto>();
        string activeCoreExeName = policy.ActiveCore == CoreEngineKind.Xray ? "xray.exe" : "sing-box.exe";
        string coreAppPath = !string.IsNullOrWhiteSpace(options.ActiveCoreExePath)
            ? options.ActiveCoreExePath!
            : (EssentialRuleConventions.FindCoreExecutable(activeCoreExeName) ?? Path.Combine(AppContext.BaseDirectory, "cores", activeCoreExeName));

        // Explicit narrow rules for the ACTIVE core to enabled proxy upstream endpoints ONLY (no hidden allow-all!)
        bool hasDomainUpstream = false;
        foreach (ProxyProfile profile in policy.Profiles.Where(p => p.IsEnabled && !string.IsNullOrWhiteSpace(p.Host)))
        {
            string host = profile.Host.Trim();
            if (WfpFilterPlanCompiler.TryParseEndpointOrCidr(host, out _, out byte? parsedPrefix, out ushort? parsedPort))
            {
                string destination = parsedPort.HasValue
                    ? host
                    : (parsedPrefix.HasValue ? $"{host}:{profile.Port}" : FormatCoreUpstreamDestination(host, profile.Port));
                rules.Add(new FirewallRuleEntryDto
                {
                    RuleId = $"core-upstream-{profile.ProfileId}",
                    Action = FirewallRuleAction.Allow,
                    Direction = TrafficDirection.Outbound,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = coreAppPath,
                    DestinationPattern = destination,
                    NetworkZone = FirewallNetworkZone.Internet,
                    IsCoreBootstrapRule = true,
                    Reason = $"Explicit narrow upstream allow for profile '{profile.Name}' (Outbound)"
                });
            }
            else
            {
                hasDomainUpstream = true;
                IPAddress[] resolvedIps = ResolveHostAddressesSafe(host, options.HostResolver);
                if (resolvedIps.Length > 0)
                {
                    for (int i = 0; i < resolvedIps.Length; i++)
                    {
                        string ipDest = FormatCoreUpstreamDestination(resolvedIps[i].ToString(), profile.Port);
                        rules.Add(new FirewallRuleEntryDto
                        {
                            RuleId = i == 0 ? $"core-upstream-{profile.ProfileId}" : $"core-upstream-{profile.ProfileId}-{i}",
                            Action = FirewallRuleAction.Allow,
                            Direction = TrafficDirection.Outbound,
                            ScopeKind = FirewallRuleScopeKind.App,
                            AppPathOrId = coreAppPath,
                            DestinationPattern = ipDest,
                            NetworkZone = FirewallNetworkZone.Internet,
                            IsCoreBootstrapRule = true,
                            Reason = $"Resolved upstream IP allow for profile '{profile.Name}' ({host}, Outbound)"
                        });
                    }
                }
            }
        }

        // Explicit narrow loopback proxy & DNS endpoint rules
        int localProxyPort = policy.LocalProxyPort is >= 1 and <= 65535
            ? policy.LocalProxyPort
            : DefaultLocalProxyPort;
        rules.Add(new FirewallRuleEntryDto
        {
            RuleId = "loopback-local-proxy",
            Action = FirewallRuleAction.Allow,
            Direction = TrafficDirection.Outbound,
            ScopeKind = FirewallRuleScopeKind.Global,
            DestinationPattern = $"127.0.0.1:{localProxyPort}",
            NetworkZone = FirewallNetworkZone.Loopback,
            IsLoopbackProxyRule = true,
            Reason = "Local proxy endpoint (app + final destination re-validated by Network Coordinator, Outbound)"
        });

        int localDnsPort = NormalizePort(policy.LocalDnsPort, DefaultLocalDnsPort);
        rules.Add(new FirewallRuleEntryDto
        {
            RuleId = "loopback-local-dns",
            Action = FirewallRuleAction.Allow,
            Direction = TrafficDirection.Outbound,
            ScopeKind = FirewallRuleScopeKind.Global,
            DestinationPattern = $"127.0.0.1:{localDnsPort}",
            NetworkZone = FirewallNetworkZone.Loopback,
            IsLoopbackProxyRule = true,
            Reason = "Local DNS proxy endpoint (Outbound)"
        });

        string? resolvedProxyControlExe = !string.IsNullOrWhiteSpace(options.ProxyControlExePath)
            ? options.ProxyControlExePath
            : Environment.ProcessPath;
        bool preferCurrentRuntimePaths = !string.IsNullOrWhiteSpace(options.ProxyControlExePath)
            || IsProxyControlProcessExecutable(resolvedProxyControlExe);

        // 15c: Check ANY matching essential rule (even disabled/blocking) so manually disabled essentials are NEVER
        // silently replaced by hidden auto-essential Allow * rules.
        bool hasExplicitProxyControlEssential = policy.Rules.Any(IsExplicitProxyControlEssentialRule);
        bool hasExplicitActiveCoreEssential = policy.Rules.Any(r => IsExplicitCoreEssentialRule(r, policy.ActiveCore));

        if (policy.ProtectionMode == FirewallProtectionMode.Normal)
        {
            if (!hasExplicitProxyControlEssential
                && !string.IsNullOrWhiteSpace(resolvedProxyControlExe)
                && Path.IsPathRooted(resolvedProxyControlExe))
            {
                rules.Add(new FirewallRuleEntryDto
                {
                    RuleId = "auto-essential-proxycontrol",
                    Action = FirewallRuleAction.Allow,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = resolvedProxyControlExe,
                    DestinationPattern = "*",
                    NetworkZone = FirewallNetworkZone.Any,
                    Reason = "Auto-essential ProxyControl in Default Deny mode (Both)"
                });
            }

            if (!hasExplicitActiveCoreEssential
                && hasDomainUpstream
                && !string.IsNullOrWhiteSpace(coreAppPath)
                && Path.IsPathRooted(coreAppPath))
            {
                rules.Add(new FirewallRuleEntryDto
                {
                    RuleId = "auto-essential-active-core",
                    Action = FirewallRuleAction.Allow,
                    Direction = TrafficDirection.Outbound,
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = coreAppPath,
                    DestinationPattern = "*",
                    NetworkZone = FirewallNetworkZone.Any,
                    Reason = "Auto-essential active core outbound for domain upstream in Default Deny mode (Outbound)"
                });
            }
        }

        if (options.CoreInternalMixedPort is >= 1 and <= 65535)
        {
            var (effectiveSocksPort, effectiveHttpPort) = ResolveEffectiveCorePorts(policy, options.CoreInternalMixedPort.Value);
            var protectedCorePorts = new List<int> { effectiveSocksPort };
            if (policy.ActiveCore == CoreEngineKind.Xray && effectiveHttpPort != effectiveSocksPort)
            {
                protectedCorePorts.Add(effectiveHttpPort);
            }

            foreach (int corePort in protectedCorePorts)
            {
                string portSuffix = corePort == options.CoreInternalMixedPort.Value ? string.Empty : $"-{corePort}";

                rules.Add(new FirewallRuleEntryDto
                {
                    RuleId = $"loopback-core-block-v4{portSuffix}",
                    Action = FirewallRuleAction.Block,
                    Direction = TrafficDirection.Outbound,
                    ScopeKind = FirewallRuleScopeKind.Global,
                    DestinationPattern = $"127.0.0.1:{corePort}",
                    NetworkZone = FirewallNetworkZone.Loopback,
                    IsLoopbackProxyRule = true,
                    Reason = "Block third-party access to internal core loopback port (IPv4, Outbound)"
                });
                rules.Add(new FirewallRuleEntryDto
                {
                    RuleId = $"loopback-core-block-v6{portSuffix}",
                    Action = FirewallRuleAction.Block,
                    Direction = TrafficDirection.Outbound,
                    ScopeKind = FirewallRuleScopeKind.Global,
                    DestinationPattern = $"[::1]:{corePort}",
                    NetworkZone = FirewallNetworkZone.Loopback,
                    IsLoopbackProxyRule = true,
                    Reason = "Block third-party access to internal core loopback port (IPv6, Outbound)"
                });

                if (!string.IsNullOrWhiteSpace(resolvedProxyControlExe) && Path.IsPathRooted(resolvedProxyControlExe))
                {
                    rules.Add(new FirewallRuleEntryDto
                    {
                        RuleId = $"loopback-core-mixed{portSuffix}",
                        Action = FirewallRuleAction.Allow,
                        Direction = TrafficDirection.Outbound,
                        ScopeKind = FirewallRuleScopeKind.App,
                        AppPathOrId = resolvedProxyControlExe,
                        DestinationPattern = $"127.0.0.1:{corePort}",
                        NetworkZone = FirewallNetworkZone.Loopback,
                        IsLoopbackProxyRule = true,
                        Reason = "ProxyControl local forwarding to managed core port (IPv4, Outbound)"
                    });
                    rules.Add(new FirewallRuleEntryDto
                    {
                        RuleId = $"loopback-core-mixed-v6{portSuffix}",
                        Action = FirewallRuleAction.Allow,
                        Direction = TrafficDirection.Outbound,
                        ScopeKind = FirewallRuleScopeKind.App,
                        AppPathOrId = resolvedProxyControlExe,
                        DestinationPattern = $"[::1]:{corePort}",
                        NetworkZone = FirewallNetworkZone.Loopback,
                        IsLoopbackProxyRule = true,
                        Reason = "ProxyControl local forwarding to managed core port (IPv6, Outbound)"
                    });
                }
            }
        }

        var evaluator = new PolicyEvaluator(policy, new FixedTimeProvider(effectiveNow));
        var actionContext = new FirewallActionContext(evaluator, policy.ProtectionMode);
        var loserRuleIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var unresolvedConflictRuleIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        IReadOnlyList<PolicyConflict> conflicts = evaluator.Validate().Conflicts;
        foreach (PolicyConflict conflict in conflicts)
        {
            if (!string.Equals(conflict.Code, "DuplicateRuleDifferentDecision", StringComparison.Ordinal)) continue;
            if (!string.IsNullOrWhiteSpace(conflict.ManualWinnerRuleId))
            {
                foreach (string id in conflict.ConflictingRuleIds)
                {
                    if (!string.Equals(id, conflict.ManualWinnerRuleId, StringComparison.OrdinalIgnoreCase))
                    {
                        loserRuleIds.Add(id);
                    }
                }
            }
            else
            {
                foreach (string id in conflict.ConflictingRuleIds)
                {
                    unresolvedConflictRuleIds.Add(id);
                }
            }
        }

        // User policy rules (15c: skip Group hierarchy and skip Proxy Block rules so Proxy Block stays inside Proxy only)
        foreach (PolicyRule r in policy.Rules.Where(r => PolicyRuleSchedule.IsActiveAt(r, effectiveNow)))
        {
            if (loserRuleIds.Contains(r.RuleId)) continue;
            if (r.ScopeKind == RuleScopeKind.Group) continue;
            if (PolicyRuleClassifier.IsProxyBlockRule(r)) continue;

            TransportMode effectiveTransport = r.ScopeKind == RuleScopeKind.App
                ? evaluator.ResolveEffectiveTransport(r.ScopeId)
                : policy.GlobalTransportMode;
            bool supportsProxy = r.ScopeKind != RuleScopeKind.App || evaluator.AppSupportsProxyProtocol(r.ScopeId);

            if (!TryMapDecisionToFirewallAction(
                r.Decision,
                effectiveTransport,
                supportsProxy,
                actionContext,
                isUnresolvedConflict: unresolvedConflictRuleIds.Contains(r.RuleId),
                out FirewallRuleAction ruleFwAction,
                out bool ruleProxyOnlyBypassBlock))
            {
                continue;
            }

            string? scopeAppPath = r.ScopeKind == RuleScopeKind.App
                ? (ResolveEssentialAppPath(r.RuleId, r.ScopeId, policy.ActiveCore, resolvedProxyControlExe, options.ActiveCoreExePath, preferCurrentRuntimePaths)
                    ?? ResolveRuleAppPath(r.ScopeId, policy))
                : r.ScopeId;

            rules.Add(new FirewallRuleEntryDto
            {
                RuleId = r.RuleId,
                Action = ruleFwAction,
                Direction = r.Direction,
                ScopeKind = MapScopeKind(r.ScopeKind),
                AppPathOrId = scopeAppPath,
                DestinationPattern = r.DestinationPattern,
                NetworkZone = r.Decision.LanOnly ? FirewallNetworkZone.Lan : FirewallNetworkZone.Any,
                IsProxyOnlyBypassBlock = ruleProxyOnlyBypassBlock,
                Reason = $"User rule {r.RuleId} ({r.Decision.Action}, {r.Direction})"
            });
        }

        // 15c: Compile AppPolicyEntry (explicit DefaultRoute OR ListMode-derived default: BlackList->Proxy, WhiteList->Direct)
        foreach (AppPolicyEntry app in policy.Apps)
        {
            TransportMode appTransport = evaluator.ResolveEffectiveTransport(app);
            string appTarget = ResolveRuleAppPath(app.AppId, policy) ?? app.AppId;

            RouteDecision effectiveDecision;
            string reason;
            string ruleId;
            if (app.DefaultRoute != null)
            {
                effectiveDecision = app.DefaultRoute;
                reason = $"App default route {app.AppId} ({app.DefaultRoute.Action}, {app.DefaultRouteDirection})";
                ruleId = $"app-default-{app.AppId}";
            }
            else
            {
                effectiveDecision = policy.ListMode == PolicyListMode.BlackList
                    ? new RouteDecision(RouteAction.Proxy, policy.DefaultProxyProfileId ?? policy.GlobalDefaultRoute?.ProfileId)
                    : new RouteDecision(RouteAction.Direct);
                reason = $"App mode-default route {app.AppId} ({policy.ListMode} -> {effectiveDecision.Action}, {app.DefaultRouteDirection})";
                ruleId = $"app-mode-default-{app.AppId}";
            }

            if (!TryMapDecisionToFirewallAction(
                effectiveDecision,
                appTransport,
                app.SupportsProxyProtocol,
                actionContext,
                isUnresolvedConflict: false,
                out FirewallRuleAction defaultFwAction,
                out bool defaultProxyOnlyBypassBlock))
            {
                continue;
            }

            rules.Add(new FirewallRuleEntryDto
            {
                RuleId = ruleId,
                Action = defaultFwAction,
                Direction = app.DefaultRouteDirection,
                ScopeKind = FirewallRuleScopeKind.App,
                AppPathOrId = appTarget,
                DestinationPattern = "*",
                NetworkZone = effectiveDecision.LanOnly ? FirewallNetworkZone.Lan : FirewallNetworkZone.Any,
                IsProxyOnlyBypassBlock = defaultProxyOnlyBypassBlock,
                Reason = reason
            });
        }

        List<SystemExceptionKind> resolvedExceptions = options.EnabledSystemExceptions != null
            ? new List<SystemExceptionKind>(options.EnabledSystemExceptions)
            : (policy.EnabledSystemExceptions?.Select(MapSystemException).ToList() ?? new List<SystemExceptionKind>());

        if (policy.ProtectionMode == FirewallProtectionMode.Normal)
        {
            if (!resolvedExceptions.Contains(SystemExceptionKind.Dns))
            {
                resolvedExceptions.Add(SystemExceptionKind.Dns);
            }
            if (!resolvedExceptions.Contains(SystemExceptionKind.Dhcp))
            {
                resolvedExceptions.Add(SystemExceptionKind.Dhcp);
            }
        }

        List<string> dnsAllowedAppPaths = CollectDnsAllowedAppPaths(
            policy,
            resolvedProxyControlExe,
            options.ActiveCoreExePath,
            preferCurrentRuntimePaths);

        return new FirewallPlanDto
        {
            Generation = policy.Generation,
            PolicyId = policy.PolicyId,
            ProtectionMode = MapProtectionMode(policy.ProtectionMode),
            SimulateFailureForTest = options.SimulateFailure,
            EnabledSystemExceptions = resolvedExceptions,
            SvchostExePath = WfpFilterPlanCompiler.ResolveSystem32SvchostPath(),
            PingExePath = WfpFilterPlanCompiler.ResolveSystem32PingPath(),
            DnsAllowedAppPaths = dnsAllowedAppPaths,
            Rules = rules,
            BlockOverlayRules = CompileBlockOverlays(policy, effectiveNow)
        };
    }

    internal static List<string> CollectDnsAllowedAppPaths(
        PolicyDocument policy,
        string? resolvedProxyControlExe,
        string? activeCoreExePath,
        bool preferCurrentRuntimePaths)
    {
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void TryAdd(string? candidate)
        {
            if (!string.IsNullOrWhiteSpace(candidate) && Path.IsPathRooted(candidate) && seen.Add(candidate!.Trim()))
            {
                result.Add(candidate.Trim());
            }
        }

        List<PolicyRule> pcRules = policy.Rules.Where(IsExplicitProxyControlEssentialRule).ToList();
        if (pcRules.Count == 0)
        {
            TryAdd(ResolveEssentialAppPath(
                EssentialRuleConventions.ProxyControlRuleId,
                null,
                policy.ActiveCore,
                resolvedProxyControlExe,
                activeCoreExePath,
                preferCurrentRuntimePaths));
            TryAdd(resolvedProxyControlExe);
        }
        else
        {
            PolicyRule? enabledPcAllow = pcRules.FirstOrDefault(r => r.IsEnabled && r.Decision.Action != RouteAction.Block);
            if (enabledPcAllow != null)
            {
                TryAdd(ResolveEssentialAppPath(
                    EssentialRuleConventions.ProxyControlRuleId,
                    enabledPcAllow.ScopeId,
                    policy.ActiveCore,
                    resolvedProxyControlExe,
                    activeCoreExePath,
                    preferCurrentRuntimePaths));
                TryAdd(resolvedProxyControlExe);
            }
        }

        foreach (CoreEngineKind core in new[] { CoreEngineKind.SingBox, CoreEngineKind.Xray })
        {
            string coreRuleId = EssentialRuleConventions.GetCoreRuleId(core);
            List<PolicyRule> coreRules = policy.Rules
                .Where(r => IsExplicitCoreEssentialRule(r, core))
                .ToList();

            if (coreRules.Count > 0)
            {
                PolicyRule? enabledCoreAllow = coreRules.FirstOrDefault(r => r.IsEnabled && r.Decision.Action != RouteAction.Block);
                if (enabledCoreAllow == null)
                {
                    continue;
                }

                string? resolvedAllowed = ResolveEssentialAppPath(
                    coreRuleId,
                    enabledCoreAllow.ScopeId,
                    policy.ActiveCore,
                    resolvedProxyControlExe,
                    activeCoreExePath,
                    preferCurrentRuntimePaths);
                TryAdd(resolvedAllowed);
                continue;
            }

            // Inactive core without an explicit rule never gets DNS exceptions.
            if (core != policy.ActiveCore)
            {
                continue;
            }

            string? resolvedActive = ResolveEssentialAppPath(
                coreRuleId,
                null,
                policy.ActiveCore,
                resolvedProxyControlExe,
                activeCoreExePath,
                preferCurrentRuntimePaths);
            TryAdd(resolvedActive);
        }

        return result;
    }

    internal static string? ResolveEssentialAppPath(
        string ruleId,
        string? ruleScopeId,
        CoreEngineKind activeCore,
        string? resolvedProxyControlExe,
        string? activeCoreExePath,
        bool preferCurrentRuntimePaths = false)
    {
        if (string.Equals(ruleId, EssentialRuleConventions.ProxyControlRuleId, StringComparison.OrdinalIgnoreCase))
        {
            if (!string.IsNullOrWhiteSpace(resolvedProxyControlExe)
                && Path.IsPathRooted(resolvedProxyControlExe)
                && (preferCurrentRuntimePaths || string.IsNullOrWhiteSpace(ruleScopeId) || !File.Exists(ruleScopeId)))
            {
                return resolvedProxyControlExe;
            }
            if (!string.IsNullOrWhiteSpace(ruleScopeId) && Path.IsPathRooted(ruleScopeId) && File.Exists(ruleScopeId))
            {
                return ruleScopeId;
            }
            if (!string.IsNullOrWhiteSpace(resolvedProxyControlExe) && Path.IsPathRooted(resolvedProxyControlExe))
            {
                return resolvedProxyControlExe;
            }
            return !string.IsNullOrWhiteSpace(ruleScopeId) && Path.IsPathRooted(ruleScopeId) ? ruleScopeId : null;
        }

        if (!EssentialRuleConventions.TryGetCoreTarget(ruleId, ruleScopeId, isAppScope: true, out CoreEngineKind targetCore))
        {
            return null;
        }

        string expectedExeName = EssentialRuleConventions.GetCoreExecutableName(targetCore);

        string? ResolveFromCurrentRuntime()
        {
            if (targetCore == activeCore
                && !string.IsNullOrWhiteSpace(activeCoreExePath)
                && Path.IsPathRooted(activeCoreExePath)
                && string.Equals(Path.GetFileName(activeCoreExePath), expectedExeName, StringComparison.OrdinalIgnoreCase))
            {
                return activeCoreExePath;
            }

            return FindSiblingCoreExecutable(activeCoreExePath, expectedExeName)
                ?? FindSiblingCoreExecutable(resolvedProxyControlExe, expectedExeName);
        }

        if (preferCurrentRuntimePaths)
        {
            string? runtimePath = ResolveFromCurrentRuntime();
            if (runtimePath != null)
            {
                return runtimePath;
            }
        }

        if (!string.IsNullOrWhiteSpace(ruleScopeId)
            && Path.IsPathRooted(ruleScopeId)
            && File.Exists(ruleScopeId))
        {
            return ruleScopeId;
        }

        string? fallbackRuntimePath = ResolveFromCurrentRuntime();
        if (fallbackRuntimePath != null)
        {
            return fallbackRuntimePath;
        }

        string? discovered = EssentialRuleConventions.FindCoreExecutable(expectedExeName);
        if (discovered != null)
        {
            return discovered;
        }

        return !string.IsNullOrWhiteSpace(ruleScopeId) && Path.IsPathRooted(ruleScopeId)
            ? ruleScopeId
            : null;
    }

    internal static bool IsProxyControlProcessExecutable(string? exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath)) return false;
        string fileNameNoExt = Path.GetFileNameWithoutExtension(exePath);
        return string.Equals(fileNameNoExt, "ProxyControl", StringComparison.OrdinalIgnoreCase);
    }

    internal static FirewallMode MapProtectionMode(FirewallProtectionMode mode) => mode switch
    {
        FirewallProtectionMode.Normal => FirewallMode.Normal,
        FirewallProtectionMode.BlockAll => FirewallMode.BlockAll,
        FirewallProtectionMode.AllowOutgoing => FirewallMode.AllowOutgoing,
        FirewallProtectionMode.Disabled => FirewallMode.Disabled,
        _ => FirewallMode.Normal
    };

    private static bool IsExplicitProxyControlEssentialRule(PolicyRule r) =>
        string.Equals(r.RuleId, EssentialRuleConventions.ProxyControlRuleId, StringComparison.OrdinalIgnoreCase)
        || (r.ScopeKind == RuleScopeKind.App
            && !string.IsNullOrWhiteSpace(r.ScopeId)
            && IsProxyControlProcessExecutable(r.ScopeId)
            && r.DestinationPattern == "*");

    private static bool IsExplicitCoreEssentialRule(PolicyRule r, CoreEngineKind core)
    {
        if (EssentialRuleConventions.TryGetCoreTarget(r.RuleId, r.ScopeId, r.ScopeKind == RuleScopeKind.App, out CoreEngineKind ec)
            && ec == core)
        {
            return true;
        }

        string coreExeName = EssentialRuleConventions.GetCoreExecutableName(core);
        return r.ScopeKind == RuleScopeKind.App
            && !string.IsNullOrWhiteSpace(r.ScopeId)
            && string.Equals(Path.GetFileName(r.ScopeId.Trim()), coreExeName, StringComparison.OrdinalIgnoreCase)
            && r.DestinationPattern == "*";
    }

    private sealed class FixedTimeProvider(DateTimeOffset localNow) : TimeProvider
    {
        private readonly TimeZoneInfo _tz = TimeZoneInfo.CreateCustomTimeZone("Fixed", localNow.Offset, "Fixed", "Fixed");
        public override DateTimeOffset GetUtcNow() => localNow.ToUniversalTime();
        public override TimeZoneInfo LocalTimeZone => _tz;
    }

    private readonly record struct FirewallActionContext(PolicyEvaluator Evaluator, FirewallProtectionMode ProtectionMode);

    private static bool TryMapDecisionToFirewallAction(
        RouteDecision decision,
        TransportMode effectiveTransport,
        bool supportsProxyProtocol,
        FirewallActionContext context,
        bool isUnresolvedConflict,
        out FirewallRuleAction action,
        out bool isProxyOnlyBypassBlock)
    {
        isProxyOnlyBypassBlock = false;

        if (decision.Action == RouteAction.Block)
        {
            action = FirewallRuleAction.Block;
            return true;
        }

        if (isUnresolvedConflict)
        {
            action = FirewallRuleAction.Block;
            return true;
        }

        if (decision.LanOnly || decision.Action == RouteAction.Direct)
        {
            action = FirewallRuleAction.Allow;
            return true;
        }

        if (!context.Evaluator.IsProxyDecisionValid(decision))
        {
            action = FirewallRuleAction.Block;
            return true;
        }

        if (effectiveTransport == TransportMode.ProxyOnly)
        {
            if (!supportsProxyProtocol)
            {
                action = FirewallRuleAction.Block;
                return true;
            }

            if (context.ProtectionMode == FirewallProtectionMode.AllowOutgoing)
            {
                action = FirewallRuleAction.Block;
                isProxyOnlyBypassBlock = true;
                return true;
            }

            action = FirewallRuleAction.Block;
            return false;
        }

        action = FirewallRuleAction.Allow;
        return true;
    }

    internal static List<FirewallRuleEntryDto> CompileBlockOverlays(PolicyDocument policy, DateTimeOffset? now = null)
    {
        DateTimeOffset effectiveNow = now ?? DateTimeOffset.Now;
        var compiled = new List<FirewallRuleEntryDto>();
        foreach (BlockOverlayEntry o in policy.BlockOverlays)
        {
            if (o.ExpiresAtUtc.HasValue && effectiveNow >= o.ExpiresAtUtc.Value) continue;
            if (o.ScopeKind == RuleScopeKind.Group) continue;
            if (PolicyRuleClassifier.IsProxyOverlay(o)) continue;

            string? resolvedApp = o.ScopeKind == RuleScopeKind.App
                ? (ResolveRuleAppPath(o.ScopeId, policy) ?? o.ScopeId)
                : o.ScopeId;

            compiled.Add(new FirewallRuleEntryDto
            {
                RuleId = o.OverlayId,
                Action = FirewallRuleAction.Block,
                Direction = o.Direction,
                ScopeKind = MapScopeKind(o.ScopeKind),
                AppPathOrId = resolvedApp,
                DestinationPattern = o.DestinationPattern,
                NetworkZone = FirewallNetworkZone.Any,
                IsBlockOverlay = true,
                Reason = WfpPathAndEndpointHelper.AppendDirectionToReason(o.Reason, o.Direction)
            });
        }
        return compiled;
    }

    private static string? ResolveRuleAppPath(string? scopeId, PolicyDocument policy)
    {
        if (string.IsNullOrWhiteSpace(scopeId)) return scopeId;
        string trimmed = scopeId.Trim();
        if (Path.IsPathRooted(trimmed)) return trimmed;

        string targetFileName = trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            ? trimmed
            : trimmed + ".exe";

        AppPolicyEntry? matchedApp = policy.Apps.FirstOrDefault(a =>
            Path.IsPathRooted(a.AppId) && string.Equals(Path.GetFileName(a.AppId), targetFileName, StringComparison.OrdinalIgnoreCase));
        if (matchedApp != null) return matchedApp.AppId;

        string baseCandidate = Path.Combine(AppContext.BaseDirectory, targetFileName);
        if (File.Exists(baseCandidate)) return baseCandidate;

        string coresCandidate = Path.Combine(AppContext.BaseDirectory, "cores", targetFileName);
        if (File.Exists(coresCandidate)) return coresCandidate;

        string? runningPath = ProcessExecutableLocator.TryFindRunningExecutablePath(
            targetFileName,
            msg => System.Diagnostics.Trace.WriteLine(SecretSanitizer.Sanitize($"[FirewallPlanBuilder] {msg}")));
        return !string.IsNullOrWhiteSpace(runningPath) ? runningPath : trimmed;
    }

    private static IPAddress[] ResolveHostAddressesSafe(string host, Func<string, IPAddress[]>? resolver)
    {
        try
        {
            IPAddress[] ips = resolver != null
                ? resolver(host)
                : Dns.GetHostAddresses(host);
            return ips.Distinct().ToArray();
        }
        catch (Exception ex)
        {
            System.Diagnostics.Trace.WriteLine(SecretSanitizer.Sanitize($"[FirewallPlanBuilder] DNS resolution failed for '{host}': {ex.Message}"));
            return Array.Empty<IPAddress>();
        }
    }

    private static string FormatCoreUpstreamDestination(string host, int port)
    {
        string trimmed = host.Trim();
        if (trimmed.Contains('/') && port > 0 && !trimmed.EndsWith($":{port}", StringComparison.Ordinal))
        {
            if (trimmed.Contains(':') && !trimmed.StartsWith("[", StringComparison.Ordinal))
            {
                return $"[{trimmed}]:{port}";
            }
            return $"{trimmed}:{port}";
        }

        if (IPAddress.TryParse(trimmed, out IPAddress? ip)
            && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            return port > 0 ? $"[{ip}]:{port}" : ip.ToString();
        }

        return port > 0 ? $"{trimmed}:{port}" : trimmed;
    }

    private static string? FindSiblingCoreExecutable(string? anchorExePath, string expectedExeName)
    {
        if (string.IsNullOrWhiteSpace(anchorExePath) || !Path.IsPathRooted(anchorExePath))
        {
            return null;
        }

        string? anchorDir = Path.GetDirectoryName(anchorExePath);
        if (string.IsNullOrWhiteSpace(anchorDir))
        {
            return null;
        }

        string direct = Path.Combine(anchorDir, expectedExeName);
        if (File.Exists(direct)) return direct;

        string coresSub = Path.Combine(anchorDir, "cores", expectedExeName);
        if (File.Exists(coresSub)) return coresSub;

        return null;
    }

    internal static (int SocksPort, int HttpPort) ResolveEffectiveCorePorts(PolicyDocument doc, int baseCorePort)
    {
        int localProxyPort = NormalizePort(doc.LocalProxyPort, DefaultLocalProxyPort);
        int localDnsPort = NormalizePort(doc.LocalDnsPort, DefaultLocalDnsPort);
        int desiredHttpPort = baseCorePort >= 65535 ? 10809 : baseCorePort + 1;
        return CorePortResolver.ResolveRuntimePorts(baseCorePort, desiredHttpPort, localProxyPort, localDnsPort);
    }

    internal static int NormalizePort(int port, int fallback) =>
        port is >= 1 and <= 65535 ? port : fallback;

    private static SystemExceptionKind MapSystemException(FirewallSystemException ex) => ex switch
    {
        FirewallSystemException.Dhcp => SystemExceptionKind.Dhcp,
        FirewallSystemException.Dns => SystemExceptionKind.Dns,
        FirewallSystemException.Icmp => SystemExceptionKind.Icmp,
        FirewallSystemException.Ncsi => SystemExceptionKind.Ncsi,
        _ => SystemExceptionKind.Dhcp
    };

    private static FirewallRuleScopeKind MapScopeKind(RuleScopeKind kind) => kind switch
    {
        RuleScopeKind.Global => FirewallRuleScopeKind.Global,
        RuleScopeKind.Group => FirewallRuleScopeKind.Group,
        RuleScopeKind.App => FirewallRuleScopeKind.App,
        _ => FirewallRuleScopeKind.Global
    };
}
