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
    public IReadOnlyList<string>? SystemDohEndpoints { get; init; }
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
        policy = PolicyDocumentSchemaMigrator.Normalize(policy);

        DateTimeOffset effectiveNow = options.Now ?? DateTimeOffset.Now;
        IReadOnlyList<PolicyRule> firewallRules = PolicyDocumentSchemaMigrator.GetNormalizedFirewallRules(policy);
        var rules = new List<FirewallRuleEntryDto>();
        string activeCoreExeName = policy.ActiveCore == CoreEngineKind.Xray ? "xray.exe" : "sing-box.exe";
        string coreAppPath = !string.IsNullOrWhiteSpace(options.ActiveCoreExePath)
            ? options.ActiveCoreExePath!
            : (EssentialRuleConventions.FindCoreExecutable(activeCoreExeName) ?? Path.Combine(AppContext.BaseDirectory, "cores", activeCoreExeName));

        // 15c/16c: Check ANY matching essential rule in KPP 1 FirewallRules (even disabled/blocking) so manually
        // disabled essentials are NEVER silently replaced by hidden auto-essential Allow * or core-upstream/DNS rules.
        bool hasExplicitProxyControlEssential = firewallRules.Any(IsExplicitProxyControlEssentialRule);
        bool hasExplicitActiveCoreEssential = firewallRules.Any(r => IsExplicitCoreEssentialRule(r, policy.ActiveCore));
        bool isProxyControlBlockedOrDisabled = hasExplicitProxyControlEssential
            && !firewallRules.Any(r => IsExplicitProxyControlEssentialRule(r) && r.IsEnabled && r.Decision.Action != RouteAction.Block);
        bool isActiveCoreBlockedOrDisabled = hasExplicitActiveCoreEssential
            && !firewallRules.Any(r => IsExplicitCoreEssentialRule(r, policy.ActiveCore) && r.IsEnabled && r.Decision.Action != RouteAction.Block);

        // Explicit narrow rules for the ACTIVE core to enabled proxy upstream endpoints ONLY (no hidden allow-all!)
        bool hasDomainUpstream = false;
        if (!isActiveCoreBlockedOrDisabled)
        {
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
        }

        // Explicit narrow loopback proxy & DNS endpoint ports
        int localProxyPort = policy.LocalProxyPort is >= 1 and <= 65535
            ? policy.LocalProxyPort
            : DefaultLocalProxyPort;
        int localDnsPort = NormalizePort(policy.LocalDnsPort, DefaultLocalDnsPort);

        string? resolvedProxyControlExe = ResolveProxyControlExePath(firewallRules, options.ProxyControlExePath);
        bool preferCurrentRuntimePaths = !string.IsNullOrWhiteSpace(options.ProxyControlExePath)
            || IsProxyControlProcessExecutable(Environment.ProcessPath);

        bool needsTunDirectBypass = policy.GlobalTransportMode is TransportMode.TunOnly or TransportMode.Mixed;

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
                && (hasDomainUpstream || needsTunDirectBypass)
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
                    Reason = needsTunDirectBypass
                        ? "Auto-essential active core outbound for TUN/Mixed direct-bypass in Default Deny mode (Outbound)"
                        : "Auto-essential active core outbound for domain upstream in Default Deny mode (Outbound)"
                });
            }
        }

        // Loopback local proxy & local DNS endpoint rules:
        // - In AllowOutgoing mode: keep global outbound rules above ProxyOnlyBypassBlock, plus inbound accept for ProxyControl.
        // - In Normal (Default Deny) mode: NEVER emit global loopback Allow; scope strictly to ProxyControl, active core, and allowed apps.
        if (policy.ProtectionMode == FirewallProtectionMode.AllowOutgoing)
        {
            rules.Add(CreateLoopbackAllowRule(
                "loopback-local-proxy",
                TrafficDirection.Outbound,
                appPath: null,
                $"127.0.0.1:{localProxyPort}",
                "Local proxy endpoint (app + final destination re-validated by Network Coordinator, Outbound)"));
            rules.Add(CreateLoopbackAllowRule(
                "loopback-local-dns",
                TrafficDirection.Outbound,
                appPath: null,
                $"127.0.0.1:{localDnsPort}",
                "Local DNS proxy endpoint (Outbound)"));

            if (!isProxyControlBlockedOrDisabled
                && !string.IsNullOrWhiteSpace(resolvedProxyControlExe)
                && Path.IsPathRooted(resolvedProxyControlExe))
            {
                AddProxyControlLoopbackRules(rules, resolvedProxyControlExe!, localProxyPort, localDnsPort, TrafficDirection.Inbound);
            }
        }
        else if (policy.ProtectionMode == FirewallProtectionMode.Normal)
        {
            if (!isProxyControlBlockedOrDisabled
                && !string.IsNullOrWhiteSpace(resolvedProxyControlExe)
                && Path.IsPathRooted(resolvedProxyControlExe))
            {
                AddProxyControlLoopbackRules(rules, resolvedProxyControlExe!, localProxyPort, localDnsPort, TrafficDirection.Both);
            }

            if (!isActiveCoreBlockedOrDisabled
                && !string.IsNullOrWhiteSpace(coreAppPath)
                && Path.IsPathRooted(coreAppPath))
            {
                rules.Add(CreateLoopbackAllowRule(
                    "loopback-local-dns",
                    TrafficDirection.Outbound,
                    coreAppPath,
                    $"127.0.0.1:{localDnsPort}",
                    "Active core access to local DNS proxy endpoint (Outbound)"));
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

                if (!isProxyControlBlockedOrDisabled
                    && !string.IsNullOrWhiteSpace(resolvedProxyControlExe)
                    && Path.IsPathRooted(resolvedProxyControlExe))
                {
                    rules.Add(CreateLoopbackAllowRule(
                        $"loopback-core-mixed{portSuffix}",
                        TrafficDirection.Outbound,
                        resolvedProxyControlExe,
                        $"127.0.0.1:{corePort}",
                        "ProxyControl local forwarding to managed core port (IPv4, Outbound)",
                        isCoreLoopbackRule: true));
                    rules.Add(CreateLoopbackAllowRule(
                        $"loopback-core-mixed-v6{portSuffix}",
                        TrafficDirection.Outbound,
                        resolvedProxyControlExe,
                        $"[::1]:{corePort}",
                        "ProxyControl local forwarding to managed core port (IPv6, Outbound)",
                        isCoreLoopbackRule: true));
                }

                if (!isActiveCoreBlockedOrDisabled
                    && !string.IsNullOrWhiteSpace(coreAppPath)
                    && Path.IsPathRooted(coreAppPath))
                {
                    rules.Add(CreateLoopbackAllowRule(
                        $"loopback-core-accept-v4{portSuffix}",
                        TrafficDirection.Inbound,
                        coreAppPath,
                        $"127.0.0.1:{corePort}",
                        "Managed core inbound accept from ProxyControl on loopback port (IPv4, Inbound)",
                        isCoreLoopbackRule: true));
                    rules.Add(CreateLoopbackAllowRule(
                        $"loopback-core-accept-v6{portSuffix}",
                        TrafficDirection.Inbound,
                        coreAppPath,
                        $"[::1]:{corePort}",
                        "Managed core inbound accept from ProxyControl on loopback port (IPv6, Inbound)",
                        isCoreLoopbackRule: true));
                }
            }
        }

        var loserRuleIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var unresolvedConflictRuleIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        IReadOnlyList<PolicyConflict> conflicts = FirewallEvaluator.DetectConflicts(policy, effectiveNow);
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

        var loopbackAllowedApps = new List<string>();
        var loopbackAllowedAppSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var loopbackInheritApps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var appsWithWildcardOutboundAllow = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var firewallOverlayBlockedOutboundApps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var firewallRuleBlockedOutboundWildcardApps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var appsWithSpecificOutboundFirewallAllow = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        bool isDisabledMode = policy.ProtectionMode == FirewallProtectionMode.Disabled;
        List<FirewallRuleEntryDto> blockOverlayRules = isDisabledMode
            ? new List<FirewallRuleEntryDto>()
            : CompileBlockOverlays(policy, effectiveNow);
        foreach (FirewallRuleEntryDto overlay in blockOverlayRules)
        {
            if (overlay.ScopeKind == FirewallRuleScopeKind.App
                && !string.IsNullOrWhiteSpace(overlay.AppPathOrId)
                && string.Equals((overlay.DestinationPattern ?? "*").Trim(), "*", StringComparison.Ordinal)
                && overlay.Direction != TrafficDirection.Inbound)
            {
                firewallOverlayBlockedOutboundApps.Add(overlay.AppPathOrId!.Trim());
            }
        }

        void ConsiderAppForLoopbackAccess(
            string? appPath,
            RouteDecision decision,
            bool isUnresolvedConflict,
            TrafficDirection direction,
            DestinationMatchKind matchKind,
            bool inheritToChildren)
        {
            if (policy.ProtectionMode != FirewallProtectionMode.Normal) return;
            if (policy.GlobalTransportMode is not (TransportMode.ProxyOnly or TransportMode.Mixed)) return;
            if (string.IsNullOrWhiteSpace(appPath) || !Path.IsPathRooted(appPath)) return;
            if (direction == TrafficDirection.Inbound) return;
            if (isUnresolvedConflict || decision.Action == RouteAction.Block || decision.LanOnly) return;

            string trimmed = appPath!.Trim();
            if (IsProxyControlProcessExecutable(trimmed) || IsManagedCoreExecutable(trimmed)) return;
            if (matchKind != DestinationMatchKind.Any)
            {
                appsWithSpecificOutboundFirewallAllow.Add(trimmed);
            }
            if (inheritToChildren && !isDisabledMode)
            {
                loopbackInheritApps.Add(trimmed);
            }
            if (loopbackAllowedAppSet.Add(trimmed))
            {
                loopbackAllowedApps.Add(trimmed);
            }
        }

        // 16c: WFP (KPP 1) compiles ONLY FirewallRules (never ProxyRules, ListMode, or Apps).
        foreach (PolicyRule r in firewallRules.Where(r => PolicyRuleSchedule.IsActiveAt(r, effectiveNow)))
        {
            if (loserRuleIds.Contains(r.RuleId)) continue;
            if (r.ScopeKind == RuleScopeKind.Group) continue;
            if (PolicyRuleClassifier.IsProxyBlockRule(r)) continue;

            bool isUnresolvedConflict = unresolvedConflictRuleIds.Contains(r.RuleId);

            string? scopeAppPath = r.ScopeKind == RuleScopeKind.App
                ? (ResolveEssentialAppPath(r.RuleId, r.ScopeId, policy.ActiveCore, resolvedProxyControlExe, options.ActiveCoreExePath, preferCurrentRuntimePaths)
                    ?? ResolveRuleAppPath(r.ScopeId))
                : r.ScopeId;

            bool isEssentialRule = IsExplicitProxyControlEssentialRule(r)
                || IsExplicitCoreEssentialRule(r, CoreEngineKind.SingBox)
                || IsExplicitCoreEssentialRule(r, CoreEngineKind.Xray)
                || (r.ScopeKind == RuleScopeKind.App
                    && (IsProxyControlProcessExecutable(scopeAppPath) || IsManagedCoreExecutable(scopeAppPath)));

            if (r.ScopeKind == RuleScopeKind.App
                && r.Decision.Action == RouteAction.Block
                && string.Equals(r.DestinationPattern.Trim(), "*", StringComparison.Ordinal)
                && r.Direction != TrafficDirection.Inbound
                && !string.IsNullOrWhiteSpace(scopeAppPath))
            {
                firewallRuleBlockedOutboundWildcardApps.Add(scopeAppPath!.Trim());
            }

            bool isSelfOrEssential = isEssentialRule
                || (!string.IsNullOrWhiteSpace(r.RuleId) && r.RuleId.StartsWith("auto-essential-", StringComparison.OrdinalIgnoreCase))
                || (!string.IsNullOrWhiteSpace(scopeAppPath) && string.Equals(Path.GetFileName(scopeAppPath), "ProxyControl.exe", StringComparison.OrdinalIgnoreCase));

            bool isHashInvalid = r.ScopeKind == RuleScopeKind.App
                && r.Decision.Action != RouteAction.Block
                && !isSelfOrEssential
                && !string.IsNullOrWhiteSpace(r.ExpectedFileHashSha256)
                && ExecutableHashHelper.VerifyFileHash(scopeAppPath, r.ExpectedFileHashSha256, out _) is FirewallRuleHashStatus.Mismatch or FirewallRuleHashStatus.MissingFile;

            if (r.ScopeKind == RuleScopeKind.App && !isHashInvalid)
            {
                ConsiderAppForLoopbackAccess(scopeAppPath, r.Decision, isUnresolvedConflict, r.Direction, r.MatchKind, r.InheritToChildren);
            }

            // In ProxyOnly + Normal, permitted non-essential outbound/both apps (except LanOnly and narrow IP/CIDR)
            // get ONLY narrow loopback rules to LocalProxyPort/LocalDnsPort and NO broad Allow * / domain bypass in WFP.
            bool isProxyOnlyNormalThirdPartyOutboundAllow =
                policy.ProtectionMode == FirewallProtectionMode.Normal
                && policy.GlobalTransportMode == TransportMode.ProxyOnly
                && !policy.AllowDirectRulesInProxyOnlyMode
                && !isEssentialRule
                && !isUnresolvedConflict
                && r.Decision.Action != RouteAction.Block
                && !r.Decision.LanOnly
                && r.Direction != TrafficDirection.Inbound
                && r.MatchKind is DestinationMatchKind.Any or DestinationMatchKind.ExactDomain or DestinationMatchKind.WildcardDomain;

            if (isProxyOnlyNormalThirdPartyOutboundAllow)
            {
                // Keep the Inbound half of a Both rule in WFP so incoming traffic (e.g. Syncthing/LAN)
                // is still allowed while Outbound stays restricted to the loopback proxy.
                if (r.Direction == TrafficDirection.Both
                    && TryMapFirewallDecisionToAction(
                        r.Decision,
                        policy.GlobalTransportMode,
                        policy.ProtectionMode,
                        isUnresolvedConflict: false,
                        out FirewallRuleAction inboundFwAction,
                        out _))
                {
                    rules.Add(new FirewallRuleEntryDto
                    {
                        RuleId = r.RuleId + "-inbound",
                        Action = inboundFwAction,
                        Direction = TrafficDirection.Inbound,
                        ScopeKind = MapScopeKind(r.ScopeKind),
                        AppPathOrId = scopeAppPath,
                        DestinationPattern = r.DestinationPattern,
                        NetworkZone = FirewallNetworkZone.Any,
                        IsProxyOnlyBypassBlock = false,
                        Reason = $"User rule {r.RuleId} ({r.Decision.Action}, Inbound half of Both)",
                        ExpectedFileHashSha256 = r.ExpectedFileHashSha256,
                        InheritToChildren = !isDisabledMode && r.InheritToChildren
                    });
                }

                continue;
            }

            if (!TryMapFirewallDecisionToAction(
                r.Decision,
                policy.GlobalTransportMode,
                policy.ProtectionMode,
                isUnresolvedConflict: isUnresolvedConflict,
                out FirewallRuleAction ruleFwAction,
                out bool ruleProxyOnlyBypassBlock))
            {
                continue;
            }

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
                Reason = $"User rule {r.RuleId} ({r.Decision.Action}, {r.Direction})",
                ExpectedFileHashSha256 = r.ExpectedFileHashSha256,
                InheritToChildren = !isDisabledMode && r.InheritToChildren
            });

            if (r.ScopeKind == RuleScopeKind.App
                && ruleFwAction == FirewallRuleAction.Allow
                && !r.Decision.LanOnly
                && r.Direction != TrafficDirection.Inbound
                && string.Equals(r.DestinationPattern.Trim(), "*", StringComparison.Ordinal)
                && !string.IsNullOrWhiteSpace(scopeAppPath))
            {
                appsWithWildcardOutboundAllow.Add(scopeAppPath!.Trim());
            }
        }

        if (policy.ProtectionMode == FirewallProtectionMode.Normal)
        {
            int appLoopbackIdx = 0;
            foreach (string allowedAppPath in loopbackAllowedApps)
            {
                bool blockedWithoutNarrowOverride = firewallOverlayBlockedOutboundApps.Contains(allowedAppPath)
                    || (firewallRuleBlockedOutboundWildcardApps.Contains(allowedAppPath)
                        && !appsWithSpecificOutboundFirewallAllow.Contains(allowedAppPath));
                if (blockedWithoutNarrowOverride || appsWithWildcardOutboundAllow.Contains(allowedAppPath))
                {
                    continue;
                }

                AddAppLoopbackQuad(rules, appLoopbackIdx, allowedAppPath, localProxyPort, localDnsPort, loopbackInheritApps.Contains(allowedAppPath));
                appLoopbackIdx++;
            }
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
        List<string> allowedDohEndpoints = CollectAllowedDohEndpoints(policy, options);

        return new FirewallPlanDto
        {
            Generation = policy.Generation,
            PolicyId = policy.PolicyId,
            ProtectionMode = MapProtectionMode(policy.ProtectionMode),
            AllowLocalTraffic = policy.AllowLocalTraffic,
            SimulateFailureForTest = options.SimulateFailure,
            EnabledSystemExceptions = resolvedExceptions,
            SvchostExePath = WfpFilterPlanCompiler.ResolveSystem32SvchostPath(),
            PingExePath = WfpFilterPlanCompiler.ResolveSystem32PingPath(),
            DnsAllowedAppPaths = dnsAllowedAppPaths,
            AllowedDohEndpoints = allowedDohEndpoints,
            Rules = rules,
            BlockOverlayRules = blockOverlayRules
        };
    }

    private static readonly IReadOnlyDictionary<string, string[]> KnownDohProviderIps =
        new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase)
        {
            ["dns.google"] = new[] { "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844" },
            ["cloudflare-dns.com"] = new[] { "104.16.248.249", "104.16.249.249", "1.1.1.1", "1.0.0.1", "2606:4700::6810:f8f9", "2606:4700::6810:f9f9", "2606:4700:4700::1111", "2606:4700:4700::1001" },
            ["dns.cloudflare.com"] = new[] { "104.16.248.249", "104.16.249.249", "1.1.1.1", "1.0.0.1", "2606:4700::6810:f8f9", "2606:4700::6810:f9f9", "2606:4700:4700::1111", "2606:4700:4700::1001" },
            ["dns.quad9.net"] = new[] { "9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9" },
            ["doh.opendns.com"] = new[] { "208.67.222.222", "208.67.220.220", "208.67.222.220", "208.67.220.222" },
            ["dns.opendns.com"] = new[] { "208.67.222.222", "208.67.220.220", "208.67.222.220", "208.67.220.222" }
        };

    internal static List<string> CollectAllowedDohEndpoints(PolicyDocument policy, FirewallPlanBuildOptions options)
    {
        var result = new List<string>();
        bool hasSystemDoh = policy.ProtectionMode == FirewallProtectionMode.Normal
            && options.SystemDohEndpoints is { Count: > 0 };
        if (!policy.EnableDoh && !hasSystemDoh)
        {
            return result;
        }

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void TryAddEndpoint(IPAddress ip, byte? prefix, int port)
        {
            if (policy.DisableIpv6Dns && ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
            {
                return;
            }

            int effectivePort = port is >= 1 and <= 65535 ? port : 443;
            string target = prefix.HasValue ? $"{ip}/{prefix.Value}" : ip.ToString();
            string formatted = FormatCoreUpstreamDestination(target, effectivePort);
            if (seen.Add(formatted))
            {
                result.Add(formatted);
            }
        }

        void AddHostOrIp(string? hostOrEndpoint, int defaultPort)
        {
            if (string.IsNullOrWhiteSpace(hostOrEndpoint)) return;
            string trimmed = hostOrEndpoint.Trim();

            if (WfpFilterPlanCompiler.TryParseEndpointOrCidr(trimmed, out IPAddress? parsedIp, out byte? prefix, out ushort? parsedPort)
                && parsedIp != null)
            {
                TryAddEndpoint(parsedIp, prefix, parsedPort ?? defaultPort);
                return;
            }

            if (KnownDohProviderIps.TryGetValue(trimmed, out string[]? staticIps))
            {
                foreach (string rawIp in staticIps)
                {
                    if (IPAddress.TryParse(rawIp, out IPAddress? knownIp))
                    {
                        TryAddEndpoint(knownIp, prefix: null, defaultPort);
                    }
                }
            }

            foreach (IPAddress resolvedIp in ResolveHostAddressesSafe(trimmed, options.HostResolver))
            {
                TryAddEndpoint(resolvedIp, prefix: null, defaultPort);
            }
        }

        if (policy.EnableDoh)
        {
            if (WfpPathAndEndpointHelper.TryParseDohEndpoint(policy.DohEndpoint, out string dohHost, out int dohPort, out _))
            {
                AddHostOrIp(dohHost, dohPort);
            }

            string bootstrapServer = string.IsNullOrWhiteSpace(policy.BootstrapDnsServer)
                ? "1.1.1.1"
                : policy.BootstrapDnsServer.Trim();
            AddHostOrIp(bootstrapServer, 443);
        }

        if (hasSystemDoh)
        {
            foreach (string endpoint in options.SystemDohEndpoints!)
            {
                AddHostOrIp(endpoint, 443);
            }
        }

        return result;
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

        IReadOnlyList<PolicyRule> firewallRules = PolicyDocumentSchemaMigrator.GetNormalizedFirewallRules(policy);

        List<PolicyRule> pcRules = firewallRules.Where(IsExplicitProxyControlEssentialRule).ToList();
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
            List<PolicyRule> coreRules = firewallRules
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

    private static bool IsManagedCoreExecutable(string? exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath)) return false;
        string fileName = Path.GetFileName(exePath.Trim());
        return string.Equals(fileName, "sing-box.exe", StringComparison.OrdinalIgnoreCase)
            || string.Equals(fileName, "xray.exe", StringComparison.OrdinalIgnoreCase);
    }

    private static string? ResolveProxyControlExePath(IReadOnlyList<PolicyRule> firewallRules, string? explicitPath)
    {
        if (!string.IsNullOrWhiteSpace(explicitPath))
        {
            return explicitPath;
        }

        string? currentProcessPath = Environment.ProcessPath;
        if (IsProxyControlProcessExecutable(currentProcessPath))
        {
            return currentProcessPath;
        }

        string? configuredEssentialPath = firewallRules
            .FirstOrDefault(r => IsExplicitProxyControlEssentialRule(r)
                && !string.IsNullOrWhiteSpace(r.ScopeId)
                && Path.IsPathRooted(r.ScopeId))
            ?.ScopeId;
        if (!string.IsNullOrWhiteSpace(configuredEssentialPath))
        {
            return configuredEssentialPath;
        }

        return currentProcessPath;
    }

    private static void AddAppLoopbackQuad(
        List<FirewallRuleEntryDto> rules,
        int appLoopbackIdx,
        string allowedAppPath,
        int localProxyPort,
        int localDnsPort,
        bool inheritToChildren = false)
    {
        rules.Add(CreateLoopbackAllowRule(
            $"loopback-local-proxy-app-{appLoopbackIdx}",
            TrafficDirection.Outbound,
            allowedAppPath,
            $"127.0.0.1:{localProxyPort}",
            "Allowed app access to local proxy endpoint (IPv4, Outbound)",
            inheritToChildren: inheritToChildren));
        rules.Add(CreateLoopbackAllowRule(
            $"loopback-local-proxy-app-v6-{appLoopbackIdx}",
            TrafficDirection.Outbound,
            allowedAppPath,
            $"[::1]:{localProxyPort}",
            "Allowed app access to local proxy endpoint (IPv6, Outbound)",
            inheritToChildren: inheritToChildren));
        rules.Add(CreateLoopbackAllowRule(
            $"loopback-local-dns-app-{appLoopbackIdx}",
            TrafficDirection.Outbound,
            allowedAppPath,
            $"127.0.0.1:{localDnsPort}",
            "Allowed app access to local DNS proxy endpoint (IPv4, Outbound)",
            inheritToChildren: inheritToChildren));
        rules.Add(CreateLoopbackAllowRule(
            $"loopback-local-dns-app-v6-{appLoopbackIdx}",
            TrafficDirection.Outbound,
            allowedAppPath,
            $"[::1]:{localDnsPort}",
            "Allowed app access to local DNS proxy endpoint (IPv6, Outbound)",
            inheritToChildren: inheritToChildren));
    }

    private static FirewallRuleEntryDto CreateLoopbackAllowRule(
        string ruleId,
        TrafficDirection direction,
        string? appPath,
        string destinationPattern,
        string reason,
        bool isCoreLoopbackRule = false,
        bool inheritToChildren = false) =>
        new()
        {
            RuleId = ruleId,
            Action = FirewallRuleAction.Allow,
            Direction = direction,
            ScopeKind = string.IsNullOrWhiteSpace(appPath) ? FirewallRuleScopeKind.Global : FirewallRuleScopeKind.App,
            AppPathOrId = string.IsNullOrWhiteSpace(appPath) ? null : appPath,
            DestinationPattern = destinationPattern,
            NetworkZone = FirewallNetworkZone.Loopback,
            IsLoopbackProxyRule = true,
            IsCoreLoopbackRule = isCoreLoopbackRule,
            InheritToChildren = inheritToChildren,
            Reason = reason
        };

    private static void AddProxyControlLoopbackRules(
        List<FirewallRuleEntryDto> rules,
        string proxyControlExePath,
        int localProxyPort,
        int localDnsPort,
        TrafficDirection direction)
    {
        bool inboundOnly = direction == TrafficDirection.Inbound;
        rules.Add(CreateLoopbackAllowRule(
            inboundOnly ? "loopback-local-proxy-accept" : "loopback-local-proxy",
            direction,
            proxyControlExePath,
            $"127.0.0.1:{localProxyPort}",
            $"ProxyControl local proxy loopback endpoint (IPv4, {direction})"));
        rules.Add(CreateLoopbackAllowRule(
            inboundOnly ? "loopback-local-proxy-accept-v6" : "loopback-local-proxy-v6",
            direction,
            proxyControlExePath,
            $"[::1]:{localProxyPort}",
            $"ProxyControl local proxy loopback endpoint (IPv6, {direction})"));
        rules.Add(CreateLoopbackAllowRule(
            inboundOnly ? "loopback-local-dns-accept" : "loopback-local-dns-proxy",
            direction,
            proxyControlExePath,
            $"127.0.0.1:{localDnsPort}",
            $"ProxyControl local DNS loopback endpoint (IPv4, {direction})"));
        rules.Add(CreateLoopbackAllowRule(
            inboundOnly ? "loopback-local-dns-accept-v6" : "loopback-local-dns-proxy-v6",
            direction,
            proxyControlExePath,
            $"[::1]:{localDnsPort}",
            $"ProxyControl local DNS loopback endpoint (IPv6, {direction})"));
    }

    internal static FirewallMode MapProtectionMode(FirewallProtectionMode mode) => mode switch
    {
        FirewallProtectionMode.Normal => FirewallMode.Normal,
        FirewallProtectionMode.BlockAll => FirewallMode.BlockAll,
        FirewallProtectionMode.AllowOutgoing => FirewallMode.AllowOutgoing,
        FirewallProtectionMode.Disabled => FirewallMode.Disabled,
        FirewallProtectionMode.Minimal => FirewallMode.Minimal,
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

    private static bool TryMapFirewallDecisionToAction(
        RouteDecision decision,
        TransportMode globalTransportMode,
        FirewallProtectionMode protectionMode,
        bool isUnresolvedConflict,
        out FirewallRuleAction action,
        out bool isProxyOnlyBypassBlock)
    {
        isProxyOnlyBypassBlock = false;

        if (decision.Action == RouteAction.Block || isUnresolvedConflict)
        {
            action = FirewallRuleAction.Block;
            return true;
        }

        if (decision.LanOnly || decision.Action == RouteAction.Direct)
        {
            action = FirewallRuleAction.Allow;
            return true;
        }

        if (globalTransportMode == TransportMode.ProxyOnly && protectionMode == FirewallProtectionMode.AllowOutgoing)
        {
            action = FirewallRuleAction.Block;
            isProxyOnlyBypassBlock = true;
            return true;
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
                ? (ResolveRuleAppPath(o.ScopeId) ?? o.ScopeId)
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

    private static string? ResolveRuleAppPath(string? scopeId)
    {
        if (string.IsNullOrWhiteSpace(scopeId)) return scopeId;
        string trimmed = scopeId.Trim();
        if (Path.IsPathRooted(trimmed)) return trimmed;

        string targetFileName = trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            ? trimmed
            : trimmed + ".exe";

        string baseCandidate = Path.Combine(AppContext.BaseDirectory, targetFileName);
        if (File.Exists(baseCandidate)) return baseCandidate;

        string coresCandidate = Path.Combine(AppContext.BaseDirectory, "cores", targetFileName);
        if (File.Exists(coresCandidate)) return coresCandidate;

        string? runningPath = ProcessExecutableLocator.TryFindRunningExecutablePath(
            targetFileName,
            msg => System.Diagnostics.Trace.WriteLine(SecretSanitizer.Sanitize($"[FirewallPlanBuilder] {msg}")));
        return !string.IsNullOrWhiteSpace(runningPath) ? runningPath : trimmed;
    }

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, (DateTimeOffset ExpiresUtc, IPAddress[] Ips)> DefaultDnsCache =
        new(StringComparer.OrdinalIgnoreCase);

    private static IPAddress[] ResolveHostAddressesSafe(string host, Func<string, IPAddress[]>? resolver)
    {
        if (resolver != null)
        {
            try
            {
                return resolver(host).Distinct().ToArray();
            }
            catch (Exception ex)
            {
                System.Diagnostics.Trace.WriteLine(SecretSanitizer.Sanitize($"[FirewallPlanBuilder] DNS resolution failed for '{host}': {ex.Message}"));
                return Array.Empty<IPAddress>();
            }
        }

        string key = host.Trim();
        if (DefaultDnsCache.TryGetValue(key, out var cached) && DateTimeOffset.UtcNow < cached.ExpiresUtc)
        {
            return cached.Ips;
        }

        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(1200));
            Task<IPAddress[]> resolveTask = Dns.GetHostAddressesAsync(key, cts.Token);
            IPAddress[] ips = resolveTask.GetAwaiter().GetResult().Distinct().ToArray();
            DefaultDnsCache[key] = (DateTimeOffset.UtcNow.AddSeconds(ips.Length > 0 ? 60 : 10), ips);
            return ips;
        }
        catch (Exception ex)
        {
            System.Diagnostics.Trace.WriteLine(SecretSanitizer.Sanitize($"[FirewallPlanBuilder] DNS resolution failed for '{host}': {ex.Message}"));
            if (cached.Ips is { Length: > 0 })
            {
                return cached.Ips;
            }
            DefaultDnsCache[key] = (DateTimeOffset.UtcNow.AddSeconds(10), Array.Empty<IPAddress>());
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
