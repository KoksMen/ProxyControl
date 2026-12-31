using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using ProxyControl.Contracts;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.ViewModels;

namespace ProxyControl.Services;

/// <summary>
/// Input snapshot from the UI layer used to compile a <see cref="PolicyDocument"/> without touching UI collections off-thread.
/// </summary>
public sealed record UiPolicySyncInput(
    FirewallMode SelectedFirewallMode,
    ProxyRoutingMode RoutingMode,
    int LocalProxyPort,
    bool UseImmediateRuleReapplyV350,
    CoreEngineKind ActiveCoreEngine,
    int LocalDnsPort,
    string? SelectedBlackListProfileId = null);

/// <summary>
/// Extracted UI indicator state from a coordinator <see cref="PolicyStateEnvelopeDto"/>.
/// </summary>
public sealed record UiEnvelopeSyncState(
    CoreEngineKind ActiveCore,
    string? DefaultProxyProfileId,
    RuleMode ListMode,
    ProxyRoutingMode DocumentRoutingMode,
    bool ShouldApplyRoutingMode,
    FirewallMode FirewallMode,
    bool AllowSystemDhcp,
    bool AllowSystemDns,
    bool HasPendingRestart,
    bool IsActivePolicyTun,
    ProxyRoutingMode ActiveRoutingMode);

/// <summary>
/// Pure, testable bidirectional synchronization between UI state (<see cref="AppConfig"/> / <see cref="ProxyItem"/>)
/// and coordinator <see cref="PolicyDocument"/> / <see cref="PolicyStateEnvelopeDto"/>.
/// </summary>
public sealed class UiPolicySynchronizer
{
    public static readonly JsonSerializerOptions CoordinatorJsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() }
    };

    public static void CancelAndDisposeCts(ref CancellationTokenSource? field, CancellationTokenSource? replacement = null)
    {
        CancellationTokenSource? prev = Interlocked.Exchange(ref field, replacement);
        if (prev == null) return;
        try
        {
            prev.Cancel();
        }
        catch (ObjectDisposedException ex)
        {
            AppLoggerService.Instance.Debug("Cancellation", $"CTS already disposed during cancel: {ex.Message}");
        }
        try
        {
            prev.Dispose();
        }
        catch (ObjectDisposedException ex)
        {
            AppLoggerService.Instance.Debug("Cancellation", $"CTS already disposed during dispose: {ex.Message}");
        }
    }

    public static PolicyDocument DeserializePolicyDocument(string? primaryJson, string? fallbackJson = null)
    {
        string? rawJson = !string.IsNullOrWhiteSpace(primaryJson) ? primaryJson : fallbackJson;
        if (string.IsNullOrWhiteSpace(rawJson))
        {
            return PolicyDocument.CreateEmpty();
        }

        PolicyDocument? doc = JsonSerializer.Deserialize<PolicyDocument>(rawJson, CoordinatorJsonOptions);
        return doc == null
            ? PolicyDocument.CreateEmpty()
            : PolicyDocumentSchemaMigrator.Normalize(doc);
    }

    public static FirewallProtectionMode MapToProtectionMode(FirewallMode mode) => mode switch
    {
        FirewallMode.Normal => FirewallProtectionMode.Normal,
        FirewallMode.AllowOutgoing => FirewallProtectionMode.AllowOutgoing,
        FirewallMode.BlockAll => FirewallProtectionMode.BlockAll,
        FirewallMode.Disabled => FirewallProtectionMode.Disabled,
        FirewallMode.Minimal => FirewallProtectionMode.Minimal,
        _ => FirewallProtectionMode.Normal
    };

    public static FirewallMode MapToFirewallMode(FirewallProtectionMode mode) => mode switch
    {
        FirewallProtectionMode.Normal => FirewallMode.Normal,
        FirewallProtectionMode.AllowOutgoing => FirewallMode.AllowOutgoing,
        FirewallProtectionMode.BlockAll => FirewallMode.BlockAll,
        FirewallProtectionMode.Disabled => FirewallMode.Disabled,
        FirewallProtectionMode.Minimal => FirewallMode.Minimal,
        _ => FirewallMode.Normal
    };

    public static ProxyRoutingMode MapToRoutingMode(TransportMode transportMode) => transportMode switch
    {
        TransportMode.TunOnly => ProxyRoutingMode.Tun,
        TransportMode.Mixed => ProxyRoutingMode.Mixed,
        _ => ProxyRoutingMode.SystemProxy
    };

    public static TransportMode MapToTransportMode(ProxyRoutingMode routingMode) => routingMode switch
    {
        ProxyRoutingMode.Tun => TransportMode.TunOnly,
        ProxyRoutingMode.Mixed => TransportMode.Mixed,
        _ => TransportMode.ProxyOnly
    };

    public static bool UsesTun(ProxyRoutingMode mode) => mode is ProxyRoutingMode.Tun or ProxyRoutingMode.Mixed;

    public static string? ResolveEffectiveDefaultProxyId(AppConfig config, string? selectedBlackListProfileId = null) =>
        selectedBlackListProfileId ?? config.DefaultProxyProfileId ?? config.BlackListSelectedProxyId?.ToString();

    public static string BuildExpandedRuleKey(string? app, string? pattern) =>
        $"{(app ?? string.Empty).Trim().ToLowerInvariant()}|{(pattern ?? string.Empty).Trim().ToLowerInvariant()}";

    public static string NormalizeUiHostPattern(string? rawHost)
    {
        string pattern = (rawHost ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(pattern) || pattern == "*") return "*";
        if (Uri.TryCreate(pattern, UriKind.Absolute, out Uri? uri) && !string.IsNullOrWhiteSpace(uri.Host))
        {
            return uri.Host;
        }
        int slash = pattern.IndexOf('/');
        if (slash > 0 && !IPAddress.TryParse(pattern[..slash], out _))
        {
            pattern = pattern[..slash];
        }
        return pattern;
    }

    public static List<string> SplitRuleTokens(string? raw, string fallback)
    {
        var tokens = (raw ?? string.Empty)
            .Split(new[] { ';', ',' }, StringSplitOptions.RemoveEmptyEntries)
            .Select(s => s.Trim())
            .Where(s => !string.IsNullOrEmpty(s))
            .ToList();
        if (tokens.Count == 0)
        {
            tokens.Add(fallback);
        }
        return tokens;
    }

    public static bool IsValidLanOnlyPattern(string? rawPattern)
    {
        var tokens = (rawPattern ?? string.Empty)
            .Split(new[] { ';', ',' }, StringSplitOptions.RemoveEmptyEntries)
            .Select(s => s.Trim())
            .Where(s => !string.IsNullOrEmpty(s))
            .ToList();
        if (tokens.Count == 0)
        {
            return true;
        }

        foreach (string token in tokens)
        {
            if (token == "*") continue;
            if (WfpFilterPlanCompiler.TryParseEndpointOrCidr(token, out IPAddress? parsedIp, out byte? prefix, out _)
                && !WfpFilterPlanCompiler.IsLanRange(parsedIp!, prefix))
            {
                return false;
            }
        }
        return true;
    }

    public static TimeSpan? ParseTime(string? t)
    {
        if (string.IsNullOrWhiteSpace(t)) return null;
        if (TimeSpan.TryParseExact(t.Trim(), new[] { @"hh\:mm", @"h\:mm", @"hh\:mm\:ss" }, CultureInfo.InvariantCulture, out var ts))
            return ts;
        if (TimeSpan.TryParse(t.Trim(), CultureInfo.InvariantCulture, out ts))
            return ts;
        return null;
    }

    public static TrafficDirection ToTrafficDirection(BlockDirection dir) => dir switch
    {
        BlockDirection.Inbound => TrafficDirection.Inbound,
        BlockDirection.Outbound => TrafficDirection.Outbound,
        _ => TrafficDirection.Both
    };

    public static BlockDirection ToBlockDirection(TrafficDirection dir) => dir switch
    {
        TrafficDirection.Inbound => BlockDirection.Inbound,
        TrafficDirection.Outbound => BlockDirection.Outbound,
        _ => BlockDirection.Both
    };

    private static bool IsSelfProxyControlRule(string? ruleId, string? scopeId)
    {
        if (string.Equals(ruleId, EssentialRuleConventions.ProxyControlRuleId, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string? currentProcessPath = Environment.ProcessPath;
        if (!string.IsNullOrWhiteSpace(currentProcessPath) && !string.IsNullOrWhiteSpace(scopeId))
        {
            return string.Equals(scopeId.Trim(), currentProcessPath.Trim(), StringComparison.OrdinalIgnoreCase);
        }

        return false;
    }

    public static bool EnsureMissingFirewallRuleHashes(
        AppConfig config,
        Func<string, string?>? computeSha256 = null)
    {
        ArgumentNullException.ThrowIfNull(config);
        if (config.FirewallRules == null || config.FirewallRules.Count == 0)
        {
            return false;
        }

        Func<string, string?> hashFn = computeSha256 ?? ExecutableHashHelper.ComputeSha256Safe;
        bool changed = false;

        foreach (SavedFirewallRule rule in config.FirewallRules)
        {
            if (rule == null
                || !string.Equals(rule.ScopeKind, "App", StringComparison.OrdinalIgnoreCase)
                || string.IsNullOrWhiteSpace(rule.ScopeId))
            {
                continue;
            }

            bool isSelfRule = IsSelfProxyControlRule(rule.RuleId, rule.ScopeId);
            if (!isSelfRule && !string.IsNullOrWhiteSpace(rule.ExpectedFileHashSha256))
            {
                continue;
            }

            string scopePath = rule.ScopeId.Trim();
            if (!AppPathMatcher.IsRootedPath(scopePath))
            {
                continue;
            }

            string? computed = hashFn(scopePath);
            if (!string.IsNullOrWhiteSpace(computed))
            {
                string normalized = ExecutableHashHelper.NormalizeSha256(computed) ?? computed;
                if (!string.Equals(rule.ExpectedFileHashSha256, normalized, StringComparison.OrdinalIgnoreCase))
                {
                    rule.ExpectedFileHashSha256 = normalized;
                    changed = true;
                }
            }
        }

        return changed;
    }

    public static bool EnsureMissingFirewallRuleHashes(
        PolicyDocument doc,
        out PolicyDocument updatedDoc,
        Func<string, string?>? computeSha256 = null)
    {
        ArgumentNullException.ThrowIfNull(doc);
        IReadOnlyList<PolicyRule> firewallRules = doc.FirewallRules ?? Array.Empty<PolicyRule>();
        if (firewallRules.Count == 0)
        {
            updatedDoc = doc;
            return false;
        }

        Func<string, string?> hashFn = computeSha256 ?? ExecutableHashHelper.ComputeSha256Safe;
        bool changed = false;
        var nextRules = new List<PolicyRule>(firewallRules.Count);

        foreach (PolicyRule rule in firewallRules)
        {
            bool isSelfRule = IsSelfProxyControlRule(rule.RuleId, rule.ScopeId);
            if ((isSelfRule || string.IsNullOrWhiteSpace(rule.ExpectedFileHashSha256))
                && rule.ScopeKind == RuleScopeKind.App
                && !string.IsNullOrWhiteSpace(rule.ScopeId)
                && AppPathMatcher.IsRootedPath(rule.ScopeId.Trim()))
            {
                string? computed = hashFn(rule.ScopeId.Trim());
                if (!string.IsNullOrWhiteSpace(computed))
                {
                    string normalized = ExecutableHashHelper.NormalizeSha256(computed) ?? computed;
                    if (!string.Equals(rule.ExpectedFileHashSha256, normalized, StringComparison.OrdinalIgnoreCase))
                    {
                        nextRules.Add(rule with
                        {
                            ExpectedFileHashSha256 = normalized
                        });
                        changed = true;
                        continue;
                    }
                }
            }

            nextRules.Add(rule);
        }

        updatedDoc = changed
            ? doc with { FirewallRules = nextRules }
            : doc;
        return changed;
    }

    public PolicyDocument BuildPolicyDocumentFromUi(
        PolicyDocument baseDoc,
        AppConfig config,
        IReadOnlyList<ProxyItem> proxies,
        UiPolicySyncInput input)
    {
        ArgumentNullException.ThrowIfNull(baseDoc);
        ArgumentNullException.ThrowIfNull(config);
        ArgumentNullException.ThrowIfNull(proxies);
        ArgumentNullException.ThrowIfNull(input);

        bool hasLegacyMixedRules = (baseDoc.FirewallRules is not { Count: > 0 })
            && (baseDoc.ProxyRules is not { Count: > 0 })
            && baseDoc.Rules is { Count: > 0 };
        PolicyDocument normalizedBase = PolicyDocumentSchemaMigrator.Normalize(baseDoc);
        var baseProfileMap = normalizedBase.Profiles.ToDictionary(p => p.ProfileId, StringComparer.OrdinalIgnoreCase);
        var mappedProfiles = proxies.Where(p => !p.IsSubscription).Select(p =>
        {
            if (baseProfileMap.TryGetValue(p.Id, out ProxyProfile? existing)
                && (!string.IsNullOrEmpty(existing.SubscriptionId)
                    || existing.Protocol is not (ProfileProtocol.Http or ProfileProtocol.Https or ProfileProtocol.Socks5)))
            {
                return existing with { IsEnabled = p.IsEnabled, IsPinned = p.IsPinned };
            }

            return new ProxyProfile(
                ProfileId: p.Id,
                Name: p.Name ?? p.Endpoint,
                Protocol: p.Type == ProxyType.Socks5
                    ? ProfileProtocol.Socks5
                    : (p.UseTls || p.UseSsl ? ProfileProtocol.Https : ProfileProtocol.Http),
                Host: p.IpAddress ?? string.Empty,
                Port: p.Port,
                IsEnabled: p.IsEnabled,
                Username: p.Username,
                Password: p.Password,
                UseTls: p.UseTls || p.UseSsl,
                SubscriptionId: p.SubscriptionId,
                IsPinned: p.IsPinned);
        }).ToList();

        var mergedProfiles = new List<ProxyProfile>(mappedProfiles);
        var mappedIds = new HashSet<string>(mappedProfiles.Select(p => p.ProfileId), StringComparer.OrdinalIgnoreCase);
        foreach (ProxyProfile existing in normalizedBase.Profiles)
        {
            if (!mappedIds.Contains(existing.ProfileId))
            {
                mergedProfiles.Add(existing);
            }
        }

        string? uiSelectedId = ResolveEffectiveDefaultProxyId(config, input.SelectedBlackListProfileId);
        bool uiSelectedValid = !string.IsNullOrWhiteSpace(uiSelectedId)
            && mergedProfiles.Any(p =>
                p.IsEnabled
                && (string.IsNullOrEmpty(p.SubscriptionId) || p.IsPinned)
                && string.Equals(p.ProfileId, uiSelectedId, StringComparison.OrdinalIgnoreCase));

        string? defaultProxyId = uiSelectedValid ? uiSelectedId : null;

        var activeUiRules = config.CurrentMode == RuleMode.BlackList
            ? config.BlackListRules
            : config.WhiteListRules;

        var mappedProxyRules = new List<PolicyRule>();
        var mappedFirewallRules = new List<PolicyRule>();
        var seenRuleIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (TrafficRule r in activeUiRules.Where(r => r.IsEnabled))
        {
            RouteDecision decision = r.Action switch
            {
                RuleAction.Block => new RouteDecision(RouteAction.Block),
                RuleAction.Direct => new RouteDecision(RouteAction.Direct),
                _ => new RouteDecision(RouteAction.Proxy, string.IsNullOrWhiteSpace(r.ProxyId) ? defaultProxyId : r.ProxyId)
            };

            var apps = (r.TargetApps != null && r.TargetApps.Count > 0)
                ? r.TargetApps.Where(a => !string.IsNullOrWhiteSpace(a)).ToList()
                : new List<string> { "*" };
            var hosts = (r.TargetHosts != null && r.TargetHosts.Count > 0)
                ? r.TargetHosts.Where(h => !string.IsNullOrWhiteSpace(h)).ToList()
                : new List<string> { "*" };

            TimeSpan? scheduleStart = r.ScheduleStart ?? ParseTime(r.TimeStart);
            TimeSpan? scheduleEnd = r.ScheduleEnd ?? ParseTime(r.TimeEnd);
            IReadOnlyList<DayOfWeek>? scheduleDays = r.ScheduleDays is { Length: > 0 }
                ? r.ScheduleDays.ToArray()
                : null;

            foreach (string app in apps)
            {
                bool isGlobal = string.IsNullOrWhiteSpace(app) || app.Trim() == "*";
                foreach (string host in hosts)
                {
                    string pattern = NormalizeUiHostPattern(host);
                    DestinationMatchKind matchKind = pattern == "*"
                        ? DestinationMatchKind.Any
                        : WfpFilterPlanCompiler.TryParseEndpointOrCidr(pattern, out _, out var cidrPrefix, out _)
                            ? (cidrPrefix.HasValue ? DestinationMatchKind.Cidr : DestinationMatchKind.ExactIp)
                            : (pattern.StartsWith("*.", StringComparison.Ordinal)
                                ? DestinationMatchKind.WildcardDomain
                                : DestinationMatchKind.ExactDomain);

                    string? scopeTarget = isGlobal
                        ? null
                        : (FirewallMonitorViewModel.ResolveProcessPath(app.Trim(), null) ?? app.Trim());

                    bool isExpanded = !(apps.Count == 1 && hosts.Count == 1);
                    string stableRuleId = !isExpanded
                        ? $"ui-{config.CurrentMode}-{r.Id}"
                        : $"ui-{config.CurrentMode}-{r.Id}-{app.Trim().ToLowerInvariant()}-{pattern.ToLowerInvariant()}";

                    if (!seenRuleIds.Add(stableRuleId))
                    {
                        continue;
                    }

                    string expandedKey = BuildExpandedRuleKey(app, pattern);
                    BlockDirection rowDirection = isExpanded && r.ExpandedDirections != null && r.ExpandedDirections.TryGetValue(expandedKey, out BlockDirection overrideDirection)
                        ? overrideDirection
                        : r.BlockDirection;

                    mappedProxyRules.Add(new PolicyRule(
                        RuleId: stableRuleId,
                        ScopeKind: isGlobal ? RuleScopeKind.Global : RuleScopeKind.App,
                        ScopeId: scopeTarget,
                        MatchKind: matchKind,
                        DestinationPattern: pattern,
                        Decision: decision,
                        IsEnabled: true,
                        IsScheduleEnabled: r.IsScheduleEnabled,
                        ScheduleStart: scheduleStart,
                        ScheduleEnd: scheduleEnd,
                        ScheduleDays: scheduleDays,
                        ExpiresAtUtc: r.ExpiresAtUtc ?? r.ExpiresAt,
                        Direction: ToTrafficDirection(rowDirection),
                        Origin: PolicyRuleOrigin.Proxy,
                        InheritToChildren: r.InheritToChildren,
                        ExpirationMode: r.ExpirationMode));
                }
            }
        }

        // Always recompute GlobalDefaultRoute from the current UI list mode and default proxy
        // so switching BlackList <-> WhiteList never sticks on a stale GlobalDefaultRoute when Apps is non-empty.
        RouteDecision? uiGlobalDefault = config.CurrentMode == RuleMode.BlackList
            ? (!string.IsNullOrWhiteSpace(defaultProxyId)
                ? new RouteDecision(RouteAction.Proxy, defaultProxyId)
                : null)
            : new RouteDecision(RouteAction.Direct);

        foreach (PolicyRule existingRule in normalizedBase.ProxyRules ?? Array.Empty<PolicyRule>())
        {
            bool preserve = existingRule.ScopeKind == RuleScopeKind.Group
                || !existingRule.RuleId.StartsWith("ui-", StringComparison.OrdinalIgnoreCase);
            if (preserve && seenRuleIds.Add(existingRule.RuleId))
            {
                mappedProxyRules.Add(existingRule);
            }
        }

        foreach (PolicyRule existingFwRule in normalizedBase.FirewallRules ?? Array.Empty<PolicyRule>())
        {
            bool isSavedUiFw = config.FirewallRules != null
                && config.FirewallRules.Any(s => string.Equals(s.RuleId, existingFwRule.RuleId, StringComparison.OrdinalIgnoreCase));
            bool isEssential = existingFwRule.RuleId.StartsWith("auto-essential-", StringComparison.OrdinalIgnoreCase)
                || EssentialRuleConventions.IsEssentialRuleId(existingFwRule.RuleId);
            if (!isSavedUiFw && (isEssential || hasLegacyMixedRules) && seenRuleIds.Add(existingFwRule.RuleId))
            {
                mappedFirewallRules.Add(existingFwRule);
            }
        }

        if (config.FirewallRules != null)
        {
            foreach (SavedFirewallRule saved in config.FirewallRules)
            {
                if (string.IsNullOrWhiteSpace(saved.RuleId) || !seenRuleIds.Add(saved.RuleId))
                    continue;

                var scopeKind = Enum.TryParse<RuleScopeKind>(saved.ScopeKind, true, out var sk) ? sk : RuleScopeKind.App;
                var matchKind = Enum.TryParse<DestinationMatchKind>(saved.MatchKind, true, out var mk) ? mk : DestinationMatchKind.ExactDomain;
                var routeAction = Enum.TryParse<RouteAction>(saved.Action, true, out var ra) ? ra : RouteAction.Direct;
                var direction = Enum.TryParse<TrafficDirection>(saved.Direction, true, out var dir) ? dir : TrafficDirection.Both;

                mappedFirewallRules.Add(PolicyDocumentSchemaMigrator.NormalizeFirewallRule(new PolicyRule(
                    RuleId: saved.RuleId,
                    ScopeKind: scopeKind,
                    ScopeId: saved.ScopeId,
                    MatchKind: matchKind,
                    DestinationPattern: saved.DestinationPattern,
                    Decision: new RouteDecision(routeAction, saved.ProxyId, saved.LanOnly),
                    IsEnabled: saved.IsEnabled,
                    Notes: saved.Notes,
                    Direction: direction,
                    Origin: PolicyRuleOrigin.Firewall,
                    ExpiresAtUtc: saved.ExpiresAtUtc,
                    ExpectedFileHashSha256: saved.ExpectedFileHashSha256,
                    InheritToChildren: saved.InheritToChildren,
                    ExpirationMode: saved.ExpirationMode)));
            }
        }

        DnsManagementMode dnsManagementMode = !config.EnableDnsProtection
            ? DnsManagementMode.System
            : AppConfig.NormalizeDnsManager(config.DnsManager);
        bool dnsManagedByProgram = dnsManagementMode != DnsManagementMode.System;
        bool dnsManagedByProxyControl = dnsManagementMode == DnsManagementMode.ProxyControl;
        string bootstrapDns = dnsManagedByProgram
            ? (string.IsNullOrWhiteSpace(config.DnsHost) ? "1.1.1.1" : config.DnsHost.Trim())
            : ResolveActiveSystemDnsOrDefault();
        bool enableDoh = dnsManagedByProgram && config.EnableDoh;
        string? resolvedDohEndpoint = enableDoh
            ? (DnsOverHttpsClient.TryGetEndpoint(config, out string dohUrl, out _) ? dohUrl : config.DohEndpoint)
            : null;
        int localDnsPort = input.LocalDnsPort is >= 1 and <= 65535 ? input.LocalDnsPort : 53;

        return normalizedBase with
        {
            ProtectionMode = MapToProtectionMode(input.SelectedFirewallMode),
            GlobalTransportMode = MapToTransportMode(input.RoutingMode),
            GlobalDefaultRoute = uiGlobalDefault,
            ListMode = config.CurrentMode == RuleMode.BlackList ? PolicyListMode.BlackList : PolicyListMode.WhiteList,
            DefaultProxyProfileId = defaultProxyId,
            LocalProxyPort = input.LocalProxyPort,
            RuleApplicationMode = input.UseImmediateRuleReapplyV350 ? RuleApplicationMode.ImmediateV350 : RuleApplicationMode.PendingRestart,
            ActiveCore = input.ActiveCoreEngine,
            DisableIpv6Dns = config.DisableIpv6Dns,
            BootstrapDnsServer = bootstrapDns,
            EnableDoh = enableDoh,
            DohEndpoint = resolvedDohEndpoint,
            EnableLocalDnsProxy = dnsManagedByProxyControl,
            LocalDnsPort = localDnsPort,
            DnsManagementMode = dnsManagementMode,
            Profiles = mergedProfiles,
            Rules = Array.Empty<PolicyRule>(),
            FirewallRules = mappedFirewallRules,
            ProxyRules = mappedProxyRules,
            AllowLocalTraffic = config.AllowLocalTraffic,
            AllowDirectRulesInProxyOnlyMode = config.AllowDirectRulesInProxyOnlyMode
        };
    }

    private static string ResolveActiveSystemDnsOrDefault()
    {
        try
        {
            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
                if (nic.Name.Contains("tun", StringComparison.OrdinalIgnoreCase)
                    || nic.Name.Contains("xray", StringComparison.OrdinalIgnoreCase)
                    || nic.Name.Contains("sing", StringComparison.OrdinalIgnoreCase)
                    || nic.Name.Contains("happ", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                IPInterfaceProperties props = nic.GetIPProperties();
                if (props.GatewayAddresses.Count == 0) continue;

                foreach (IPAddress dns in props.DnsAddresses)
                {
                    if (dns.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(dns))
                    {
                        return dns.ToString();
                    }
                }
            }
        }
        catch (Exception ex)
        {
            System.Diagnostics.Trace.WriteLine($"[UiPolicySynchronizer] Active system DNS lookup failed, falling back to 1.1.1.1: {ex.Message}");
        }

        return "1.1.1.1";
    }

    public UiEnvelopeSyncState? ExtractEnvelopeSyncState(
        PolicyStateEnvelopeDto? state,
        bool canEnableTunMode,
        ProxyRoutingMode currentRoutingMode)
    {
        if (state == null) return null;

        string? json = !string.IsNullOrWhiteSpace(state.DraftPolicyJson)
            ? state.DraftPolicyJson
            : state.ActivePolicyJson;
        if (string.IsNullOrWhiteSpace(json)) return null;

        PolicyDocument? rawDoc = JsonSerializer.Deserialize<PolicyDocument>(json, CoordinatorJsonOptions);
        if (rawDoc == null) return null;
        PolicyDocument doc = PolicyDocumentSchemaMigrator.Normalize(rawDoc);

        PolicyDocument? activeDoc = !string.IsNullOrWhiteSpace(state.ActivePolicyJson)
            ? JsonSerializer.Deserialize<PolicyDocument>(state.ActivePolicyJson, CoordinatorJsonOptions)
            : null;

        ProxyRoutingMode docRoutingMode = MapToRoutingMode(doc.GlobalTransportMode);
        bool shouldApplyDocRoutingMode = UsesTun(docRoutingMode)
            ? canEnableTunMode && currentRoutingMode != docRoutingMode
            : !state.IsInitialSetupRequired && currentRoutingMode != docRoutingMode;

        IReadOnlyList<FirewallSystemException> docExceptions = doc.EnabledSystemExceptions ?? Array.Empty<FirewallSystemException>();
        bool docDhcp = docExceptions.Contains(FirewallSystemException.Dhcp);
        bool docDns = docExceptions.Contains(FirewallSystemException.Dns);

        ProxyRoutingMode activeRoutingMode = activeDoc != null
            ? MapToRoutingMode(activeDoc.GlobalTransportMode)
            : ProxyRoutingMode.SystemProxy;
        bool isActivePolicyTun = activeDoc != null && UsesTun(activeRoutingMode) && !state.IsInitialSetupRequired;

        return new UiEnvelopeSyncState(
            ActiveCore: doc.ActiveCore,
            DefaultProxyProfileId: doc.DefaultProxyProfileId,
            ListMode: doc.ListMode == PolicyListMode.WhiteList ? RuleMode.WhiteList : RuleMode.BlackList,
            DocumentRoutingMode: docRoutingMode,
            ShouldApplyRoutingMode: shouldApplyDocRoutingMode,
            FirewallMode: MapToFirewallMode(doc.ProtectionMode),
            AllowSystemDhcp: docDhcp,
            AllowSystemDns: docDns,
            HasPendingRestart: state.HasPendingRestart,
            IsActivePolicyTun: isActivePolicyTun,
            ActiveRoutingMode: activeRoutingMode);
    }
}
