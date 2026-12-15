using System.Text.Json;
using System.Text.Json.Serialization;
using ProxyControl.Contracts;
using ProxyControl.Domain;
using ProxyControl.Policy;

namespace ProxyControl.Migrations;

public sealed class LegacySettingsFile : LegacyConfigSection
{
    public List<LegacyProxyItem>? Proxies { get; set; }
    public LegacyConfigSection? Config { get; set; }
    public List<LegacyAppProfile>? Profiles { get; set; }
    public string? ActiveProfileId { get; set; }
}

public class LegacyConfigSection
{
    public List<LegacyTrafficRule>? BlackListRules { get; set; }
    public List<LegacyTrafficRule>? WhiteListRules { get; set; }
    public List<LegacySavedFirewallRule>? FirewallRules { get; set; }
    public int CurrentMode { get; set; } // 0 = BlackList, 1 = WhiteList
    public string? BlackListSelectedProxyId { get; set; }
    public string? DefaultProxyProfileId { get; set; }
    public string? TunProxyId { get; set; }
    public int? RoutingMode { get; set; } // 0 = SystemProxy, 1 = Tun, 2 = Mixed
    public bool IsTunMode { get; set; }
    public bool IsSystemProxyEnabled { get; set; }
    public bool DisableIpv6Dns { get; set; } = true;
    public bool IsWebRtcBlockingEnabled { get; set; } = true;
    public bool EnableDoh { get; set; }
    public string? DohEndpoint { get; set; }
}

public sealed class LegacyAppProfile
{
    public string? Id { get; set; }
    public string? Name { get; set; }
    public int CurrentMode { get; set; }
    public string? BlackListSelectedProxyId { get; set; }
    public string? DefaultProxyProfileId { get; set; }
    public string? TunProxyId { get; set; }
    public int? RoutingMode { get; set; }
    public List<LegacyProxyItem>? Proxies { get; set; }
    public List<LegacyTrafficRule>? BlackListRules { get; set; }
    public List<LegacyTrafficRule>? WhiteListRules { get; set; }
}

public sealed class LegacySavedFirewallRule
{
    public string? RuleId { get; set; }
    public string? ScopeKind { get; set; }
    public string? ScopeId { get; set; }
    public string? MatchKind { get; set; }
    public string? DestinationPattern { get; set; }
    public string? Action { get; set; }
    public string? Direction { get; set; }
    public string? ProxyId { get; set; }
    public bool LanOnly { get; set; }
    public bool IsEnabled { get; set; } = true;
    public string? Notes { get; set; }
}

public sealed class LegacyProxyItem
{
    public string? Id { get; set; }
    public string? Name { get; set; }
    public int Type { get; set; } // 0 = Http, 1 = Socks4, 2 = Socks5
    public string? IpAddress { get; set; }
    public int Port { get; set; }
    public string? Username { get; set; }
    public string? Password { get; set; }
    public bool IsEnabled { get; set; } = true;
    public bool UseTls { get; set; }
    public bool UseSsl { get; set; }
    public double? SpeedMbps { get; set; }
    public string? SubscriptionId { get; set; }
    public bool IsPinned { get; set; }
}

public sealed class LegacyTrafficRule
{
    public string? Id { get; set; }
    public bool IsEnabled { get; set; } = true;
    public bool IsTemporary { get; set; }
    public string? GroupName { get; set; }
    public int Action { get; set; } // 0 = Proxy, 1 = Direct, 2 = Block
    public JsonElement? BlockDirection { get; set; }
    public string? ProxyId { get; set; }
    public List<string>? TargetApps { get; set; }
    public List<string>? TargetHosts { get; set; }
    public List<int>? ScheduleDays { get; set; }
}

public sealed record OrderConflictPreview(
    string ConflictKey,
    string ScopeDescription,
    string DestinationPattern,
    string LegacyWinnerRuleId,
    RouteDecision LegacyWinnerDecision,
    IReadOnlyList<string> ConflictingRuleIds);

public sealed record MigrationDryRunReport(
    string SourceFileUsed,
    bool UsedBackupFallback,
    string? ImmutableBackupPath,
    int ProfileCount,
    int RuleCount,
    int SettingsFieldCount,
    IReadOnlyList<string> NoticesAndUnsupportedFields,
    IReadOnlyList<OrderConflictPreview> OrderConflicts,
    PolicyDocument ProposedPolicy);

public static class ProxyControlMigrator
{
    private static readonly JsonSerializerOptions ReadOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true
    };

    private static readonly JsonSerializerOptions WriteOptions = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    public static MigrationDryRunReport DryRun(string primarySettingsPath, string backupDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(primarySettingsPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(backupDirectory);

        string bakPath = primarySettingsPath + ".bak";
        string sourceUsed = primarySettingsPath;
        bool usedFallback = false;
        LegacySettingsFile? legacy = TryReadLegacy(primarySettingsPath);

        if (legacy == null && File.Exists(bakPath))
        {
            legacy = TryReadLegacy(bakPath);
            if (legacy != null)
            {
                sourceUsed = bakPath;
                usedFallback = true;
            }
        }

        if (legacy == null)
        {
            throw new InvalidDataException($"Could not read valid ProxyControl settings from '{primarySettingsPath}' or '{bakPath}'.");
        }

        // Create immutable backup of original source file(s) without ever modifying source
        Directory.CreateDirectory(backupDirectory);
        string stamp = DateTimeOffset.UtcNow.ToString("yyyyMMdd_HHmmss_fff");
        string backupPath = Path.Combine(backupDirectory, $"settings.legacy.{stamp}.json");
        File.Copy(sourceUsed, backupPath, overwrite: false);
        File.SetAttributes(backupPath, File.GetAttributes(backupPath) | FileAttributes.ReadOnly);

        LegacyConfigSection effectiveConfig = ResolveEffectiveConfig(legacy);
        List<LegacyProxyItem> sourceProxies = ResolveSourceProxies(legacy);

        var notices = new List<string>();
        var profiles = new List<ProxyProfile>();

        foreach (LegacyProxyItem p in sourceProxies)
        {
            ProfileProtocol proto = p.Type switch
            {
                0 => (p.UseTls || p.UseSsl) ? ProfileProtocol.Https : ProfileProtocol.Http,
                1 => ProfileProtocol.Socks5,
                _ => ProfileProtocol.Socks5
            };

            if (p.Type == 1)
            {
                notices.Add($"Proxy '{p.Name ?? p.Id}' used legacy Socks4 placeholder; migrated as Socks5 (matching ProxyControl 3.5.0 UI).");
            }

            if (p.SpeedMbps.HasValue)
            {
                notices.Add($"Proxy '{p.Name ?? p.Id}' contains legacy SpeedMbps field (ignored in NEXT policy).");
            }

            string id = string.IsNullOrWhiteSpace(p.Id) ? Guid.NewGuid().ToString("N") : p.Id!;
            profiles.Add(new ProxyProfile(
                ProfileId: id,
                Name: string.IsNullOrWhiteSpace(p.Name) ? id : p.Name!,
                Protocol: proto,
                Host: p.IpAddress ?? string.Empty,
                Port: p.Port,
                IsEnabled: p.IsEnabled,
                Username: p.Username,
                Password: p.Password,
                UseTls: p.UseTls || p.UseSsl,
                SubscriptionId: p.SubscriptionId,
                IsPinned: p.IsPinned));
        }

        TransportMode transport = ResolveTransportMode(effectiveConfig, notices);

        if (!string.IsNullOrWhiteSpace(effectiveConfig.TunProxyId))
        {
            notices.Add($"Legacy TunProxyId ('{effectiveConfig.TunProxyId}') was unused in ProxyControl 3.5.0 and is not mapped automatically.");
        }

        if (effectiveConfig.EnableDoh)
        {
            notices.Add("Hidden legacy EnableDoh setting detected; preserved in migration report for DNS configuration.");
        }

        int settingsCount = 4 + (effectiveConfig.EnableDoh ? 1 : 0);

        List<LegacyTrafficRule> sourceRules = effectiveConfig.CurrentMode == 0
            ? (effectiveConfig.BlackListRules ?? new List<LegacyTrafficRule>())
            : (effectiveConfig.WhiteListRules ?? new List<LegacyTrafficRule>());

        List<LegacyTrafficRule> inactiveRules = effectiveConfig.CurrentMode == 0
            ? (effectiveConfig.WhiteListRules ?? new List<LegacyTrafficRule>())
            : (effectiveConfig.BlackListRules ?? new List<LegacyTrafficRule>());
        if (inactiveRules.Count > 0)
        {
            notices.Add($"Legacy file contains {inactiveRules.Count} inactive {(effectiveConfig.CurrentMode == 0 ? "WhiteList" : "BlackList")} rule(s) not merged into active policy.");
        }

        if (legacy.Profiles is { Count: > 0 })
        {
            notices.Add($"Legacy file contains {legacy.Profiles.Count} saved UI profile snapshot(s) preserved in settings.json.");
        }

        string? defaultProxyId = !string.IsNullOrWhiteSpace(effectiveConfig.DefaultProxyProfileId)
            ? effectiveConfig.DefaultProxyProfileId
            : effectiveConfig.BlackListSelectedProxyId;

        var migratedRules = new List<PolicyRule>();
        var migratedFirewallRules = new List<PolicyRule>();
        var migratedProxyRules = new List<PolicyRule>();
        var seenRuleIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int ruleCounter = 0;

        foreach (LegacyTrafficRule r in sourceRules)
        {
            if (r.IsTemporary) continue;

            if (r.ScheduleDays is { Count: > 0 })
            {
                notices.Add($"Rule '{r.Id ?? "unnamed"}' contains hidden ScheduleDays ({r.ScheduleDays.Count} days).");
            }

            RouteAction action = r.Action switch
            {
                0 => RouteAction.Proxy,
                1 => RouteAction.Direct,
                _ => RouteAction.Block
            };

            string? resolvedProxyId = action == RouteAction.Proxy
                ? (string.IsNullOrWhiteSpace(r.ProxyId) ? defaultProxyId : r.ProxyId)
                : null;

            TrafficDirection direction = ParseLegacyBlockDirection(r.BlockDirection);
            IReadOnlyList<string> apps = (r.TargetApps is { Count: > 0 }) ? r.TargetApps : new[] { "*" };
            IReadOnlyList<string> hosts = (r.TargetHosts is { Count: > 0 }) ? r.TargetHosts : new[] { "*" };

            foreach (string app in apps)
            {
                bool isGlobalApp = string.IsNullOrWhiteSpace(app) || app.Trim() == "*";
                foreach (string host in hosts)
                {
                    ruleCounter++;
                    string trimmedHost = string.IsNullOrWhiteSpace(host) ? "*" : host.Trim();
                    DestinationMatchKind matchKind = ClassifyDestination(trimmedHost);
                    string ruleId = string.IsNullOrWhiteSpace(r.Id)
                        ? $"legacy-rule-{ruleCounter}"
                        : $"{r.Id}-{ruleCounter}";

                    if (!seenRuleIds.Add(ruleId))
                    {
                        continue;
                    }

                    var migratedProxyRule = new PolicyRule(
                        RuleId: ruleId,
                        ScopeKind: isGlobalApp ? RuleScopeKind.Global : RuleScopeKind.App,
                        ScopeId: isGlobalApp ? null : app.Trim(),
                        MatchKind: matchKind,
                        DestinationPattern: trimmedHost,
                        Decision: new RouteDecision(action, resolvedProxyId),
                        IsEnabled: r.IsEnabled,
                        Notes: r.GroupName,
                        Direction: direction,
                        Origin: PolicyRuleOrigin.Proxy);

                    migratedProxyRules.Add(migratedProxyRule);
                    migratedRules.Add(migratedProxyRule);
                }
            }
        }

        foreach (LegacySavedFirewallRule saved in effectiveConfig.FirewallRules ?? Enumerable.Empty<LegacySavedFirewallRule>())
        {
            if (string.IsNullOrWhiteSpace(saved.RuleId) || !seenRuleIds.Add(saved.RuleId!))
            {
                continue;
            }

            var scopeKind = Enum.TryParse<RuleScopeKind>(saved.ScopeKind, true, out var sk) ? sk : RuleScopeKind.App;
            var matchKind = Enum.TryParse<DestinationMatchKind>(saved.MatchKind, true, out var mk) ? mk : DestinationMatchKind.ExactDomain;
            var routeAction = Enum.TryParse<RouteAction>(saved.Action, true, out var ra) ? ra : RouteAction.Direct;
            var direction = Enum.TryParse<TrafficDirection>(saved.Direction, true, out var dir) ? dir : TrafficDirection.Both;

            // Spec §12.2: LanOnly always routes Direct (never via remote Proxy).
            // Spec 16a: legacy monitor-* rules with Action = Proxy become Allow (Direct) in КПП 1.
            bool isLegacyMonitorProxy = saved.RuleId!.StartsWith("monitor-", StringComparison.OrdinalIgnoreCase)
                && routeAction == RouteAction.Proxy;
            if ((saved.LanOnly && routeAction == RouteAction.Proxy) || isLegacyMonitorProxy)
            {
                routeAction = RouteAction.Direct;
            }

            string? resolvedFwProxyId = routeAction == RouteAction.Proxy
                ? (string.IsNullOrWhiteSpace(saved.ProxyId) ? defaultProxyId : saved.ProxyId)
                : null;

            var migratedFwRule = new PolicyRule(
                RuleId: saved.RuleId!,
                ScopeKind: scopeKind,
                ScopeId: saved.ScopeId,
                MatchKind: matchKind,
                DestinationPattern: string.IsNullOrWhiteSpace(saved.DestinationPattern) ? "*" : saved.DestinationPattern.Trim(),
                Decision: new RouteDecision(routeAction, resolvedFwProxyId, saved.LanOnly),
                IsEnabled: saved.IsEnabled,
                Notes: saved.Notes,
                Direction: direction,
                Origin: PolicyRuleOrigin.Firewall);

            migratedFirewallRules.Add(migratedFwRule);
            migratedRules.Add(migratedFwRule);
        }

        // Detect Order-based conflicts where old ProxyControl picked the first rule by list order
        var orderConflicts = new List<OrderConflictPreview>();
        var grouped = migratedRules
            .Where(r => r.IsEnabled)
            .GroupBy(r => (r.ScopeKind, ScopeId: (r.ScopeId ?? string.Empty).ToLowerInvariant(), r.MatchKind, Pattern: r.DestinationPattern.ToLowerInvariant(), r.Direction));

        foreach (var grp in grouped)
        {
            var items = grp.ToList();
            if (items.Count <= 1) continue;

            RouteDecision firstDecision = items[0].Decision;
            if (items.All(i => i.Decision == firstDecision)) continue;

            string key = PolicyEvaluator.BuildConflictKey(grp.Key.ScopeKind, grp.Key.ScopeId, items.Select(i => i.RuleId));
            orderConflicts.Add(new OrderConflictPreview(
                ConflictKey: key,
                ScopeDescription: grp.Key.ScopeKind == RuleScopeKind.Global ? "Global" : $"App:{grp.Key.ScopeId}",
                DestinationPattern: grp.Key.Pattern,
                LegacyWinnerRuleId: items[0].RuleId,
                LegacyWinnerDecision: items[0].Decision,
                ConflictingRuleIds: items.Select(i => i.RuleId).ToArray()));
        }

        RouteDecision? globalDefault = effectiveConfig.CurrentMode == 0 && !string.IsNullOrWhiteSpace(defaultProxyId)
            ? new RouteDecision(RouteAction.Proxy, defaultProxyId)
            : null;

        var policy = new PolicyDocument(
            SchemaVersion: 1,
            Generation: 1,
            PolicyId: Guid.NewGuid().ToString("N"),
            ProtectionMode: FirewallProtectionMode.Normal,
            GlobalTransportMode: transport,
            GlobalDefaultRoute: globalDefault,
            Profiles: profiles,
            Groups: Array.Empty<PolicyGroup>(),
            Apps: Array.Empty<AppPolicyEntry>(),
            Rules: migratedRules,
            BlockOverlays: Array.Empty<BlockOverlayEntry>(),
            ManualConflictWinners: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
            ListMode: effectiveConfig.CurrentMode == 1 ? PolicyListMode.WhiteList : PolicyListMode.BlackList,
            DefaultProxyProfileId: defaultProxyId,
            FirewallRules: migratedFirewallRules,
            ProxyRules: migratedProxyRules);

        return new MigrationDryRunReport(
            SourceFileUsed: sourceUsed,
            UsedBackupFallback: usedFallback,
            ImmutableBackupPath: backupPath,
            ProfileCount: profiles.Count,
            RuleCount: migratedRules.Count,
            SettingsFieldCount: settingsCount,
            NoticesAndUnsupportedFields: notices,
            OrderConflicts: orderConflicts,
            ProposedPolicy: policy);
    }

    public static PolicyDocument CommitPolicyAtomically(
        MigrationDryRunReport dryRun,
        string targetPolicyPath,
        IReadOnlyDictionary<string, string>? approvedConflictWinners = null)
    {
        ArgumentNullException.ThrowIfNull(dryRun);
        ArgumentException.ThrowIfNullOrWhiteSpace(targetPolicyPath);

        var winners = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (approvedConflictWinners != null)
        {
            foreach (KeyValuePair<string, string> kv in approvedConflictWinners)
            {
                winners[kv.Key] = kv.Value;
            }
        }

        PolicyDocument finalPolicy = dryRun.ProposedPolicy with { ManualConflictWinners = winners };
        string json = JsonSerializer.Serialize(finalPolicy, WriteOptions);

        // Validate roundtrip before touching target
        PolicyDocument? verified = JsonSerializer.Deserialize<PolicyDocument>(json, WriteOptions);
        if (verified == null)
        {
            throw new InvalidOperationException("Serialized policy failed roundtrip verification.");
        }

        string? dir = Path.GetDirectoryName(targetPolicyPath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir!);
        }

        string tmpPath = targetPolicyPath + ".tmp";
        string bakPath = targetPolicyPath + ".bak";

        File.WriteAllText(tmpPath, json);

        // Preserve existing valid target as .bak; never overwrite healthy .bak with a corrupted file
        if (File.Exists(targetPolicyPath) && IsValidPolicyFile(targetPolicyPath))
        {
            File.Copy(targetPolicyPath, bakPath, overwrite: true);
        }

        File.Move(tmpPath, targetPolicyPath, overwrite: true);
        return finalPolicy;
    }

    private static bool IsValidPolicyFile(string path)
    {
        try
        {
            string text = File.ReadAllText(path);
            return !string.IsNullOrWhiteSpace(text) && JsonSerializer.Deserialize<PolicyDocument>(text, WriteOptions) != null;
        }
        catch (Exception ex)
        {
            System.Diagnostics.Trace.WriteLine($"[Migrator] Policy validity check failed '{path}': {ex.Message}");
            return false;
        }
    }

    private static LegacySettingsFile? TryReadLegacy(string path)
    {
        if (!File.Exists(path)) return null;
        try
        {
            string json = File.ReadAllText(path);
            if (string.IsNullOrWhiteSpace(json)) return null;
            return JsonSerializer.Deserialize<LegacySettingsFile>(json, ReadOptions);
        }
        catch (Exception ex)
        {
            System.Diagnostics.Trace.WriteLine($"[Migrator] Legacy settings read failed '{path}': {ex.Message}");
            return null;
        }
    }

    private static LegacyConfigSection ResolveEffectiveConfig(LegacySettingsFile legacy)
    {
        if (legacy.Config != null)
        {
            return new LegacyConfigSection
            {
                BlackListRules = legacy.Config.BlackListRules ?? legacy.BlackListRules,
                WhiteListRules = legacy.Config.WhiteListRules ?? legacy.WhiteListRules,
                FirewallRules = legacy.Config.FirewallRules ?? legacy.FirewallRules,
                CurrentMode = legacy.Config.CurrentMode,
                BlackListSelectedProxyId = legacy.Config.BlackListSelectedProxyId ?? legacy.BlackListSelectedProxyId,
                DefaultProxyProfileId = legacy.Config.DefaultProxyProfileId ?? legacy.DefaultProxyProfileId,
                TunProxyId = legacy.Config.TunProxyId ?? legacy.TunProxyId,
                RoutingMode = legacy.Config.RoutingMode ?? legacy.RoutingMode,
                IsTunMode = legacy.Config.IsTunMode || legacy.IsTunMode,
                IsSystemProxyEnabled = legacy.Config.IsSystemProxyEnabled || legacy.IsSystemProxyEnabled,
                DisableIpv6Dns = legacy.Config.DisableIpv6Dns && legacy.DisableIpv6Dns,
                IsWebRtcBlockingEnabled = legacy.Config.IsWebRtcBlockingEnabled,
                EnableDoh = legacy.Config.EnableDoh || legacy.EnableDoh,
                DohEndpoint = legacy.Config.DohEndpoint ?? legacy.DohEndpoint
            };
        }

        LegacyAppProfile? activeProfile = ResolveActiveProfile(legacy);
        bool hasTopLevelRules = (legacy.BlackListRules is { Count: > 0 }) || (legacy.WhiteListRules is { Count: > 0 });
        return new LegacyConfigSection
        {
            BlackListRules = hasTopLevelRules ? legacy.BlackListRules : activeProfile?.BlackListRules,
            WhiteListRules = hasTopLevelRules ? legacy.WhiteListRules : activeProfile?.WhiteListRules,
            FirewallRules = legacy.FirewallRules,
            CurrentMode = hasTopLevelRules || activeProfile == null ? legacy.CurrentMode : activeProfile.CurrentMode,
            BlackListSelectedProxyId = legacy.BlackListSelectedProxyId ?? activeProfile?.BlackListSelectedProxyId,
            DefaultProxyProfileId = legacy.DefaultProxyProfileId ?? activeProfile?.DefaultProxyProfileId,
            TunProxyId = legacy.TunProxyId ?? activeProfile?.TunProxyId,
            RoutingMode = legacy.RoutingMode ?? activeProfile?.RoutingMode,
            IsTunMode = legacy.IsTunMode,
            IsSystemProxyEnabled = legacy.IsSystemProxyEnabled,
            DisableIpv6Dns = legacy.DisableIpv6Dns,
            IsWebRtcBlockingEnabled = legacy.IsWebRtcBlockingEnabled,
            EnableDoh = legacy.EnableDoh,
            DohEndpoint = legacy.DohEndpoint
        };
    }

    private static List<LegacyProxyItem> ResolveSourceProxies(LegacySettingsFile legacy)
    {
        if (legacy.Proxies is { Count: > 0 })
        {
            return legacy.Proxies;
        }

        return ResolveActiveProfile(legacy)?.Proxies ?? new List<LegacyProxyItem>();
    }

    private static LegacyAppProfile? ResolveActiveProfile(LegacySettingsFile legacy)
    {
        if (legacy.Profiles == null || legacy.Profiles.Count == 0)
        {
            return null;
        }

        if (!string.IsNullOrWhiteSpace(legacy.ActiveProfileId))
        {
            LegacyAppProfile? matched = legacy.Profiles.FirstOrDefault(p =>
                string.Equals(p.Id, legacy.ActiveProfileId, StringComparison.OrdinalIgnoreCase));
            if (matched != null)
            {
                return matched;
            }
        }

        return legacy.Profiles[0];
    }

    private static TrafficDirection ParseLegacyBlockDirection(JsonElement? element)
    {
        if (!element.HasValue)
        {
            return TrafficDirection.Both;
        }

        JsonElement value = element.Value;
        if (value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out int num))
        {
            return num switch
            {
                1 => TrafficDirection.Inbound,
                2 => TrafficDirection.Outbound,
                _ => TrafficDirection.Both
            };
        }

        if (value.ValueKind == JsonValueKind.String &&
            Enum.TryParse<TrafficDirection>(value.GetString(), ignoreCase: true, out TrafficDirection parsed))
        {
            return parsed;
        }

        return TrafficDirection.Both;
    }

    private static TransportMode ResolveTransportMode(LegacyConfigSection config, List<string> notices)
    {
        if (config.RoutingMode.HasValue)
        {
            return config.RoutingMode.Value switch
            {
                1 => TransportMode.TunOnly,
                2 => TransportMode.Mixed,
                _ => TransportMode.ProxyOnly
            };
        }

        notices.Add("Legacy boolean IsTunMode/IsSystemProxyEnabled migrated to TransportMode.");
        if (config.IsTunMode && config.IsSystemProxyEnabled) return TransportMode.Mixed;
        if (config.IsTunMode) return TransportMode.TunOnly;
        return TransportMode.ProxyOnly;
    }

    private static DestinationMatchKind ClassifyDestination(string pattern)
    {
        if (pattern == "*") return DestinationMatchKind.Any;
        if (pattern.Contains('/') && System.Net.IPAddress.TryParse(pattern.Split('/')[0], out _)) return DestinationMatchKind.Cidr;
        if (System.Net.IPAddress.TryParse(pattern, out _)) return DestinationMatchKind.ExactIp;
        if (pattern.StartsWith("*.", StringComparison.Ordinal)) return DestinationMatchKind.WildcardDomain;
        return DestinationMatchKind.ExactDomain;
    }
}
