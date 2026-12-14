using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Input;
using System.Windows.Media;
using ProxyControl.Contracts;
using ProxyControl.Helpers;

namespace ProxyControl.ViewModels;

public enum MonitorTransport
{
    Proxy,
    Tun,
    Wfp
}

public enum MonitorDecision
{
    AllowedProxy,
    AllowedDirect,
    BlockedDefaultDeny,
    BlockedRule,
    BlockedWfp
}

public enum OneClickRuleActionKind
{
    AllowDomainProxy,
    AllowDomainDirect,
    AllowWildcardDomainProxy,
    AllowWildcardDomainDirect,
    AllowAppProxy,
    AllowAppDirect,
    AllowLanOnly,
    BlockForeverOverlay
}

public sealed class FirewallMonitorEvent
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N");
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;
    public string TimeText => TimestampUtc.ToLocalTime().ToString("HH:mm:ss");
    public string ProcessName { get; init; } = string.Empty;
    public string ProcessPath { get; set; } = string.Empty;
    public ImageSource? AppIcon { get; set; }
    public string Destination { get; init; } = string.Empty;
    public int Port { get; init; }
    public string DestinationDisplay => WfpPathAndEndpointHelper.FormatEndpoint(Destination, Port);
    public MonitorTransport Transport { get; init; }
    public TrafficDirection Direction { get; init; } = TrafficDirection.Outbound;
    public string DirectionDisplay => Direction.ToString();
    public string TransportDisplay => Transport switch
    {
        MonitorTransport.Proxy => "Proxy",
        MonitorTransport.Tun => "TUN",
        MonitorTransport.Wfp => "WFP",
        _ => Transport.ToString()
    };
    public MonitorDecision Decision { get; init; }
    public string DecisionDisplay => Decision switch
    {
        MonitorDecision.AllowedProxy => "Allowed Proxy",
        MonitorDecision.AllowedDirect => "Allowed Direct",
        MonitorDecision.BlockedDefaultDeny => "Blocked DefaultDeny",
        MonitorDecision.BlockedRule => "Blocked Rule",
        MonitorDecision.BlockedWfp => "Blocked WFP",
        _ => Decision.ToString()
    };
    public string RuleIdOrReason { get; set; } = string.Empty;
    public bool IsActiveConnection { get; set; }
    public int RepeatCount { get; set; } = 1;
    public string RepeatCountDisplay => RepeatCount > 1 ? $"×{RepeatCount}" : string.Empty;
    public bool HasMultipleOccurrences => RepeatCount > 1;
    public bool IsBlocked => Decision is MonitorDecision.BlockedDefaultDeny
        or MonitorDecision.BlockedRule
        or MonitorDecision.BlockedWfp;

    internal FirewallMonitorEvent CloneForAggregation() => new()
    {
        Id = Id,
        TimestampUtc = TimestampUtc,
        ProcessName = ProcessName,
        ProcessPath = ProcessPath,
        AppIcon = AppIcon,
        Destination = Destination,
        Port = Port,
        Transport = Transport,
        Direction = Direction,
        Decision = Decision,
        RuleIdOrReason = RuleIdOrReason,
        IsActiveConnection = IsActiveConnection,
        RepeatCount = Math.Max(1, RepeatCount)
    };
}

public sealed class FirewallMonitorRuleRequest
{
    public OneClickRuleActionKind ActionKind { get; init; }
    public string ProcessName { get; init; } = string.Empty;
    public string ProcessPath { get; init; } = string.Empty;
    public string DomainPattern { get; init; } = string.Empty;
    public int Port { get; init; }
}

public sealed class ActiveRuleItem
{
    public string RuleId { get; init; } = string.Empty;
    public string Scope { get; init; } = string.Empty;
    public string Pattern { get; init; } = string.Empty;
    public string Action { get; init; } = string.Empty;
    public string Direction { get; init; } = "Both";
    public string? Notes { get; init; }
    public bool LanOnly { get; init; }
    public bool IsEnabled { get; init; }
    public bool IsProxySynced => RuleId.StartsWith("ui-", StringComparison.OrdinalIgnoreCase);
    public string SourceBadge => IsProxySynced ? "Proxy" : "Firewall";
    public string ActionDisplay => (LanOnly || string.Equals(Notes, "LanOnly", StringComparison.OrdinalIgnoreCase))
        ? "LanOnly"
        : (!IsProxySynced && string.Equals(Action, "Direct", StringComparison.OrdinalIgnoreCase) ? "Allow" : Action);

    public string ToModalFirewallAction()
    {
        if (string.Equals(Action, "Block", StringComparison.OrdinalIgnoreCase))
            return "Block";

        if (LanOnly || string.Equals(Notes, "LanOnly", StringComparison.OrdinalIgnoreCase))
            return "LanOnly";

        return "Allow";
    }
}

public interface IFirewallMonitorRuleApplier
{
    Task ApplyRuleAsync(FirewallMonitorRuleRequest request, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<ActiveRuleItem>> GetActiveRulesAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyList<ActiveRuleItem>>(Array.Empty<ActiveRuleItem>());
    Task DeleteRuleAsync(string ruleId, CancellationToken cancellationToken = default)
        => Task.CompletedTask;
    Task UpdateRuleDirectionAsync(string ruleId, string direction, CancellationToken cancellationToken = default)
        => Task.CompletedTask;
    Task DeleteAllFirewallRulesAsync(CancellationToken cancellationToken = default)
        => Task.CompletedTask;
}

public sealed class CoordinatorFirewallMonitorRuleApplier : IFirewallMonitorRuleApplier
{
    private readonly ProxyControl.Contracts.INetworkCoordinator _coordinator;
    private readonly Action<ProxyControl.Domain.PolicyDocument>? _onPolicySaved;
    private readonly Action<ProxyControl.Domain.PolicyDocument, ProxyControl.Domain.PolicyRule>? _onRuleDeleted;

    public CoordinatorFirewallMonitorRuleApplier(
        ProxyControl.Contracts.INetworkCoordinator coordinator,
        Action<ProxyControl.Domain.PolicyDocument>? onPolicySaved = null,
        Action<ProxyControl.Domain.PolicyDocument, ProxyControl.Domain.PolicyRule>? onRuleDeleted = null)
    {
        _coordinator = coordinator ?? throw new ArgumentNullException(nameof(coordinator));
        _onPolicySaved = onPolicySaved;
        _onRuleDeleted = onRuleDeleted;
    }

    private static readonly System.Text.Json.JsonSerializerOptions CoordinatorJsonOpts = CreateJsonOpts();

    private static System.Text.Json.JsonSerializerOptions CreateJsonOpts()
    {
        var opts = new System.Text.Json.JsonSerializerOptions { PropertyNameCaseInsensitive = true };
        opts.Converters.Add(new System.Text.Json.Serialization.JsonStringEnumConverter());
        return opts;
    }

    private async Task<ProxyControl.Domain.PolicyDocument> LoadPolicyDocAsync(CancellationToken cancellationToken)
    {
        var state = await _coordinator.GetPolicyStateAsync(cancellationToken).ConfigureAwait(false);
        var rawJson = !string.IsNullOrWhiteSpace(state.DraftPolicyJson)
            ? state.DraftPolicyJson
            : state.ActivePolicyJson;

        if (string.IsNullOrWhiteSpace(rawJson))
            return ProxyControl.Domain.PolicyDocument.CreateEmpty();

        return System.Text.Json.JsonSerializer.Deserialize<ProxyControl.Domain.PolicyDocument>(rawJson, CoordinatorJsonOpts)
            ?? ProxyControl.Domain.PolicyDocument.CreateEmpty();
    }

    private async Task ApplyPostSaveAsync(
        ProxyControl.Domain.PolicyDocument doc,
        ProxyControl.Contracts.PolicyStateEnvelopeDto saveState,
        bool shouldApplyFirewallOnlyInPendingMode,
        CancellationToken cancellationToken)
    {
        if (doc.RuleApplicationMode == ProxyControl.Contracts.RuleApplicationMode.ImmediateV350)
        {
            if (!string.IsNullOrWhiteSpace(saveState.LastError))
            {
                throw new InvalidOperationException(ProxyControl.Diagnostics.SecretSanitizer.Sanitize(saveState.LastError));
            }
            return;
        }

        if (shouldApplyFirewallOnlyInPendingMode)
        {
            var applyResp = await _coordinator.ApplyFirewallOnlyAsync(
                new ProxyControl.Contracts.PolicyApplyRestartRequestDto(),
                cancellationToken: cancellationToken).ConfigureAwait(false);
            if (!applyResp.Success)
            {
                throw new InvalidOperationException(ProxyControl.Diagnostics.SecretSanitizer.Sanitize(
                    applyResp.ErrorMessage ?? applyResp.ErrorCode.ToString()));
            }
        }
    }

    public async Task ApplyRuleAsync(FirewallMonitorRuleRequest request, CancellationToken cancellationToken = default)
    {
        if (request == null) return;
        var doc = await LoadPolicyDocAsync(cancellationToken).ConfigureAwait(false);

        var ruleId = $"monitor-{Guid.NewGuid():N}";
        var hasSpecificApp = !string.IsNullOrWhiteSpace(request.ProcessName)
            && !string.Equals(request.ProcessName, "System", StringComparison.OrdinalIgnoreCase);

        var scopeKind = request.ActionKind is OneClickRuleActionKind.AllowAppProxy
            or OneClickRuleActionKind.AllowAppDirect
            or OneClickRuleActionKind.AllowLanOnly
            || hasSpecificApp
            ? ProxyControl.Domain.RuleScopeKind.App
            : ProxyControl.Domain.RuleScopeKind.Global;

        var isAppWide = request.ActionKind is OneClickRuleActionKind.AllowAppProxy
            or OneClickRuleActionKind.AllowAppDirect
            or OneClickRuleActionKind.AllowLanOnly;

        var action = request.ActionKind switch
        {
            OneClickRuleActionKind.AllowDomainProxy
            or OneClickRuleActionKind.AllowWildcardDomainProxy
            or OneClickRuleActionKind.AllowAppProxy => ProxyControl.Domain.RouteAction.Proxy,
            OneClickRuleActionKind.AllowDomainDirect
            or OneClickRuleActionKind.AllowWildcardDomainDirect
            or OneClickRuleActionKind.AllowAppDirect
            or OneClickRuleActionKind.AllowLanOnly => ProxyControl.Domain.RouteAction.Direct,
            OneClickRuleActionKind.BlockForeverOverlay => ProxyControl.Domain.RouteAction.Block,
            _ => ProxyControl.Domain.RouteAction.Block
        };

        var isLanOnly = request.ActionKind == OneClickRuleActionKind.AllowLanOnly;

        var destPattern = isAppWide ? "*" : (request.DomainPattern ?? "*").Trim();
        if (string.IsNullOrWhiteSpace(destPattern)) destPattern = "*";

        ProxyControl.Domain.DestinationMatchKind matchKind;
        if (isAppWide || destPattern == "*")
        {
            matchKind = ProxyControl.Domain.DestinationMatchKind.Any;
        }
        else if (request.ActionKind is OneClickRuleActionKind.AllowWildcardDomainProxy
            or OneClickRuleActionKind.AllowWildcardDomainDirect
            || destPattern.StartsWith("*.", StringComparison.Ordinal))
        {
            matchKind = ProxyControl.Domain.DestinationMatchKind.WildcardDomain;
        }
        else if (ProxyControl.Contracts.WfpFilterPlanCompiler.TryParseEndpointOrCidr(destPattern, out _, out var parsedPrefix, out _))
        {
            matchKind = parsedPrefix.HasValue
                ? ProxyControl.Domain.DestinationMatchKind.Cidr
                : ProxyControl.Domain.DestinationMatchKind.ExactIp;
        }
        else
        {
            matchKind = ProxyControl.Domain.DestinationMatchKind.ExactDomain;
        }

        var resolvedScopeId = scopeKind == ProxyControl.Domain.RuleScopeKind.App
            ? (FirewallMonitorViewModel.ResolveProcessPath(request.ProcessName, request.ProcessPath) ?? request.ProcessName)
            : null;

        string? targetProfileId = action == ProxyControl.Domain.RouteAction.Proxy
            ? ResolveFallbackProxyProfileId(doc)
            : null;

        var newRule = new ProxyControl.Domain.PolicyRule(
            RuleId: ruleId,
            ScopeKind: scopeKind,
            ScopeId: resolvedScopeId,
            MatchKind: matchKind,
            DestinationPattern: destPattern,
            Decision: new ProxyControl.Domain.RouteDecision(action, targetProfileId, isLanOnly),
            IsEnabled: true,
            Notes: isLanOnly ? "LanOnly" : null,
            Origin: ProxyControl.Domain.PolicyRuleOrigin.Firewall);

        var updatedRules = doc.Rules.ToList();
        updatedRules.Add(newRule);

        var updatedDoc = doc with { Rules = updatedRules };
        _onPolicySaved?.Invoke(updatedDoc);
        var json = System.Text.Json.JsonSerializer.Serialize(updatedDoc, CoordinatorJsonOpts);

        var saveState = await _coordinator.SaveDraftAsync(new ProxyControl.Contracts.PolicySaveRequestDto { PolicyJson = json }, cancellationToken: cancellationToken).ConfigureAwait(false);
        bool isPendingProxyDomainRule = ruleId.StartsWith("ui-", StringComparison.OrdinalIgnoreCase)
            || (action == ProxyControl.Domain.RouteAction.Proxy
                && matchKind is ProxyControl.Domain.DestinationMatchKind.ExactDomain or ProxyControl.Domain.DestinationMatchKind.WildcardDomain);
        await ApplyPostSaveAsync(
            doc,
            saveState,
            shouldApplyFirewallOnlyInPendingMode: !isPendingProxyDomainRule,
            cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    private static string? ResolveFallbackProxyProfileId(ProxyControl.Domain.PolicyDocument doc)
    {
        static bool IsUsable(ProxyControl.Domain.ProxyProfile p) =>
            p.IsEnabled && (string.IsNullOrEmpty(p.SubscriptionId) || p.IsPinned);

        string? requested = !string.IsNullOrWhiteSpace(doc.DefaultProxyProfileId)
            ? doc.DefaultProxyProfileId
            : (doc.GlobalDefaultRoute?.Action == ProxyControl.Domain.RouteAction.Proxy
                ? doc.GlobalDefaultRoute.ProfileId
                : null);

        if (string.IsNullOrWhiteSpace(requested))
        {
            return null;
        }

        var matched = doc.Profiles.FirstOrDefault(p =>
            string.Equals(p.ProfileId, requested, StringComparison.OrdinalIgnoreCase) && IsUsable(p));
        return matched?.ProfileId ?? requested;
    }

    public async Task<IReadOnlyList<ActiveRuleItem>> GetActiveRulesAsync(CancellationToken cancellationToken = default)
    {
        var doc = await LoadPolicyDocAsync(cancellationToken).ConfigureAwait(false);

        return doc.Rules.Select(r => new ActiveRuleItem
        {
            RuleId = r.RuleId,
            Scope = r.ScopeKind == ProxyControl.Domain.RuleScopeKind.App ? (r.ScopeId ?? "App") : "Global",
            Pattern = r.DestinationPattern,
            Action = r.Decision.Action.ToString(),
            Direction = r.Direction.ToString(),
            Notes = r.Notes,
            LanOnly = r.Decision.LanOnly,
            IsEnabled = r.IsEnabled
        }).ToList();
    }

    public async Task UpdateRuleDirectionAsync(string ruleId, string direction, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(ruleId)) return;

        var parsedDir = Enum.TryParse<ProxyControl.Contracts.TrafficDirection>(direction, true, out var dir)
            ? dir
            : ProxyControl.Contracts.TrafficDirection.Both;

        var doc = await LoadPolicyDocAsync(cancellationToken).ConfigureAwait(false);
        bool changed = false;
        var updatedRules = doc.Rules.Select(r =>
        {
            if (!string.Equals(r.RuleId, ruleId, StringComparison.Ordinal))
                return r;

            changed = r.Direction != parsedDir;
            return r with { Direction = parsedDir };
        }).ToList();

        if (!changed) return;

        var updatedDoc = doc with { Rules = updatedRules };
        _onPolicySaved?.Invoke(updatedDoc);
        var json = System.Text.Json.JsonSerializer.Serialize(updatedDoc, CoordinatorJsonOpts);

        var saveState = await _coordinator.SaveDraftAsync(new ProxyControl.Contracts.PolicySaveRequestDto { PolicyJson = json }, cancellationToken: cancellationToken).ConfigureAwait(false);
        bool isFirewallScoped = ruleId.StartsWith("fw-", StringComparison.OrdinalIgnoreCase)
            || ruleId.StartsWith("monitor-", StringComparison.OrdinalIgnoreCase)
            || ProxyControl.Domain.EssentialRuleConventions.IsEssentialRuleId(ruleId);
        await ApplyPostSaveAsync(
            doc,
            saveState,
            shouldApplyFirewallOnlyInPendingMode: isFirewallScoped,
            cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public async Task DeleteRuleAsync(string ruleId, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(ruleId)) return;
        var doc = await LoadPolicyDocAsync(cancellationToken).ConfigureAwait(false);

        var deletedRule = doc.Rules.FirstOrDefault(r => string.Equals(r.RuleId, ruleId, StringComparison.Ordinal));
        var updatedRules = doc.Rules.Where(r => !string.Equals(r.RuleId, ruleId, StringComparison.Ordinal)).ToList();
        var updatedDoc = doc with { Rules = updatedRules };
        if (deletedRule != null)
        {
            _onRuleDeleted?.Invoke(updatedDoc, deletedRule);
        }
        _onPolicySaved?.Invoke(updatedDoc);
        var json = System.Text.Json.JsonSerializer.Serialize(updatedDoc, CoordinatorJsonOpts);

        var saveState = await _coordinator.SaveDraftAsync(new ProxyControl.Contracts.PolicySaveRequestDto { PolicyJson = json }, cancellationToken: cancellationToken).ConfigureAwait(false);
        await ApplyPostSaveAsync(
            doc,
            saveState,
            shouldApplyFirewallOnlyInPendingMode: true,
            cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public async Task DeleteAllFirewallRulesAsync(CancellationToken cancellationToken = default)
    {
        var doc = await LoadPolicyDocAsync(cancellationToken).ConfigureAwait(false);

        var updatedRules = doc.Rules.Where(r => r.RuleId.StartsWith("ui-", StringComparison.OrdinalIgnoreCase)).ToList();
        var updatedDoc = doc with { Rules = updatedRules };
        _onPolicySaved?.Invoke(updatedDoc);
        var json = System.Text.Json.JsonSerializer.Serialize(updatedDoc, CoordinatorJsonOpts);

        await _coordinator.SaveDraftAsync(new ProxyControl.Contracts.PolicySaveRequestDto { PolicyJson = json }, cancellationToken: cancellationToken).ConfigureAwait(false);
        var deleteAllResp = await _coordinator.ApplyFirewallOnlyAsync(new ProxyControl.Contracts.PolicyApplyRestartRequestDto(), cancellationToken: cancellationToken).ConfigureAwait(false);
        if (!deleteAllResp.Success)
        {
            throw new InvalidOperationException(ProxyControl.Diagnostics.SecretSanitizer.Sanitize(deleteAllResp.ErrorMessage ?? deleteAllResp.ErrorCode.ToString()));
        }
    }
}

public sealed class FirewallMonitorViewModel : RulesObservableObject, IDisposable
{
    private const int MaxEvents = 1000;
    private const int MaxPendingQueuedEvents = 10000;
    private readonly IFirewallMonitorRuleApplier _ruleApplier;
    private readonly DeduplicatingEventBuffer<FirewallMonitorEvent, MonitorDuplicateKey> _streamEvents;
    private readonly List<FirewallMonitorEvent> _wfpSnapshotEvents = new();
    private readonly HashSet<string> _seenOsConnectionKeys = new(StringComparer.OrdinalIgnoreCase);

    private readonly record struct MonitorDuplicateKey(
        string ProcessName,
        string Destination,
        int Port,
        MonitorTransport Transport,
        TrafficDirection Direction,
        MonitorDecision Decision)
    {
        public static MonitorDuplicateKey From(FirewallMonitorEvent evt) => new(
            (evt.ProcessName ?? string.Empty).Trim(),
            (evt.Destination ?? string.Empty).Trim(),
            evt.Port,
            evt.Transport,
            evt.Direction,
            evt.Decision);
    }

    private sealed class MonitorDuplicateKeyComparer : IEqualityComparer<MonitorDuplicateKey>
    {
        public static readonly MonitorDuplicateKeyComparer Instance = new();

        public bool Equals(MonitorDuplicateKey x, MonitorDuplicateKey y) =>
            x.Port == y.Port
            && x.Transport == y.Transport
            && x.Direction == y.Direction
            && x.Decision == y.Decision
            && string.Equals(x.ProcessName, y.ProcessName, StringComparison.OrdinalIgnoreCase)
            && string.Equals(x.Destination, y.Destination, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode(MonitorDuplicateKey obj)
        {
            var hc = new HashCode();
            hc.Add(obj.ProcessName, StringComparer.OrdinalIgnoreCase);
            hc.Add(obj.Destination, StringComparer.OrdinalIgnoreCase);
            hc.Add(obj.Port);
            hc.Add(obj.Transport);
            hc.Add(obj.Direction);
            hc.Add(obj.Decision);
            return hc.ToHashCode();
        }
    }
    private readonly ConcurrentQueue<FirewallMonitorEvent> _pendingEvents = new();
    private int _pendingEventCount;
    private readonly ConcurrentQueue<IReadOnlyList<FirewallMonitorEvent>> _pendingOsConnectionsBatches = new();
    private IReadOnlyList<FirewallMonitorEvent>? _pendingWfpSnapshot;
    private volatile bool _isUiUpdatesPaused;
    private bool _hasPendingFilterRefresh;
    private readonly BatchObservableCollection<FirewallMonitorEvent> _filteredEvents = new();
    private readonly BatchObservableCollection<ActiveRuleItem> _activeRules = new();
    private readonly HashSet<string> _hiddenProcessSet = new(StringComparer.OrdinalIgnoreCase);
    private readonly BatchObservableCollection<string> _hiddenProcesses = new();

    private bool _blockedOnly;
    private bool _activeOnly;
    private bool _proxyOnly;
    private bool _tunOnly;
    private bool _wfpOnly;
    private string _selectedDirectionFilter = "All";
    private bool _hideDuplicates = true;
    private bool _isHiddenProcessesPopupOpen;
    private FirewallMonitorEvent? _selectedEvent;
    private string _searchText = string.Empty;
    private bool _isFirewallServiceRunning = true;
    private string _firewallServiceStatusText = "Running";
    private string _lastActionStatus = string.Empty;
    private string _selectedProtectionMode = "Normal";
    private bool _showProxySyncedRules;
    private string _rulesSearchText = string.Empty;
    private string _selectedFirewallActionFilter = "All";
    private readonly List<ActiveRuleItem> _allActiveRules = new();
    private readonly Func<Task>? _enableFirewallServiceCallback;
    private readonly Func<Task>? _refreshCallback;
    private readonly Action<FirewallMonitorEvent>? _openRuleModalCallback;
    private readonly Action<ActiveRuleItem>? _editRuleModalCallback;
    private readonly Func<string, Task>? _setProtectionModeCallback;
    private readonly Func<Task>? _allowEssentialsCallback;
    private readonly Func<IReadOnlyList<string>>? _missingEssentialBinariesProvider;
    private readonly Action<bool>? _onHideDuplicatesChanged;
    private readonly Action<IReadOnlyCollection<string>>? _onHiddenProcessesChanged;
    private readonly Func<CancellationToken, Task>? _openLogsFolderCallback;
    private readonly Func<CancellationToken, Task<string?>>? _exportHistoryCallback;

    public FirewallMonitorViewModel(
        IFirewallMonitorRuleApplier ruleApplier,
        Func<Task>? enableFirewallServiceCallback = null,
        Func<Task>? refreshCallback = null,
        Action<FirewallMonitorEvent>? openRuleModalCallback = null,
        Action<ActiveRuleItem>? editRuleModalCallback = null,
        Func<string, Task>? setProtectionModeCallback = null,
        Func<Task>? allowEssentialsCallback = null,
        Func<IReadOnlyList<string>>? missingEssentialBinariesProvider = null,
        Action<bool>? onHideDuplicatesChanged = null,
        Action<IReadOnlyCollection<string>>? onHiddenProcessesChanged = null,
        Func<CancellationToken, Task>? openLogsFolderCallback = null,
        Func<CancellationToken, Task<string?>>? exportHistoryCallback = null)
    {
        _ruleApplier = ruleApplier ?? throw new ArgumentNullException(nameof(ruleApplier));
        _enableFirewallServiceCallback = enableFirewallServiceCallback;
        _refreshCallback = refreshCallback;
        _openRuleModalCallback = openRuleModalCallback;
        _editRuleModalCallback = editRuleModalCallback;
        _setProtectionModeCallback = setProtectionModeCallback;
        _allowEssentialsCallback = allowEssentialsCallback;
        _missingEssentialBinariesProvider = missingEssentialBinariesProvider;
        _onHideDuplicatesChanged = onHideDuplicatesChanged;
        _onHiddenProcessesChanged = onHiddenProcessesChanged;
        _openLogsFolderCallback = openLogsFolderCallback;
        _exportHistoryCallback = exportHistoryCallback;
        _streamEvents = new DeduplicatingEventBuffer<FirewallMonitorEvent, MonitorDuplicateKey>(
            MaxEvents,
            e => e.ProcessName,
            MonitorDuplicateKey.From,
            MonitorDuplicateKeyComparer.Instance,
            e => e.CloneForAggregation(),
            MergeMonitorEvents);

        ConfigureRuleCommand = new RulesRelayCommand(p =>
        {
            if (p is FirewallMonitorEvent evt)
            {
                _openRuleModalCallback?.Invoke(evt);
            }
        });
        EditRuleCommand = new RulesRelayCommand(p =>
        {
            if (p is ActiveRuleItem rule)
            {
                _editRuleModalCallback?.Invoke(rule);
            }
        });
        AddFirewallRuleCommand = new RulesRelayCommand(_ =>
        {
            _openRuleModalCallback?.Invoke(new FirewallMonitorEvent
            {
                ProcessName = string.Empty,
                Destination = string.Empty,
                Transport = MonitorTransport.Wfp,
                Direction = TrafficDirection.Both,
                Decision = MonitorDecision.BlockedWfp
            });
        });
        AllowDomainProxyCommand = new RulesRelayCommand(p => _ = ExecuteOneClickAsync(p, OneClickRuleActionKind.AllowDomainProxy));
        AllowDomainDirectCommand = new RulesRelayCommand(p => _ = ExecuteOneClickAsync(p, OneClickRuleActionKind.AllowDomainDirect));
        AllowWildcardDomainProxyCommand = new RulesRelayCommand(p => _ = ExecuteOneClickAsync(p, OneClickRuleActionKind.AllowWildcardDomainProxy));
        AllowWildcardDomainDirectCommand = new RulesRelayCommand(p => _ = ExecuteOneClickAsync(p, OneClickRuleActionKind.AllowWildcardDomainDirect));
        AllowAppProxyCommand = new RulesRelayCommand(p => _ = ExecuteOneClickAsync(p, OneClickRuleActionKind.AllowAppProxy));
        AllowAppDirectCommand = new RulesRelayCommand(p => _ = ExecuteOneClickAsync(p, OneClickRuleActionKind.AllowAppDirect));
        AllowLanOnlyCommand = new RulesRelayCommand(p => _ = ExecuteOneClickAsync(p, OneClickRuleActionKind.AllowLanOnly));
        AllowEssentialsCommand = new RulesRelayCommand(_ => _ = ExecuteAllowEssentialsSafeAsync());
        BlockForeverCommand = new RulesRelayCommand(p => _ = ExecuteOneClickAsync(p, OneClickRuleActionKind.BlockForeverOverlay));
        HideProcessCommand = new RulesRelayCommand(p => HideProcess(p));
        UnhideProcessCommand = new RulesRelayCommand(p =>
        {
            if (p is string procName) UnhideProcess(procName);
        });
        ClearHiddenProcessesCommand = new RulesRelayCommand(_ => ClearHiddenProcesses());
        ClearCommand = new RulesRelayCommand(_ => ClearEvents());
        DeleteRuleCommand = new RulesRelayCommand(p => _ = ExecuteDeleteRuleAsync(p));
        DeleteAllFirewallRulesCommand = new RulesRelayCommand(_ => _ = ExecuteDeleteAllFirewallRulesAsync());
        RefreshCommand = new RulesRelayCommand(_ =>
        {
            _ = RunSafeFireAndForgetAsync(() => LoadActiveRulesAsync(), nameof(LoadActiveRulesAsync));
            if (_refreshCallback != null)
            {
                _ = RunSafeFireAndForgetAsync(() => _refreshCallback(), "RefreshCallback");
            }
        });
        EnableFirewallServiceCommand = new RulesRelayCommand(_ =>
        {
            if (_enableFirewallServiceCallback != null)
            {
                _ = RunSafeFireAndForgetAsync(() => _enableFirewallServiceCallback(), "EnableFirewallService");
            }
        });
        OpenLogsFolderCommand = new RulesRelayCommand(_ => _ = ExecuteOpenLogsFolderAsync());
        ExportHistoryCommand = new RulesRelayCommand(_ => _ = ExecuteExportHistoryAsync());
        App.LocalizationReloaded += OnLocalizationReloaded;
    }

    public void Dispose()
    {
        App.LocalizationReloaded -= OnLocalizationReloaded;
        ProxyControl.Services.UiPolicySynchronizer.CancelAndDisposeCts(ref _protectionModeApplyCts);
    }

    private void OnLocalizationReloaded()
    {
        OnPropertyChanged(nameof(AllowEssentialsButtonText));
        OnPropertyChanged(nameof(AllowEssentialsTooltipText));
        OnPropertyChanged(nameof(HiddenProcessesButtonText));
    }

    public ObservableCollection<FirewallMonitorEvent> FilteredEvents => _filteredEvents;
    public ObservableCollection<ActiveRuleItem> ActiveRules => _activeRules;
    public ObservableCollection<string> HiddenProcesses => _hiddenProcesses;
    public bool HasHiddenProcesses => _hiddenProcessSet.Count > 0;
    public string HiddenProcessesButtonText => string.Format(
        System.Globalization.CultureInfo.CurrentUICulture,
        GetLocalizedString("Fw_HiddenProcessesFormat", "Hidden ({0})"),
        _hiddenProcessSet.Count);
    public bool IsHiddenProcessesPopupOpen
    {
        get => _isHiddenProcessesPopupOpen;
        set => SetProperty(ref _isHiddenProcessesPopupOpen, value);
    }
    public FirewallMonitorEvent? SelectedEvent
    {
        get => _selectedEvent;
        set
        {
            if (SetProperty(ref _selectedEvent, value))
            {
                OnPropertyChanged(nameof(HasSelectedEvent));
            }
        }
    }
    public bool HasSelectedEvent => SelectedEvent != null;
    public bool IsUiUpdatesPaused => _isUiUpdatesPaused;
    internal int FilterRecalculationCount { get; private set; }

    public bool BlockedOnly
    {
        get => _blockedOnly;
        set { if (SetProperty(ref _blockedOnly, value)) RefreshFilterOrDefer(); }
    }

    public bool ActiveOnly
    {
        get => _activeOnly;
        set { if (SetProperty(ref _activeOnly, value)) RefreshFilterOrDefer(); }
    }

    public bool ProxyOnly
    {
        get => _proxyOnly;
        set { if (SetProperty(ref _proxyOnly, value)) RefreshFilterOrDefer(); }
    }

    public bool TunOnly
    {
        get => _tunOnly;
        set { if (SetProperty(ref _tunOnly, value)) RefreshFilterOrDefer(); }
    }

    public bool WfpOnly
    {
        get => _wfpOnly;
        set { if (SetProperty(ref _wfpOnly, value)) RefreshFilterOrDefer(); }
    }

    public IReadOnlyList<string> AvailableDirectionFilters => WfpPathAndEndpointHelper.TrafficDirectionFilterOptions;

    public string SelectedDirectionFilter
    {
        get => _selectedDirectionFilter;
        set
        {
            string normalized = WfpPathAndEndpointHelper.NormalizeDirectionFilter(value);
            if (SetProperty(ref _selectedDirectionFilter, normalized))
            {
                RefreshFilterOrDefer();
            }
        }
    }

    public bool HideDuplicates
    {
        get => _hideDuplicates;
        set
        {
            if (SetProperty(ref _hideDuplicates, value))
            {
                RefreshFilterOrDefer();
                _onHideDuplicatesChanged?.Invoke(value);
            }
        }
    }

    internal void SetHideDuplicatesFromHost(bool value)
    {
        if (SetProperty(ref _hideDuplicates, value, nameof(HideDuplicates)))
        {
            RefreshFilterOrDefer();
        }
    }

    public string SearchText
    {
        get => _searchText;
        set { if (SetProperty(ref _searchText, value ?? string.Empty)) RefreshFilterOrDefer(); }
    }

    public bool IsFirewallServiceRunning
    {
        get => _isFirewallServiceRunning;
        private set
        {
            if (SetProperty(ref _isFirewallServiceRunning, value))
            {
                OnPropertyChanged(nameof(ShowFirewallServiceWarning));
            }
        }
    }

    public bool ShowFirewallServiceWarning => !IsFirewallServiceRunning;

    public string FirewallServiceStatusText
    {
        get => _firewallServiceStatusText;
        private set => SetProperty(ref _firewallServiceStatusText, value);
    }

    public string LastActionStatus
    {
        get => _lastActionStatus;
        private set => SetProperty(ref _lastActionStatus, value);
    }

    public bool ShowProxySyncedRules
    {
        get => _showProxySyncedRules;
        set { if (SetProperty(ref _showProxySyncedRules, value)) RefreshActiveRulesFilter(); }
    }

    public string RulesSearchText
    {
        get => _rulesSearchText;
        set { if (SetProperty(ref _rulesSearchText, value ?? string.Empty)) RefreshActiveRulesFilter(); }
    }

    public IReadOnlyList<string> AvailableFirewallActionFilters { get; } = new[] { "All", "Allow", "LanOnly", "Block" };
    public IReadOnlyList<string> AvailableDirections { get; } = new[] { "Both", "Outbound", "Inbound" };

    public string SelectedFirewallActionFilter
    {
        get => _selectedFirewallActionFilter;
        set { if (SetProperty(ref _selectedFirewallActionFilter, value ?? "All")) RefreshActiveRulesFilter(); }
    }

    public ICommand ConfigureRuleCommand { get; }
    public ICommand EditRuleCommand { get; }
    public ICommand AddFirewallRuleCommand { get; }
    public ICommand DeleteAllFirewallRulesCommand { get; }
    public ICommand AllowDomainProxyCommand { get; }
    public ICommand AllowDomainDirectCommand { get; }
    public ICommand AllowWildcardDomainProxyCommand { get; }
    public ICommand AllowWildcardDomainDirectCommand { get; }
    public ICommand AllowAppProxyCommand { get; }
    public ICommand AllowAppDirectCommand { get; }
    public ICommand AllowLanOnlyCommand { get; }
    private static readonly System.Resources.ResourceManager StringsRes =
        new("ProxyControl.Resources.Strings", typeof(FirewallMonitorViewModel).Assembly);

    private static string GetLocalizedString(string key, string fallback) =>
        StringsRes.GetString(key, System.Globalization.CultureInfo.CurrentUICulture) ?? fallback;

    public string AllowEssentialsButtonText =>
        GetLocalizedString("Fw_AllowEssentialsButton", "⚡ Allow Essentials (DNS, DHCP, ICMP, NCSI, Cores, ProxyControl)");

    public string AllowEssentialsTooltipText =>
        GetLocalizedString("Fw_AllowEssentialsTooltip", "Allow essential system exceptions (narrow DNS/DoT/DoH 53/853/443 for dnscache and cores, DHCP v4/v6, ICMP Echo for ping.exe, NCSI/nlasvc), ProxyControl.exe, sing-box.exe, and xray.exe");

    public ICommand AllowEssentialsCommand { get; }

    internal async Task ExecuteAllowEssentialsSafeAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            if (_allowEssentialsCallback != null)
            {
                await _allowEssentialsCallback();
                await LoadActiveRulesAsync(cancellationToken);

                var allowedTargets = new List<string>();
                if (_allActiveRules.Any(r => r.IsEnabled && string.Equals(r.RuleId, ProxyControl.Domain.EssentialRuleConventions.ProxyControlRuleId, StringComparison.OrdinalIgnoreCase)))
                {
                    allowedTargets.Add("ProxyControl.exe");
                }
                foreach (ActiveRuleItem rule in _allActiveRules)
                {
                    if (!rule.IsEnabled) continue;
                    if (ProxyControl.Domain.EssentialRuleConventions.TryGetCoreTarget(rule.RuleId, rule.Scope, isAppScope: true, out var targetCore))
                    {
                        string coreName = ProxyControl.Domain.EssentialRuleConventions.GetCoreExecutableName(targetCore);
                        if (!allowedTargets.Contains(coreName, StringComparer.OrdinalIgnoreCase))
                        {
                            allowedTargets.Add(coreName);
                        }
                    }
                }

                string targetSummary = allowedTargets.Count > 0
                    ? string.Join(", ", allowedTargets)
                    : GetLocalizedString("Fw_NoCoreBinariesLabel", "no essential binaries found");

                string status = string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    GetLocalizedString("Fw_AllowedEssentialsFormat", "Allowed essentials: DNS (53/853/443), DHCP (v4/v6), ICMP (ping), NCSI, {0}. System stack and ProxyControl/cores are permitted; browsers and other apps require an explicit rule or AllowOutgoing mode."),
                    targetSummary);

                IReadOnlyList<string>? missing = _missingEssentialBinariesProvider?.Invoke();
                if (missing != null && missing.Count > 0)
                {
                    status += string.Format(
                        System.Globalization.CultureInfo.CurrentUICulture,
                        GetLocalizedString("Fw_MissingBinariesSuffixFormat", " (missing: {0})"),
                        string.Join(", ", missing));
                }

                LastActionStatus = status;
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            ProxyControl.Services.AppLoggerService.Instance.Debug("FirewallMonitor", "Allow essentials cancelled.");
        }
        catch (Exception ex)
        {
            string safeMessage = ProxyControl.Diagnostics.SecretSanitizer.Sanitize(ex.Message);
            ProxyControl.Services.AppLoggerService.Instance.Warning("FirewallMonitor", $"Failed to allow essentials: {safeMessage}");
            LastActionStatus = string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                GetLocalizedString("Fw_AllowEssentialsFailedFormat", "Failed to allow essentials: {0}"),
                safeMessage);
        }
    }
    public ICommand BlockForeverCommand { get; }
    public ICommand HideProcessCommand { get; }
    public ICommand UnhideProcessCommand { get; }
    public ICommand ClearHiddenProcessesCommand { get; }
    public ICommand ClearCommand { get; }
    public ICommand RefreshCommand { get; }
    public ICommand DeleteRuleCommand { get; }
    public ICommand EnableFirewallServiceCommand { get; }
    public ICommand OpenLogsFolderCommand { get; }
    public ICommand ExportHistoryCommand { get; }

    internal Task ExecuteOpenLogsFolderAsync(CancellationToken cancellationToken = default) =>
        ExecuteActionWithStatusAsync(
            async ct =>
            {
                if (_openLogsFolderCallback == null) return null;
                await _openLogsFolderCallback(ct);
                return GetLocalizedString("Fw_LogsFolderOpenedFormat", "Opened firewall logs folder.");
            },
            "Open logs folder",
            "Fw_OpenLogsFolderErrorFormat",
            "Failed to open logs folder: {0}",
            cancellationToken);

    internal Task ExecuteExportHistoryAsync(CancellationToken cancellationToken = default) =>
        ExecuteActionWithStatusAsync(
            async ct =>
            {
                if (_exportHistoryCallback == null) return null;
                string? exportedPath = await _exportHistoryCallback(ct);
                return string.IsNullOrWhiteSpace(exportedPath)
                    ? null
                    : string.Format(
                        System.Globalization.CultureInfo.CurrentUICulture,
                        GetLocalizedString("Fw_HistoryExportedFormat", "Firewall history exported: {0}"),
                        exportedPath);
            },
            "Export firewall history",
            "Fw_ExportHistoryErrorFormat",
            "Failed to export firewall history: {0}",
            cancellationToken);

    private async Task ExecuteActionWithStatusAsync(
        Func<CancellationToken, Task<string?>> action,
        string operationName,
        string errorFormatKey,
        string errorFallbackFormat,
        CancellationToken cancellationToken)
    {
        try
        {
            string? status = await action(cancellationToken);
            if (!string.IsNullOrWhiteSpace(status))
            {
                LastActionStatus = status!;
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            ProxyControl.Services.AppLoggerService.Instance.Debug("FirewallMonitor", $"{operationName} cancelled.");
        }
        catch (Exception ex)
        {
            string safeMessage = ProxyControl.Diagnostics.SecretSanitizer.Sanitize(ex.Message);
            ProxyControl.Services.AppLoggerService.Instance.Warning("FirewallMonitor", $"{operationName} failed: {safeMessage}");
            LastActionStatus = string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                GetLocalizedString(errorFormatKey, errorFallbackFormat),
                safeMessage);
        }
    }

    public IReadOnlyList<string> AvailableProtectionModes { get; } = new[]
    {
        "Normal",
        "BlockAll",
        "AllowOutgoing",
        "Disabled"
    };

    private CancellationTokenSource? _protectionModeApplyCts;
    private long _protectionModeApplySeq;

    internal Task? LastProtectionModeApplyTask { get; private set; }

    internal void SetSelectedProtectionModeWithoutCallback(string mode)
    {
        if (string.IsNullOrWhiteSpace(mode)) return;
        SetProperty(ref _selectedProtectionMode, mode, nameof(SelectedProtectionMode));
    }

    public string SelectedProtectionMode
    {
        get => _selectedProtectionMode;
        set
        {
            string previousMode = _selectedProtectionMode;
            if (SetProperty(ref _selectedProtectionMode, value))
            {
                LastActionStatus = string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    GetLocalizedString("Fw_ModeChangedFormat", "Firewall mode: {0}"),
                    value);
                if (_setProtectionModeCallback != null && !string.IsNullOrWhiteSpace(value))
                {
                    var nextCts = new CancellationTokenSource();
                    ProxyControl.Services.UiPolicySynchronizer.CancelAndDisposeCts(ref _protectionModeApplyCts, nextCts);
                    long seq = Interlocked.Increment(ref _protectionModeApplySeq);
                    LastProtectionModeApplyTask = ApplyProtectionModeSafeAsync(previousMode, value, seq, nextCts.Token);
                }
            }
        }
    }

    private async Task ApplyProtectionModeSafeAsync(string previousMode, string mode, long applySeq, CancellationToken cancellationToken = default)
    {
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            await _setProtectionModeCallback!(mode);
            if (applySeq == Volatile.Read(ref _protectionModeApplySeq) && !cancellationToken.IsCancellationRequested)
            {
                LastActionStatus = string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    GetLocalizedString("Fw_ModeAppliedFormat", "Firewall mode applied: {0}"),
                    mode);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            ProxyControl.Services.AppLoggerService.Instance.Debug("FirewallMonitor", $"Applying mode {mode} cancelled.");
        }
        catch (Exception ex)
        {
            if (applySeq != Volatile.Read(ref _protectionModeApplySeq) || cancellationToken.IsCancellationRequested)
            {
                return;
            }
            SetSelectedProtectionModeWithoutCallback(previousMode);
            string safeMessage = ProxyControl.Diagnostics.SecretSanitizer.Sanitize(ex.Message);
            ProxyControl.Services.AppLoggerService.Instance.Warning("FirewallMonitor", $"Error applying mode {mode}: {safeMessage}");
            LastActionStatus = string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                GetLocalizedString("Fw_ModeApplyErrorFormat", "Error applying mode {0}: {1}"),
                mode,
                safeMessage);
        }
    }

    public void UpdateFirewallServiceStatus(bool isRunning, string statusText)
    {
        IsFirewallServiceRunning = isRunning;
        FirewallServiceStatusText = statusText ?? string.Empty;
    }

    public void EnqueueEvent(FirewallMonitorEvent evt)
    {
        if (evt == null) return;
        _pendingEvents.Enqueue(evt);
        int count = Interlocked.Increment(ref _pendingEventCount);
        while (count > MaxPendingQueuedEvents && _pendingEvents.TryDequeue(out _))
        {
            count = Interlocked.Decrement(ref _pendingEventCount);
        }
    }

    public void EnqueueEvents(IEnumerable<FirewallMonitorEvent> events)
    {
        if (events == null) return;
        foreach (var evt in events)
        {
            EnqueueEvent(evt);
        }
    }

    public void EnqueueNewOsConnections(IEnumerable<FirewallMonitorEvent> osConnections)
    {
        if (osConnections == null) return;
        var batch = osConnections.Where(e => e != null).ToList();
        if (batch.Count > 0)
        {
            _pendingOsConnectionsBatches.Enqueue(batch);
        }
    }

    public void EnqueueWfpEventsSnapshot(IEnumerable<FirewallMonitorEvent> wfpEvents)
    {
        var snapshot = wfpEvents?.Where(e => e != null).ToList() ?? new List<FirewallMonitorEvent>();
        Interlocked.Exchange(ref _pendingWfpSnapshot, snapshot);
    }

    public void SetUiUpdatesPaused(bool isPaused)
    {
        if (_isUiUpdatesPaused == isPaused) return;
        _isUiUpdatesPaused = isPaused;
        if (!isPaused)
        {
            FlushPendingEvents();
            if (_hasPendingFilterRefresh)
            {
                _hasPendingFilterRefresh = false;
                RefreshFilter();
            }
        }
    }

    public int FlushPendingEvents()
    {
        int processed = 0;
        bool changed = false;

        while (_pendingEvents.TryDequeue(out var evt))
        {
            Interlocked.Decrement(ref _pendingEventCount);
            AddStreamEvent(evt);
            processed++;
            changed = true;
        }

        while (_pendingOsConnectionsBatches.TryDequeue(out var osBatch))
        {
            foreach (var evt in osBatch)
            {
                var key = $"{evt.ProcessName}|{evt.Destination}|{evt.Port}";
                if (_seenOsConnectionKeys.Add(key))
                {
                    AddStreamEvent(evt);
                    changed = true;
                }
                processed++;
            }
        }

        var wfpSnapshot = Interlocked.Exchange(ref _pendingWfpSnapshot, null);
        if (wfpSnapshot != null)
        {
            _wfpSnapshotEvents.Clear();
            _wfpSnapshotEvents.AddRange(wfpSnapshot);
            changed = true;
        }

        if (changed)
        {
            _hasPendingFilterRefresh = true;
        }

        if (!_isUiUpdatesPaused && _hasPendingFilterRefresh)
        {
            _hasPendingFilterRefresh = false;
            RefreshFilter();
        }

        return processed;
    }

    public void IngestEvent(FirewallMonitorEvent evt)
    {
        if (evt == null) return;
        AddStreamEvent(evt);
        RefreshFilterOrDefer();
    }

    public void IngestNewOsConnections(IEnumerable<FirewallMonitorEvent> osConnections)
    {
        if (osConnections == null) return;
        bool added = false;
        foreach (var evt in osConnections)
        {
            var key = $"{evt.ProcessName}|{evt.Destination}|{evt.Port}";
            if (_seenOsConnectionKeys.Add(key))
            {
                AddStreamEvent(evt);
                added = true;
            }
        }

        if (added)
        {
            RefreshFilterOrDefer();
        }
    }

    public void ReplaceWfpEvents(IEnumerable<FirewallMonitorEvent> wfpEvents)
    {
        _wfpSnapshotEvents.Clear();
        if (wfpEvents != null)
        {
            _wfpSnapshotEvents.AddRange(wfpEvents.Where(e => e != null));
        }
        RefreshFilterOrDefer();
    }

    public void ClearEvents()
    {
        while (_pendingEvents.TryDequeue(out _))
        {
            Interlocked.Decrement(ref _pendingEventCount);
        }
        while (_pendingOsConnectionsBatches.TryDequeue(out _)) { }
        Interlocked.Exchange(ref _pendingWfpSnapshot, null);
        _streamEvents.Clear();
        _wfpSnapshotEvents.Clear();
        _seenOsConnectionKeys.Clear();
        _hasPendingFilterRefresh = false;
        _filteredEvents.Clear();
    }

    private void AddStreamEvent(FirewallMonitorEvent evt) => _streamEvents.Add(evt);

    private static void MergeMonitorEvents(FirewallMonitorEvent target, FirewallMonitorEvent incoming)
    {
        target.RepeatCount += Math.Max(1, incoming.RepeatCount);
        if (incoming.TimestampUtc >= target.TimestampUtc)
        {
            target.TimestampUtc = incoming.TimestampUtc;
            if (!string.IsNullOrWhiteSpace(incoming.RuleIdOrReason))
            {
                target.RuleIdOrReason = incoming.RuleIdOrReason;
            }
        }
        if (target.AppIcon == null && incoming.AppIcon != null)
        {
            target.AppIcon = incoming.AppIcon;
        }
        if (string.IsNullOrWhiteSpace(target.ProcessPath) && !string.IsNullOrWhiteSpace(incoming.ProcessPath))
        {
            target.ProcessPath = incoming.ProcessPath;
        }
        if (incoming.IsActiveConnection)
        {
            target.IsActiveConnection = true;
        }
    }

    private void RefreshFilterOrDefer()
    {
        if (_isUiUpdatesPaused)
        {
            _hasPendingFilterRefresh = true;
            return;
        }
        _hasPendingFilterRefresh = false;
        RefreshFilter();
    }

    public async Task ApplyOneClickActionAsync(
        FirewallMonitorEvent evt,
        OneClickRuleActionKind actionKind,
        CancellationToken cancellationToken = default)
    {
        if (evt == null) return;

        var domainPattern = actionKind is OneClickRuleActionKind.AllowWildcardDomainProxy
            or OneClickRuleActionKind.AllowWildcardDomainDirect
            ? ToWildcardDomain(evt.Destination)
            : evt.Destination;

        var request = new FirewallMonitorRuleRequest
        {
            ActionKind = actionKind,
            ProcessName = evt.ProcessName,
            ProcessPath = evt.ProcessPath,
            DomainPattern = domainPattern,
            Port = evt.Port
        };

        await _ruleApplier.ApplyRuleAsync(request, cancellationToken).ConfigureAwait(false);
        string localizedAction = GetLocalizedString("Loc_Val_" + actionKind, actionKind.ToString());
        string appliedFormat = GetLocalizedString("Fw_RuleAppliedStatusFormat", "{0}: {1}");
        LastActionStatus = string.Format(
            System.Globalization.CultureInfo.CurrentUICulture,
            appliedFormat,
            localizedAction,
            !string.IsNullOrWhiteSpace(domainPattern) ? domainPattern : evt.ProcessName);
        await LoadActiveRulesAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task LoadActiveRulesAsync(CancellationToken cancellationToken = default)
    {
        var rules = await _ruleApplier.GetActiveRulesAsync(cancellationToken).ConfigureAwait(false);
        var app = System.Windows.Application.Current;
        if (app?.Dispatcher != null && !app.Dispatcher.CheckAccess())
        {
            await app.Dispatcher.InvokeAsync(() =>
            {
                _allActiveRules.Clear();
                _allActiveRules.AddRange(rules);
                RefreshActiveRulesFilter();
            });
        }
        else
        {
            _allActiveRules.Clear();
            _allActiveRules.AddRange(rules);
            RefreshActiveRulesFilter();
        }
    }

    public async Task UpdateRuleDirectionAsync(
        ActiveRuleItem? rule,
        string? direction,
        CancellationToken cancellationToken = default)
    {
        if (rule == null || string.IsNullOrWhiteSpace(direction) || string.Equals(rule.Direction, direction, StringComparison.OrdinalIgnoreCase)) return;

        try
        {
            await _ruleApplier.UpdateRuleDirectionAsync(rule.RuleId, direction, cancellationToken);
            string localizedDirection = GetLocalizedString("Loc_Val_" + direction, direction);
            string updatedFormat = GetLocalizedString("Fw_RuleDirectionUpdatedFormat", "{0}: {1}");
            LastActionStatus = string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                updatedFormat,
                rule.Pattern,
                localizedDirection);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            ProxyControl.Services.AppLoggerService.Instance.Warning(
                "FirewallMonitor",
                $"Failed to update rule direction ({rule.RuleId}): {ex.Message}");
            string format = GetLocalizedString(
                "Fw_RuleDirectionUpdateFailedFormat",
                "Failed to update rule direction: {0}");
            LastActionStatus = string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                format,
                ex.Message);
        }

        await LoadActiveRulesAsync(cancellationToken).ConfigureAwait(false);
    }

    private void RefreshActiveRulesFilter()
    {
        var q = _rulesSearchText.Trim();
        var actionFilter = _selectedFirewallActionFilter;
        var filtered = _allActiveRules
            .Where(r => _showProxySyncedRules || !r.IsProxySynced)
            .Where(r => string.Equals(actionFilter, "All", StringComparison.OrdinalIgnoreCase)
                || string.Equals(r.ActionDisplay, actionFilter, StringComparison.OrdinalIgnoreCase)
                || string.Equals(r.Action, actionFilter, StringComparison.OrdinalIgnoreCase))
            .Where(r => string.IsNullOrEmpty(q)
                || r.Scope.Contains(q, StringComparison.OrdinalIgnoreCase)
                || r.Pattern.Contains(q, StringComparison.OrdinalIgnoreCase)
                || r.ActionDisplay.Contains(q, StringComparison.OrdinalIgnoreCase)
                || r.Direction.Contains(q, StringComparison.OrdinalIgnoreCase))
            .ToList();

        _activeRules.ReplaceAll(filtered);
    }

    private static async Task RunSafeFireAndForgetAsync(Func<Task> action, string operationName)
    {
        try
        {
            await action().ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            ProxyControl.Services.AppLoggerService.Instance.Debug("FirewallMonitor", $"{operationName} cancelled.");
        }
        catch (Exception ex)
        {
            ProxyControl.Services.AppLoggerService.Instance.Warning(
                "FirewallMonitor",
                ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"{operationName} failed: {ex.Message}"));
        }
    }

    private async Task ExecuteDeleteAllFirewallRulesAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            LastActionStatus = GetLocalizedString("Fw_DeletingAllRules", "Deleting all Firewall rules...");
            await _ruleApplier.DeleteAllFirewallRulesAsync(cancellationToken);
            await LoadActiveRulesAsync(cancellationToken);
            LastActionStatus = GetLocalizedString("Fw_DeletedAllRules", "Deleted all Firewall rules (Proxy rules preserved)");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            ProxyControl.Services.AppLoggerService.Instance.Debug("FirewallMonitor", "Delete all firewall rules cancelled.");
        }
        catch (Exception ex)
        {
            string safeMessage = ProxyControl.Diagnostics.SecretSanitizer.Sanitize(ex.Message);
            ProxyControl.Services.AppLoggerService.Instance.Warning("FirewallMonitor", $"Error deleting firewall rules: {safeMessage}");
            LastActionStatus = string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                GetLocalizedString("Fw_ErrorDeletingRulesFormat", "Error deleting firewall rules: {0}"),
                safeMessage);
        }
    }

    private async Task ExecuteDeleteRuleAsync(object? parameter, CancellationToken cancellationToken = default)
    {
        if (parameter is not ActiveRuleItem rule)
            return;

        try
        {
            LastActionStatus = string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                GetLocalizedString("Fw_DeletingRuleFormat", "Deleting rule {0}..."),
                rule.RuleId);
            await _ruleApplier.DeleteRuleAsync(rule.RuleId, cancellationToken);
            await LoadActiveRulesAsync(cancellationToken);
            LastActionStatus = string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                GetLocalizedString("Fw_DeletedRuleFormat", "Deleted rule: {0} ({1})"),
                rule.Pattern,
                rule.Scope);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            ProxyControl.Services.AppLoggerService.Instance.Debug("FirewallMonitor", "Delete rule cancelled.");
        }
        catch (Exception ex)
        {
            string safeMessage = ProxyControl.Diagnostics.SecretSanitizer.Sanitize(ex.Message);
            ProxyControl.Services.AppLoggerService.Instance.Warning("FirewallMonitor", $"Error deleting rule {rule.RuleId}: {safeMessage}");
            LastActionStatus = string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                GetLocalizedString("Fw_ErrorDeletingRuleFormat", "Error deleting rule: {0}"),
                safeMessage);
        }
    }

    private async Task ExecuteOneClickAsync(object? parameter, OneClickRuleActionKind actionKind, CancellationToken cancellationToken = default)
    {
        if (parameter is not FirewallMonitorEvent evt)
            return;

        try
        {
            LastActionStatus = string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                GetLocalizedString("Fw_ApplyingActionFormat", "Applying {0}..."),
                actionKind);
            await ApplyOneClickActionAsync(evt, actionKind, cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            ProxyControl.Services.AppLoggerService.Instance.Debug("FirewallMonitor", $"One-click action {actionKind} cancelled.");
        }
        catch (Exception ex)
        {
            string safeMessage = ProxyControl.Diagnostics.SecretSanitizer.Sanitize(ex.Message);
            ProxyControl.Services.AppLoggerService.Instance.Warning("FirewallMonitor", $"Error ({actionKind}): {safeMessage}");
            string localizedAction = GetLocalizedString("Loc_Val_" + actionKind, actionKind.ToString());
            string errorFormat = GetLocalizedString("Fw_OneClickErrorFormat", "Error ({0}): {1}");
            LastActionStatus = string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                errorFormat,
                localizedAction,
                safeMessage);
        }
    }

    public void HideProcess(object? parameter)
    {
        string? processName = parameter switch
        {
            FirewallMonitorEvent evt => evt.ProcessName,
            string s => s,
            null => SelectedEvent?.ProcessName,
            _ => null
        };

        if (string.IsNullOrWhiteSpace(processName)) return;
        var trimmed = processName.Trim();
        if (!_hiddenProcessSet.Add(trimmed)) return;

        SyncHiddenProcessesCollection(notifyHost: true);
        RefreshFilterOrDefer();
    }

    public void UnhideProcess(string? processName)
    {
        if (string.IsNullOrWhiteSpace(processName)) return;
        if (!_hiddenProcessSet.Remove(processName.Trim())) return;

        if (_hiddenProcessSet.Count == 0)
        {
            IsHiddenProcessesPopupOpen = false;
        }
        SyncHiddenProcessesCollection(notifyHost: true);
        RefreshFilterOrDefer();
    }

    public void ClearHiddenProcesses()
    {
        if (_hiddenProcessSet.Count == 0) return;
        _hiddenProcessSet.Clear();
        IsHiddenProcessesPopupOpen = false;
        SyncHiddenProcessesCollection(notifyHost: true);
        RefreshFilterOrDefer();
    }

    internal void SetHiddenProcessesFromHost(IEnumerable<string>? processes)
    {
        var next = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (processes != null)
        {
            foreach (var p in processes)
            {
                if (!string.IsNullOrWhiteSpace(p))
                {
                    next.Add(p.Trim());
                }
            }
        }

        if (_hiddenProcessSet.SetEquals(next)) return;

        _hiddenProcessSet.Clear();
        foreach (var p in next)
        {
            _hiddenProcessSet.Add(p);
        }

        if (_hiddenProcessSet.Count == 0)
        {
            IsHiddenProcessesPopupOpen = false;
        }
        SyncHiddenProcessesCollection(notifyHost: false);
        RefreshFilterOrDefer();
    }

    private void SyncHiddenProcessesCollection(bool notifyHost)
    {
        var ordered = _hiddenProcessSet.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToList();
        _hiddenProcesses.ReplaceAll(ordered);
        OnPropertyChanged(nameof(HasHiddenProcesses));
        OnPropertyChanged(nameof(HiddenProcessesButtonText));
        if (notifyHost)
        {
            _onHiddenProcessesChanged?.Invoke(ordered);
        }
    }

    private void RefreshFilter()
    {
        FilterRecalculationCount++;
        FirewallMonitorEvent? previousSelected = _selectedEvent;
        var query = _searchText.Trim();
        IEnumerable<FirewallMonitorEvent> source = BuildVisibleEventSource();
        var filtered = source
            .Where(e => !FeedProcessFilterHelper.MatchesHiddenProcess(_hiddenProcessSet, e.ProcessName, e.ProcessPath))
            .Where(e => !_blockedOnly || e.IsBlocked)
            .Where(e => !_activeOnly || e.IsActiveConnection)
            .Where(e => !_proxyOnly || e.Transport == MonitorTransport.Proxy)
            .Where(e => !_tunOnly || e.Transport == MonitorTransport.Tun)
            .Where(e => !_wfpOnly || e.Transport == MonitorTransport.Wfp)
            .Where(e => WfpPathAndEndpointHelper.MatchesDirectionFilter(e.Direction, _selectedDirectionFilter))
            .Where(e => string.IsNullOrEmpty(query)
                || e.ProcessName.Contains(query, StringComparison.OrdinalIgnoreCase)
                || e.Destination.Contains(query, StringComparison.OrdinalIgnoreCase)
                || e.DirectionDisplay.Contains(query, StringComparison.OrdinalIgnoreCase)
                || e.RuleIdOrReason.Contains(query, StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(e => e.TimestampUtc)
            .ToList();

        _filteredEvents.ReplaceAll(filtered);

        if (previousSelected != null)
        {
            SelectedEvent = ScrollAndSelectionPreserver.FindRestoredSelection(
                filtered,
                previousSelected,
                (e, prev) =>
                    e.Transport == prev.Transport &&
                    e.Direction == prev.Direction &&
                    e.Decision == prev.Decision &&
                    e.Port == prev.Port &&
                    string.Equals(e.ProcessName, prev.ProcessName, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(e.Destination, prev.Destination, StringComparison.OrdinalIgnoreCase),
                (e, prev) => string.Equals(e.Id, prev.Id, StringComparison.Ordinal));
        }
    }

    private IEnumerable<FirewallMonitorEvent> BuildVisibleEventSource()
    {
        if (!_hideDuplicates)
        {
            var raw = _streamEvents.GetRawOldestFirst();
            if (_wfpSnapshotEvents.Count == 0)
                return raw;

            raw.AddRange(_wfpSnapshotEvents);
            return raw;
        }

        var stream = _streamEvents.GetAggregatedOldestFirst();
        if (_wfpSnapshotEvents.Count == 0)
            return stream;

        var combined = new Dictionary<MonitorDuplicateKey, FirewallMonitorEvent>(MonitorDuplicateKeyComparer.Instance);
        var ordered = new List<FirewallMonitorEvent>(stream.Count + _wfpSnapshotEvents.Count);
        foreach (var item in stream)
        {
            var key = MonitorDuplicateKey.From(item);
            if (!combined.ContainsKey(key))
            {
                combined[key] = item;
                ordered.Add(item);
            }
        }

        foreach (var wfp in _wfpSnapshotEvents)
        {
            var key = MonitorDuplicateKey.From(wfp);
            if (combined.TryGetValue(key, out var existing))
            {
                if (_streamEvents.TryGetAggregated(key, out var streamAgg) && ReferenceEquals(existing, streamAgg))
                {
                    var copy = existing.CloneForAggregation();
                    MergeMonitorEvents(copy, wfp);
                    combined[key] = copy;
                    int idx = ordered.IndexOf(existing);
                    if (idx >= 0) ordered[idx] = copy;
                }
                else
                {
                    MergeMonitorEvents(existing, wfp);
                }
            }
            else
            {
                var clone = wfp.CloneForAggregation();
                combined[key] = clone;
                ordered.Add(clone);
            }
        }

        return ordered;
    }

    public static string? ResolveProcessPath(string? processName, string? processPath) =>
        ProxyControl.Services.DefaultProcessCatalogService.ResolveExecutablePath(processName, processPath);

    private static string ToWildcardDomain(string destination)
    {
        if (string.IsNullOrWhiteSpace(destination))
            return string.Empty;

        var clean = destination.Trim();
        if (clean.StartsWith("*.", StringComparison.Ordinal))
            return clean;

        var parts = clean.Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 2)
        {
            return $"*.{string.Join('.', parts.Skip(parts.Length - 2))}";
        }

        return $"*.{clean}";
    }
}
