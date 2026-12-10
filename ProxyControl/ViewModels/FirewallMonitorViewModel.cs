using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Input;
using System.Windows.Media;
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
    public DateTimeOffset TimestampUtc { get; init; } = DateTimeOffset.UtcNow;
    public string TimeText => TimestampUtc.ToLocalTime().ToString("HH:mm:ss");
    public string ProcessName { get; init; } = string.Empty;
    public string ProcessPath { get; init; } = string.Empty;
    public ImageSource? AppIcon { get; set; }
    public string Destination { get; init; } = string.Empty;
    public int Port { get; init; }
    public string DestinationDisplay => Port > 0 ? $"{Destination}:{Port}" : Destination;
    public MonitorTransport Transport { get; init; }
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
    public string RuleIdOrReason { get; init; } = string.Empty;
    public bool IsActiveConnection { get; init; }
    public bool IsBlocked => Decision is MonitorDecision.BlockedDefaultDeny
        or MonitorDecision.BlockedRule
        or MonitorDecision.BlockedWfp;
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

    public CoordinatorFirewallMonitorRuleApplier(
        ProxyControl.Contracts.INetworkCoordinator coordinator,
        Action<ProxyControl.Domain.PolicyDocument>? onPolicySaved = null)
    {
        _coordinator = coordinator ?? throw new ArgumentNullException(nameof(coordinator));
        _onPolicySaved = onPolicySaved;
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

        string? targetProfileId = null;
        if (action == ProxyControl.Domain.RouteAction.Proxy)
        {
            targetProfileId = !string.IsNullOrWhiteSpace(doc.DefaultProxyProfileId)
                ? doc.DefaultProxyProfileId
                : doc.Profiles.FirstOrDefault(p => p.IsEnabled)?.ProfileId;
        }

        var newRule = new ProxyControl.Domain.PolicyRule(
            RuleId: ruleId,
            ScopeKind: scopeKind,
            ScopeId: resolvedScopeId,
            MatchKind: matchKind,
            DestinationPattern: destPattern,
            Decision: new ProxyControl.Domain.RouteDecision(action, targetProfileId, isLanOnly),
            IsEnabled: true,
            Notes: isLanOnly ? "LanOnly" : null);

        var updatedRules = doc.Rules.ToList();
        updatedRules.Add(newRule);

        var updatedDoc = doc with { Rules = updatedRules };
        _onPolicySaved?.Invoke(updatedDoc);
        var json = System.Text.Json.JsonSerializer.Serialize(updatedDoc, CoordinatorJsonOpts);

        await _coordinator.SaveDraftAsync(new ProxyControl.Contracts.PolicySaveRequestDto { PolicyJson = json }, cancellationToken: cancellationToken).ConfigureAwait(false);
        var applyResp = await _coordinator.ApplyFirewallOnlyAsync(new ProxyControl.Contracts.PolicyApplyRestartRequestDto(), cancellationToken: cancellationToken).ConfigureAwait(false);
        if (!applyResp.Success && !string.IsNullOrWhiteSpace(applyResp.ErrorMessage))
        {
            throw new InvalidOperationException(applyResp.ErrorMessage);
        }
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

        await _coordinator.SaveDraftAsync(new ProxyControl.Contracts.PolicySaveRequestDto { PolicyJson = json }, cancellationToken: cancellationToken).ConfigureAwait(false);
        if (ruleId.StartsWith("fw-", StringComparison.OrdinalIgnoreCase)
            || ruleId.StartsWith("monitor-", StringComparison.OrdinalIgnoreCase)
            || ProxyControl.Domain.EssentialRuleConventions.IsEssentialRuleId(ruleId))
        {
            var applyResp = await _coordinator.ApplyFirewallOnlyAsync(new ProxyControl.Contracts.PolicyApplyRestartRequestDto(), cancellationToken: cancellationToken).ConfigureAwait(false);
            if (!applyResp.Success && !string.IsNullOrWhiteSpace(applyResp.ErrorMessage))
            {
                throw new InvalidOperationException(applyResp.ErrorMessage);
            }
        }
    }

    public async Task DeleteRuleAsync(string ruleId, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(ruleId)) return;
        var doc = await LoadPolicyDocAsync(cancellationToken).ConfigureAwait(false);

        var updatedRules = doc.Rules.Where(r => !string.Equals(r.RuleId, ruleId, StringComparison.Ordinal)).ToList();
        var updatedDoc = doc with { Rules = updatedRules };
        _onPolicySaved?.Invoke(updatedDoc);
        var json = System.Text.Json.JsonSerializer.Serialize(updatedDoc, CoordinatorJsonOpts);

        await _coordinator.SaveDraftAsync(new ProxyControl.Contracts.PolicySaveRequestDto { PolicyJson = json }, cancellationToken: cancellationToken).ConfigureAwait(false);
        await _coordinator.ApplyFirewallOnlyAsync(new ProxyControl.Contracts.PolicyApplyRestartRequestDto(), cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public async Task DeleteAllFirewallRulesAsync(CancellationToken cancellationToken = default)
    {
        var doc = await LoadPolicyDocAsync(cancellationToken).ConfigureAwait(false);

        var updatedRules = doc.Rules.Where(r => r.RuleId.StartsWith("ui-", StringComparison.OrdinalIgnoreCase)).ToList();
        var updatedDoc = doc with { Rules = updatedRules };
        _onPolicySaved?.Invoke(updatedDoc);
        var json = System.Text.Json.JsonSerializer.Serialize(updatedDoc, CoordinatorJsonOpts);

        await _coordinator.SaveDraftAsync(new ProxyControl.Contracts.PolicySaveRequestDto { PolicyJson = json }, cancellationToken: cancellationToken).ConfigureAwait(false);
        await _coordinator.ApplyFirewallOnlyAsync(new ProxyControl.Contracts.PolicyApplyRestartRequestDto(), cancellationToken: cancellationToken).ConfigureAwait(false);
    }
}

public sealed class FirewallMonitorViewModel : RulesObservableObject
{
    private const int MaxEvents = 1000;
    private const int MaxPendingQueuedEvents = 10000;
    private readonly IFirewallMonitorRuleApplier _ruleApplier;
    private readonly List<FirewallMonitorEvent> _allEvents = new();
    private readonly HashSet<string> _seenOsConnectionKeys = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentQueue<FirewallMonitorEvent> _pendingEvents = new();
    private int _pendingEventCount;
    private readonly ConcurrentQueue<IReadOnlyList<FirewallMonitorEvent>> _pendingOsConnectionsBatches = new();
    private IReadOnlyList<FirewallMonitorEvent>? _pendingWfpSnapshot;
    private volatile bool _isUiUpdatesPaused;
    private bool _hasPendingFilterRefresh;
    private readonly BatchObservableCollection<FirewallMonitorEvent> _filteredEvents = new();
    private readonly BatchObservableCollection<ActiveRuleItem> _activeRules = new();

    private bool _blockedOnly;
    private bool _activeOnly;
    private bool _proxyOnly;
    private bool _tunOnly;
    private bool _wfpOnly;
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

    public FirewallMonitorViewModel(
        IFirewallMonitorRuleApplier ruleApplier,
        Func<Task>? enableFirewallServiceCallback = null,
        Func<Task>? refreshCallback = null,
        Action<FirewallMonitorEvent>? openRuleModalCallback = null,
        Action<ActiveRuleItem>? editRuleModalCallback = null,
        Func<string, Task>? setProtectionModeCallback = null,
        Func<Task>? allowEssentialsCallback = null,
        Func<IReadOnlyList<string>>? missingEssentialBinariesProvider = null)
    {
        _ruleApplier = ruleApplier ?? throw new ArgumentNullException(nameof(ruleApplier));
        _enableFirewallServiceCallback = enableFirewallServiceCallback;
        _refreshCallback = refreshCallback;
        _openRuleModalCallback = openRuleModalCallback;
        _editRuleModalCallback = editRuleModalCallback;
        _setProtectionModeCallback = setProtectionModeCallback;
        _allowEssentialsCallback = allowEssentialsCallback;
        _missingEssentialBinariesProvider = missingEssentialBinariesProvider;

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
                Decision = MonitorDecision.BlockedWfp
            });
        });
        AllowDomainProxyCommand = new RulesRelayCommand(p => ExecuteOneClick(p, OneClickRuleActionKind.AllowDomainProxy));
        AllowDomainDirectCommand = new RulesRelayCommand(p => ExecuteOneClick(p, OneClickRuleActionKind.AllowDomainDirect));
        AllowWildcardDomainProxyCommand = new RulesRelayCommand(p => ExecuteOneClick(p, OneClickRuleActionKind.AllowWildcardDomainProxy));
        AllowWildcardDomainDirectCommand = new RulesRelayCommand(p => ExecuteOneClick(p, OneClickRuleActionKind.AllowWildcardDomainDirect));
        AllowAppProxyCommand = new RulesRelayCommand(p => ExecuteOneClick(p, OneClickRuleActionKind.AllowAppProxy));
        AllowAppDirectCommand = new RulesRelayCommand(p => ExecuteOneClick(p, OneClickRuleActionKind.AllowAppDirect));
        AllowLanOnlyCommand = new RulesRelayCommand(p => ExecuteOneClick(p, OneClickRuleActionKind.AllowLanOnly));
        AllowEssentialsCommand = new RulesRelayCommand(_ => _ = ExecuteAllowEssentialsSafeAsync());
        BlockForeverCommand = new RulesRelayCommand(p => ExecuteOneClick(p, OneClickRuleActionKind.BlockForeverOverlay));
        ClearCommand = new RulesRelayCommand(_ => ClearEvents());
        DeleteRuleCommand = new RulesRelayCommand(p => ExecuteDeleteRule(p));
        DeleteAllFirewallRulesCommand = new RulesRelayCommand(_ => ExecuteDeleteAllFirewallRules());
        RefreshCommand = new RulesRelayCommand(_ =>
        {
            _ = LoadActiveRulesAsync();
            if (_refreshCallback != null)
            {
                _ = _refreshCallback();
            }
        });
        EnableFirewallServiceCommand = new RulesRelayCommand(_ =>
        {
            if (_enableFirewallServiceCallback != null)
            {
                _ = _enableFirewallServiceCallback();
            }
        });
    }

    public ObservableCollection<FirewallMonitorEvent> FilteredEvents => _filteredEvents;
    public ObservableCollection<ActiveRuleItem> ActiveRules => _activeRules;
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
        GetLocalizedString("Fw_AllowEssentialsButton", "⚡ Allow Essentials (DNS, DHCP, Cores, ProxyControl)");

    public string AllowEssentialsTooltipText =>
        GetLocalizedString("Fw_AllowEssentialsTooltip", "Allow essential system exceptions (narrow DNS/DoT/DoH 53/853/443 for dnscache and cores, DHCP v4/v6), ProxyControl.exe, sing-box.exe, and xray.exe");

    public ICommand AllowEssentialsCommand { get; }

    internal async Task ExecuteAllowEssentialsSafeAsync()
    {
        try
        {
            if (_allowEssentialsCallback != null)
            {
                await _allowEssentialsCallback();
                await LoadActiveRulesAsync();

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
                    GetLocalizedString("Fw_AllowedEssentialsFormat", "Allowed essentials: DNS (53/853/443), DHCP (v4/v6), {0}"),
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
        catch (Exception ex)
        {
            LastActionStatus = string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                GetLocalizedString("Fw_AllowEssentialsFailedFormat", "Failed to allow essentials: {0}"),
                ex.Message);
        }
    }
    public ICommand BlockForeverCommand { get; }
    public ICommand ClearCommand { get; }
    public ICommand RefreshCommand { get; }
    public ICommand DeleteRuleCommand { get; }
    public ICommand EnableFirewallServiceCommand { get; }

    public IReadOnlyList<string> AvailableProtectionModes { get; } = new[]
    {
        "Normal",
        "BlockAll",
        "AllowOutgoing",
        "Disabled"
    };

    public string SelectedProtectionMode
    {
        get => _selectedProtectionMode;
        set
        {
            if (SetProperty(ref _selectedProtectionMode, value))
            {
                LastActionStatus = $"Firewall mode: {value}";
                if (_setProtectionModeCallback != null && !string.IsNullOrWhiteSpace(value))
                {
                    _ = ApplyProtectionModeSafeAsync(value);
                }
            }
        }
    }

    private async Task ApplyProtectionModeSafeAsync(string mode)
    {
        try
        {
            await _setProtectionModeCallback!(mode);
            LastActionStatus = $"Firewall mode applied: {mode}";
        }
        catch (Exception ex)
        {
            LastActionStatus = $"Error applying mode {mode}: {ex.Message}";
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
        bool addedStreamEvents = false;

        while (_pendingEvents.TryDequeue(out var evt))
        {
            Interlocked.Decrement(ref _pendingEventCount);
            _allEvents.Add(evt);
            processed++;
            changed = true;
            addedStreamEvents = true;
        }

        while (_pendingOsConnectionsBatches.TryDequeue(out var osBatch))
        {
            foreach (var evt in osBatch)
            {
                var key = $"{evt.ProcessName}|{evt.Destination}|{evt.Port}";
                if (_seenOsConnectionKeys.Add(key))
                {
                    _allEvents.Add(evt);
                    changed = true;
                    addedStreamEvents = true;
                }
                processed++;
            }
        }

        if (addedStreamEvents && _allEvents.Count > MaxEvents)
        {
            _allEvents.RemoveRange(0, _allEvents.Count - MaxEvents);
        }

        var wfpSnapshot = Interlocked.Exchange(ref _pendingWfpSnapshot, null);
        if (wfpSnapshot != null)
        {
            _allEvents.RemoveAll(e => e.Transport == MonitorTransport.Wfp && !e.IsActiveConnection);
            _allEvents.AddRange(wfpSnapshot);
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
        _allEvents.Add(evt);
        if (_allEvents.Count > MaxEvents)
        {
            _allEvents.RemoveAt(0);
        }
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
                _allEvents.Add(evt);
                added = true;
            }
        }

        if (_allEvents.Count > MaxEvents)
        {
            _allEvents.RemoveRange(0, _allEvents.Count - MaxEvents);
        }

        if (added)
        {
            RefreshFilterOrDefer();
        }
    }

    public void ReplaceWfpEvents(IEnumerable<FirewallMonitorEvent> wfpEvents)
    {
        _allEvents.RemoveAll(e => e.Transport == MonitorTransport.Wfp && !e.IsActiveConnection);
        if (wfpEvents != null)
        {
            _allEvents.AddRange(wfpEvents);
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
        _allEvents.Clear();
        _seenOsConnectionKeys.Clear();
        _hasPendingFilterRefresh = false;
        _filteredEvents.Clear();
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
        LastActionStatus = $"{actionKind}: {(!string.IsNullOrWhiteSpace(domainPattern) ? domainPattern : evt.ProcessName)}";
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
        if (rule == null || string.IsNullOrWhiteSpace(direction)) return;

        try
        {
            await _ruleApplier.UpdateRuleDirectionAsync(rule.RuleId, direction, cancellationToken);
            LastActionStatus = $"{rule.Pattern}: {direction}";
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

        await LoadActiveRulesAsync(CancellationToken.None);
    }

    private void RefreshActiveRulesFilter()
    {
        var q = _rulesSearchText.Trim();
        var actionFilter = _selectedFirewallActionFilter;
        var filtered = _allActiveRules
            .Where(r => _showProxySyncedRules || !r.IsProxySynced)
            .Where(r => string.Equals(actionFilter, "All", StringComparison.OrdinalIgnoreCase)
                || string.Equals(r.ActionDisplay, actionFilter, StringComparison.OrdinalIgnoreCase))
            .Where(r => string.IsNullOrEmpty(q)
                || r.Scope.Contains(q, StringComparison.OrdinalIgnoreCase)
                || r.Pattern.Contains(q, StringComparison.OrdinalIgnoreCase)
                || r.ActionDisplay.Contains(q, StringComparison.OrdinalIgnoreCase)
                || r.Direction.Contains(q, StringComparison.OrdinalIgnoreCase))
            .ToList();

        _activeRules.ReplaceAll(filtered);
    }

    private async void ExecuteDeleteAllFirewallRules()
    {
        try
        {
            LastActionStatus = "Deleting all Firewall rules...";
            await _ruleApplier.DeleteAllFirewallRulesAsync();
            await LoadActiveRulesAsync();
            LastActionStatus = "Deleted all Firewall rules (Proxy rules preserved)";
        }
        catch (Exception ex)
        {
            LastActionStatus = $"Error deleting firewall rules: {ex.Message}";
        }
    }

    private async void ExecuteDeleteRule(object? parameter)
    {
        if (parameter is not ActiveRuleItem rule)
            return;

        try
        {
            LastActionStatus = $"Deleting rule {rule.RuleId}...";
            await _ruleApplier.DeleteRuleAsync(rule.RuleId);
            await LoadActiveRulesAsync();
            LastActionStatus = $"Deleted rule: {rule.Pattern} ({rule.Scope})";
        }
        catch (Exception ex)
        {
            LastActionStatus = $"Error deleting rule: {ex.Message}";
        }
    }

    private async void ExecuteOneClick(object? parameter, OneClickRuleActionKind actionKind)
    {
        if (parameter is not FirewallMonitorEvent evt)
            return;

        try
        {
            LastActionStatus = $"Applying {actionKind}...";
            await ApplyOneClickActionAsync(evt, actionKind);
        }
        catch (Exception ex)
        {
            LastActionStatus = $"Error ({actionKind}): {ex.Message}";
        }
    }

    private void RefreshFilter()
    {
        FilterRecalculationCount++;
        var query = _searchText.Trim();
        var filtered = _allEvents
            .Where(e => !_blockedOnly || e.IsBlocked)
            .Where(e => !_activeOnly || e.IsActiveConnection)
            .Where(e => !_proxyOnly || e.Transport == MonitorTransport.Proxy)
            .Where(e => !_tunOnly || e.Transport == MonitorTransport.Tun)
            .Where(e => !_wfpOnly || e.Transport == MonitorTransport.Wfp)
            .Where(e => string.IsNullOrEmpty(query)
                || e.ProcessName.Contains(query, StringComparison.OrdinalIgnoreCase)
                || e.Destination.Contains(query, StringComparison.OrdinalIgnoreCase)
                || e.RuleIdOrReason.Contains(query, StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(e => e.TimestampUtc)
            .ToList();

        _filteredEvents.ReplaceAll(filtered);
    }

    public static string? ResolveProcessPath(string? processName, string? processPath)
    {
        if (!string.IsNullOrWhiteSpace(processPath) && System.IO.Path.IsPathRooted(processPath))
            return processPath.Trim();

        if (string.IsNullOrWhiteSpace(processName))
            return null;

        var trimmed = processName.Trim();
        if (System.IO.Path.IsPathRooted(trimmed))
            return trimmed;

        try
        {
            var baseName = System.IO.Path.GetFileNameWithoutExtension(trimmed);
            if (!string.IsNullOrWhiteSpace(baseName))
            {
                foreach (var proc in System.Diagnostics.Process.GetProcessesByName(baseName))
                {
                    try
                    {
                        var path = proc.MainModule?.FileName;
                        if (!string.IsNullOrWhiteSpace(path))
                            return path;
                    }
                    catch
                    {
                        // Ignore access denied for protected/system processes
                    }
                    finally
                    {
                        proc.Dispose();
                    }
                }
            }
        }
        catch
        {
            // Ignore process enumeration failures
        }

        return null;
    }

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
