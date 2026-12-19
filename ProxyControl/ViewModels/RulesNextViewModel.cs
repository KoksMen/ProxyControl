using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Input;
using ProxyControl.Contracts;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Services;

namespace ProxyControl.ViewModels;

public sealed class RulesRelayCommand : ICommand
{
    private readonly Action<object?> _execute;
    private readonly Func<object?, bool>? _canExecute;

    public RulesRelayCommand(Action<object?> execute, Func<object?, bool>? canExecute = null)
    {
        _execute = execute ?? throw new ArgumentNullException(nameof(execute));
        _canExecute = canExecute;
    }

    public event EventHandler? CanExecuteChanged;

    public bool CanExecute(object? parameter) => _canExecute?.Invoke(parameter) ?? true;

    public void Execute(object? parameter) => _execute(parameter);

    public void RaiseCanExecuteChanged()
    {
        var handler = CanExecuteChanged;
        if (handler == null) return;

        var dispatcher = System.Windows.Application.Current?.Dispatcher;
        if (dispatcher != null && !dispatcher.CheckAccess())
        {
            dispatcher.BeginInvoke(new Action(() => CanExecuteChanged?.Invoke(this, EventArgs.Empty)));
            return;
        }

        handler.Invoke(this, EventArgs.Empty);
    }
}

public abstract class RulesObservableObject : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;

    protected bool SetProperty<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
            return false;
        field = value;
        OnPropertyChanged(propertyName);
        return true;
    }

    protected void OnPropertyChanged([CallerMemberName] string? propertyName = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
}

public sealed class PolicyConflictItemViewModel : RulesObservableObject
{
    public string ConflictId { get; init; } = string.Empty;
    public RuleScopeKind ScopeKind { get; init; }
    public string? ScopeId { get; init; }
    public string? DestinationPattern { get; init; }
    public string Code { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public string LocalizedCode => RulesNextViewModel.LocalizeConflictCode(Code);
    public string LocalizedDescription => RulesNextViewModel.LocalizeConflictDescription(this);
    public ObservableCollection<string> ConflictingRuleIds { get; } = new();

    public void RefreshLocalization()
    {
        OnPropertyChanged(nameof(LocalizedCode));
        OnPropertyChanged(nameof(LocalizedDescription));
    }

    private string? _manualWinnerRuleId;
    public string? ManualWinnerRuleId
    {
        get => _manualWinnerRuleId;
        set => SetProperty(ref _manualWinnerRuleId, value);
    }
}

public sealed class RulesNextViewModel : RulesObservableObject, IDisposable
{
    private enum RulesStatusKind
    {
        None,
        ApplySuccess,
        ApplyFailed,
        ApplyFailedMessage,
        OperationFailed
    }

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private static readonly System.Resources.ResourceManager StringsRes =
        new("ProxyControl.Resources.Strings", typeof(RulesNextViewModel).Assembly);

    private static string GetLocalizedString(string key, string fallback) =>
        StringsRes.GetString(key, System.Globalization.CultureInfo.CurrentUICulture) ?? fallback;

    private static string GetLocalizedFormat(string key, string fallback, params object[] args) =>
        string.Format(System.Globalization.CultureInfo.CurrentUICulture, GetLocalizedString(key, fallback), args);

    private readonly INetworkCoordinator _coordinator;
    private readonly Action? _onRulesApplied;
    private PolicyDocument? _currentDocument;
    private bool _isApplyingState;
    private RulesStatusKind _lastStatusKind = RulesStatusKind.None;
    private string? _lastStatusDetail;
    private bool _disposed;

    private bool _hasPendingRestart;
    private string _pendingRestartSummary = string.Empty;
    private bool _isImmediateMode;
    private string _simulatorAppId = string.Empty;
    private string _simulatorDestination = string.Empty;
    private string _simulatorZone = "Internet";
    private string _simulatorDirection = "Outbound";
    private string _lastSimulatedDirection = "Outbound";
    private bool _simulatorViaLocalProxyEndpoint = true;
    private CoordinatorSimulationResultDto? _simulationResult;
    private int _isBusyFlag;
    private string _statusMessage = string.Empty;

    public RulesNextViewModel(INetworkCoordinator coordinator, Action? onRulesApplied = null)
    {
        _coordinator = coordinator ?? throw new ArgumentNullException(nameof(coordinator));
        _onRulesApplied = onRulesApplied;

        RefreshCommand = new RulesRelayCommand(_ => _ = LoadAsync(), _ => !IsBusy);
        ApplyPendingChangesCommand = new RulesRelayCommand(_ => _ = ApplyPendingChangesAsync(), _ => HasPendingRestart && !IsBusy);
        SimulateCommand = new RulesRelayCommand(_ => RunSimulation());
        ResolveConflictCommand = new RulesRelayCommand(p => _ = ResolveConflictAsync(p as PolicyConflictItemViewModel), _ => !IsBusy);

        App.LocalizationReloaded += OnLocalizationReloaded;
    }

    public bool IsBusy => Volatile.Read(ref _isBusyFlag) != 0;

    public ObservableCollection<PolicyConflictItemViewModel> Conflicts { get; } = new();
    public ObservableCollection<string> PendingRestartReasons { get; } = new();

    public IReadOnlyList<string> AvailableZones { get; } = new[] { "Internet", "LAN" };

    public IReadOnlyList<string> AvailableSimulatorDirections { get; } = new[] { "Outbound", "Inbound" };

    public bool HasPendingRestart
    {
        get => _hasPendingRestart;
        private set
        {
            if (SetProperty(ref _hasPendingRestart, value))
                ((RulesRelayCommand)ApplyPendingChangesCommand).RaiseCanExecuteChanged();
        }
    }

    public string PendingRestartSummary
    {
        get => _pendingRestartSummary;
        private set => SetProperty(ref _pendingRestartSummary, value);
    }

    public bool IsImmediateMode
    {
        get => _isImmediateMode;
        set
        {
            if (SetProperty(ref _isImmediateMode, value))
            {
                var targetMode = value ? RuleApplicationMode.ImmediateV350 : RuleApplicationMode.PendingRestart;
                _coordinator.RuleApplicationMode = targetMode;
                if (!_isApplyingState && _currentDocument != null)
                {
                    _currentDocument = _currentDocument with { RuleApplicationMode = targetMode };
                    _ = RunSafeAsync(() => SaveDocumentAsync(_currentDocument), nameof(IsImmediateMode));
                }
            }
        }
    }

    public bool HasNoConflicts => Conflicts.Count == 0;

    public string SimulatorAppId
    {
        get => _simulatorAppId;
        set => SetProperty(ref _simulatorAppId, value);
    }

    public string SimulatorDestination
    {
        get => _simulatorDestination;
        set => SetProperty(ref _simulatorDestination, value);
    }

    public string SimulatorZone
    {
        get => _simulatorZone;
        set => SetProperty(ref _simulatorZone, value);
    }

    public string SimulatorDirection
    {
        get => _simulatorDirection;
        set => SetProperty(ref _simulatorDirection, string.IsNullOrWhiteSpace(value) ? "Outbound" : value);
    }

    public bool SimulatorViaLocalProxyEndpoint
    {
        get => _simulatorViaLocalProxyEndpoint;
        set => SetProperty(ref _simulatorViaLocalProxyEndpoint, value);
    }

    public CoordinatorSimulationResultDto? SimulationResult
    {
        get => _simulationResult;
        private set
        {
            if (SetProperty(ref _simulationResult, value))
                NotifySimulationDisplayChanged();
        }
    }

    public string SimulationRouteText => _simulationResult == null
        ? GetLocalizedString("RulesNext_SimPrompt", "Enter AppId and address, then click \"Check\".")
        : GetLocalizedFormat("RulesNext_SimRouteFormat", "Route: {0}", LocalizeRouteAction(_simulationResult.Action));

    public string SimulationDirectionText => _simulationResult == null
        ? string.Empty
        : GetLocalizedFormat("RulesNext_SimDirectionFormat", "Direction: {0}", LocalizeDirection(_lastSimulatedDirection));

    public string SimulationLevelText => _simulationResult == null
        ? string.Empty
        : GetLocalizedFormat("RulesNext_SimLevelFormat", "Priority level: {0}", _simulationResult.WinningLevel);

    public string SimulationRuleText => _simulationResult == null
        ? string.Empty
        : GetLocalizedFormat(
            "RulesNext_SimRuleFormat",
            "Rule/group: {0}",
            string.IsNullOrWhiteSpace(_simulationResult.WinningRuleId)
                ? GetLocalizedString("RulesNext_SimRuleNone", "none")
                : _simulationResult.WinningRuleId);

    public string SimulationExplanationText => _simulationResult == null
        ? string.Empty
        : LocalizeSimulationExplanation(_simulationResult);

    public string SimulationCheckpoint1Text => _simulationResult == null
        ? string.Empty
        : FormatCheckpoint1Text(_simulationResult);

    public string SimulationCheckpoint2Text => _simulationResult == null
        ? string.Empty
        : FormatCheckpoint2Text(_simulationResult);

    public string StatusMessage
    {
        get => _statusMessage;
        private set => SetProperty(ref _statusMessage, value);
    }

    public void RefreshLocalization()
    {
        UpdatePendingRestartSummary();
        UpdateStatusMessage();
        NotifySimulationDisplayChanged();
        foreach (var conflict in Conflicts)
            conflict.RefreshLocalization();
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        App.LocalizationReloaded -= OnLocalizationReloaded;
    }

    private void OnLocalizationReloaded() => RefreshLocalization();

    private void NotifySimulationDisplayChanged()
    {
        OnPropertyChanged(nameof(SimulationRouteText));
        OnPropertyChanged(nameof(SimulationDirectionText));
        OnPropertyChanged(nameof(SimulationLevelText));
        OnPropertyChanged(nameof(SimulationRuleText));
        OnPropertyChanged(nameof(SimulationExplanationText));
        OnPropertyChanged(nameof(SimulationCheckpoint1Text));
        OnPropertyChanged(nameof(SimulationCheckpoint2Text));
    }

    private static string FormatCheckpoint1Text(CoordinatorSimulationResultDto result)
    {
        string fwActionRaw = !string.IsNullOrWhiteSpace(result.FirewallAction)
            ? result.FirewallAction
            : (string.Equals(result.Action, "Block", StringComparison.OrdinalIgnoreCase) ? "Block" : "Allow");

        string fwActionLocalized = string.Equals(fwActionRaw, "Allow", StringComparison.OrdinalIgnoreCase)
            ? (result.FirewallIsLanOnly
                ? GetLocalizedString("FirewallActionAllowLanOnly", "Allow (LAN-only)")
                : GetLocalizedString("FirewallActionAllow", "Allow"))
            : GetLocalizedString("FirewallActionBlock", "Block");

        string fwRule = !string.IsNullOrWhiteSpace(result.FirewallWinningRuleId)
            ? result.FirewallWinningRuleId!
            : (string.Equals(fwActionRaw, "Block", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(result.WinningRuleId) && !result.ProxyEvaluated
                ? result.WinningRuleId!
                : GetLocalizedString("RulesNext_SimRuleNone", "none"));

        string fwReason = !string.IsNullOrWhiteSpace(result.FirewallReasonCode)
            ? result.FirewallReasonCode
            : result.ReasonCode;

        return GetLocalizedFormat(
            "RulesNext_SimCheckpoint1Format",
            "Checkpoint 1 (FireWall): {0} — rule: {1} ({2})",
            fwActionLocalized,
            fwRule,
            fwReason);
    }

    private static string FormatCheckpoint2Text(CoordinatorSimulationResultDto result)
    {
        bool proxyRan = result.ProxyEvaluated
            || (!string.IsNullOrWhiteSpace(result.ProxyAction) && !string.Equals(result.ProxyAction, "Skipped", StringComparison.OrdinalIgnoreCase))
            || (!string.IsNullOrWhiteSpace(result.Action) && !string.Equals(result.Action, "Block", StringComparison.OrdinalIgnoreCase) && string.IsNullOrWhiteSpace(result.FirewallAction));

        if (!proxyRan)
        {
            return GetLocalizedString("RulesNext_SimCheckpoint2Skipped", "Checkpoint 2 (Proxy): Skipped (blocked at Checkpoint 1)");
        }

        string proxyActionRaw = !string.IsNullOrWhiteSpace(result.ProxyAction) && !string.Equals(result.ProxyAction, "Skipped", StringComparison.OrdinalIgnoreCase)
            ? result.ProxyAction
            : result.Action;

        string proxyActionLabel = LocalizeRouteAction(proxyActionRaw);
        string? profileId = !string.IsNullOrWhiteSpace(result.ProxyProfileId) ? result.ProxyProfileId : result.ProfileId;
        if (string.Equals(proxyActionRaw, "Proxy", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(profileId))
        {
            proxyActionLabel = $"{proxyActionLabel} ({profileId})";
        }

        string proxyRule = !string.IsNullOrWhiteSpace(result.ProxyWinningRuleId)
            ? result.ProxyWinningRuleId!
            : (!string.IsNullOrWhiteSpace(result.WinningRuleId)
                ? result.WinningRuleId!
                : GetLocalizedString("RulesNext_SimRuleNone", "none"));

        string proxyReason = !string.IsNullOrWhiteSpace(result.ProxyReasonCode)
            ? result.ProxyReasonCode
            : result.ReasonCode;

        return GetLocalizedFormat(
            "RulesNext_SimCheckpoint2Format",
            "Checkpoint 2 (Proxy): {0} — rule: {1} ({2})",
            proxyActionLabel,
            proxyRule,
            proxyReason);
    }

    private static string LocalizeDirection(string? direction) => direction switch
    {
        "Inbound" => GetLocalizedString("Loc_Val_Inbound", "Inbound"),
        "Outbound" => GetLocalizedString("Loc_Val_Outbound", "Outbound"),
        _ => direction ?? string.Empty
    };

    private static string LocalizeRouteAction(string? action) => action switch
    {
        "Direct" => GetLocalizedString("RouteActionDirect", "Direct"),
        "Proxy" => GetLocalizedString("RouteActionProxy", "Proxy"),
        "Block" => GetLocalizedString("RouteActionBlock", "Block"),
        _ => action ?? string.Empty
    };

    private static string LocalizeSimulationExplanation(CoordinatorSimulationResultDto result)
    {
        string ruleId = string.IsNullOrWhiteSpace(result.WinningRuleId)
            ? GetLocalizedString("RulesNext_SimRuleNone", "none")
            : result.WinningRuleId;

        return result.ReasonCode switch
        {
            "DefaultDeny" => GetLocalizedString("RulesNext_SimReason_DefaultDeny", result.Explanation),
            "ProtectionModeBlockAll" => GetLocalizedString("RulesNext_SimReason_BlockAll", result.Explanation),
            "ProtectionModeAllowOutgoing" => GetLocalizedString("RulesNext_SimReason_AllowOutgoing", result.Explanation),
            "ProtectionModeDisabled" => GetLocalizedString("RulesNext_SimReason_Disabled", result.Explanation),
            "LanOnlyBlocked" or "LanOnlyInternetBlocked" => GetLocalizedString("RulesNext_SimReason_LanOnlyBlocked", result.Explanation),
            "IncompatibleProxyOnlyApp" => GetLocalizedString("RulesNext_SimReason_IncompatibleProxyOnly", result.Explanation),
            "MissingOrDisabledProxyProfile" or "MissingProxyProfile" or "DisabledProxyProfile" => GetLocalizedString("RulesNext_SimReason_MissingOrDisabledProfile", result.Explanation),
            "UnpinnedSubscriptionProfile" => GetLocalizedString("RulesNext_SimReason_UnpinnedProfile", result.Explanation),
            "ProxyUnavailableAutoProtect" => GetLocalizedString("RulesNext_SimReason_ProxyUnavailable", result.Explanation),
            "AmbiguousSameLevelRules" or "DuplicateRuleDifferentDecision" => GetLocalizedFormat("RulesNext_SimReason_ConflictBlocked", result.Explanation, ruleId),
            "ImmediateBlockOverlay" => GetLocalizedFormat("RulesNext_SimReason_ImmediateBlockOverlay", result.Explanation, ruleId),
            not null when result.ReasonCode is "AppExactDestination"
                or "AppWildcardOrCidr"
                or "GlobalBlockOverridesAppDefault"
                or "AppAnyRule"
                or "AppDefaultRoute"
                or "GlobalDirectOrProxyDestination"
                or "BlackListModeDefaultProxy"
                or "WhiteListModeDefaultDirect"
                or "GlobalDefaultRoute" => GetLocalizedFormat(
                    "RulesNext_SimReason_MatchedFormat",
                    result.Explanation,
                    result.WinningLevel,
                    ruleId,
                    LocalizeRouteAction(result.Action)),
            _ => result.Explanation
        };
    }

    internal static string LocalizeConflictCode(string code) => code switch
    {
        "DuplicateRuleDifferentDecision" or "AmbiguousSameLevelRules" => GetLocalizedString("RulesNext_ConflictCode_DuplicateRule", code),
        "MissingProxyProfile" => GetLocalizedString("RulesNext_ConflictCode_MissingProfile", code),
        "DisabledProxyProfile" => GetLocalizedString("RulesNext_ConflictCode_DisabledProfile", code),
        "UnpinnedSubscriptionProfile" => GetLocalizedString("RulesNext_ConflictCode_UnpinnedProfile", code),
        _ => code
    };

    internal static string LocalizeConflictDescription(PolicyConflictItemViewModel conflict)
    {
        string target = !string.IsNullOrWhiteSpace(conflict.DestinationPattern) && conflict.DestinationPattern != "*"
            ? conflict.DestinationPattern
            : (!string.IsNullOrWhiteSpace(conflict.ScopeId) ? conflict.ScopeId : GetLocalizedString("RulesNext_SimRuleNone", "none"));

        return conflict.Code switch
        {
            "DuplicateRuleDifferentDecision" or "AmbiguousSameLevelRules" => GetLocalizedFormat("RulesNext_ConflictDesc_DuplicateRule", conflict.Description, target),
            "MissingProxyProfile" => GetLocalizedFormat("RulesNext_ConflictDesc_MissingProfile", conflict.Description, target),
            "DisabledProxyProfile" => GetLocalizedFormat("RulesNext_ConflictDesc_DisabledProfile", conflict.Description, target),
            "UnpinnedSubscriptionProfile" => GetLocalizedFormat("RulesNext_ConflictDesc_UnpinnedProfile", conflict.Description, target),
            _ => conflict.Description
        };
    }

    private static string LocalizePendingReason(string reason)
    {
        if (reason.StartsWith("ProtectionMode changed:", StringComparison.Ordinal))
            return $"{GetLocalizedString("RulesNext_Pending_ProtectionModeChanged", "ProtectionMode changed")}{reason["ProtectionMode changed".Length..]}";
        if (reason.StartsWith("GlobalTransportMode changed:", StringComparison.Ordinal))
            return $"{GetLocalizedString("RulesNext_Pending_TransportModeChanged", "GlobalTransportMode changed")}{reason["GlobalTransportMode changed".Length..]}";
        if (reason.StartsWith("GlobalDefaultRoute changed", StringComparison.Ordinal))
            return GetLocalizedString("RulesNext_Pending_GlobalDefaultChanged", reason);
        if (reason.StartsWith("ListMode changed:", StringComparison.Ordinal))
            return $"{GetLocalizedString("RulesNext_Pending_ListModeChanged", "ListMode changed")}{reason["ListMode changed".Length..]}";
        if (reason.StartsWith("DefaultProxyProfileId changed", StringComparison.Ordinal))
            return GetLocalizedString("RulesNext_Pending_DefaultProxyChanged", reason);
        if (reason.StartsWith("LocalProxyPort changed:", StringComparison.Ordinal))
            return $"{GetLocalizedString("RulesNext_Pending_LocalPortChanged", "LocalProxyPort changed")}{reason["LocalProxyPort changed".Length..]}";
        if (reason.StartsWith("ActiveCore changed:", StringComparison.Ordinal))
            return $"{GetLocalizedString("RulesNext_Pending_ActiveCoreChanged", "ActiveCore changed")}{reason["ActiveCore changed".Length..]}";
        if (reason.StartsWith("Proxy profiles changed", StringComparison.Ordinal))
            return GetLocalizedString("RulesNext_Pending_ProfilesChanged", reason);
        if (reason.StartsWith("Policy groups changed", StringComparison.Ordinal))
            return GetLocalizedString("RulesNext_Pending_GroupsChanged", reason);
        if (reason.StartsWith("Rule '", StringComparison.Ordinal) || reason.StartsWith("App policy '", StringComparison.Ordinal))
            return GetLocalizedString("RulesNext_Pending_RuleOrAppChanged", reason);
        return reason;
    }

    public ICommand RefreshCommand { get; }
    public ICommand ApplyPendingChangesCommand { get; }
    public ICommand SimulateCommand { get; }
    public ICommand ResolveConflictCommand { get; }

    public Task LoadAsync() => RunSafeAsync(async () =>
    {
        var state = await _coordinator.GetPolicyStateAsync().ConfigureAwait(false);
        ApplyState(state);
    }, nameof(LoadAsync));

    private void ApplyState(PolicyStateEnvelopeDto state)
    {
        var dispatcher = System.Windows.Application.Current?.Dispatcher;
        if (dispatcher != null && !dispatcher.CheckAccess())
        {
            dispatcher.Invoke(() => ApplyStateCore(state));
            return;
        }

        ApplyStateCore(state);
    }

    private void ApplyStateCore(PolicyStateEnvelopeDto state)
    {
        _isApplyingState = true;
        try
        {
            HasPendingRestart = state.HasPendingRestart;
            IsImmediateMode = state.RuleApplicationMode == RuleApplicationMode.ImmediateV350;

            PendingRestartReasons.Clear();
            foreach (var reason in state.PendingRestartReasons)
                PendingRestartReasons.Add(reason);

            UpdatePendingRestartSummary();

            var json = !string.IsNullOrWhiteSpace(state.DraftPolicyJson)
                ? state.DraftPolicyJson
                : state.ActivePolicyJson;

            if (string.IsNullOrWhiteSpace(json))
                return;

            _currentDocument = JsonSerializer.Deserialize<PolicyDocument>(json, JsonOptions);
            if (_currentDocument == null)
                return;

            RebuildConflicts(_currentDocument);
            OnPropertyChanged(nameof(HasNoConflicts));
        }
        finally
        {
            _isApplyingState = false;
        }
    }

    private void RebuildConflicts(PolicyDocument doc)
    {
        Conflicts.Clear();
        var detected = new ProxyControl.Policy.PolicyEvaluator(doc).Validate().Conflicts;
        var winners = doc.ManualConflictWinners ?? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var c in detected)
        {
            winners.TryGetValue(c.ConflictId, out var manualWinner);
            var vm = new PolicyConflictItemViewModel
            {
                ConflictId = c.ConflictId,
                ScopeKind = c.ScopeKind,
                ScopeId = c.ScopeId,
                DestinationPattern = c.DestinationPattern,
                Code = c.Code,
                Description = c.Description,
                ManualWinnerRuleId = manualWinner ?? c.ManualWinnerRuleId
            };
            foreach (var r in c.ConflictingRuleIds)
                vm.ConflictingRuleIds.Add(r);
            Conflicts.Add(vm);
        }
    }

    public Task ResolveConflictAsync(PolicyConflictItemViewModel? conflictVm)
    {
        if (_currentDocument == null || conflictVm == null || string.IsNullOrWhiteSpace(conflictVm.ManualWinnerRuleId))
            return Task.CompletedTask;

        return RunSafeAsync(async () =>
        {
            var winners = _currentDocument.ManualConflictWinners != null
                ? new Dictionary<string, string>(_currentDocument.ManualConflictWinners, StringComparer.OrdinalIgnoreCase)
                : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            winners[conflictVm.ConflictId] = conflictVm.ManualWinnerRuleId;

            await SaveDocumentAsync(_currentDocument with { ManualConflictWinners = winners }).ConfigureAwait(false);
        }, nameof(ResolveConflictAsync));
    }

    public Task ApplyPendingChangesAsync() => RunSafeAsync(async () =>
    {
        var response = await _coordinator.ApplyAndRestartAsync(new PolicyApplyRestartRequestDto()).ConfigureAwait(false);
        if (response.Success)
        {
            SetStatus(RulesStatusKind.ApplySuccess);
        }
        else if (!string.IsNullOrWhiteSpace(response.ErrorMessage))
        {
            SetStatus(RulesStatusKind.ApplyFailedMessage, SecretSanitizer.Sanitize(response.ErrorMessage));
        }
        else
        {
            SetStatus(RulesStatusKind.ApplyFailed);
        }

        ApplyState(response.State);
        if (response.Success)
        {
            _onRulesApplied?.Invoke();
        }
    }, nameof(ApplyPendingChangesAsync));

    public void RunSimulation()
    {
        string direction = string.IsNullOrWhiteSpace(SimulatorDirection) ? "Outbound" : SimulatorDirection;
        _lastSimulatedDirection = direction;
        SimulationResult = _coordinator.EvaluateConnection(new PolicySimulateRequestDto
        {
            AppId = SimulatorAppId?.Trim() ?? string.Empty,
            Destination = SimulatorDestination?.Trim() ?? string.Empty,
            Zone = string.IsNullOrWhiteSpace(SimulatorZone) ? "Internet" : SimulatorZone,
            ViaLocalProxyEndpoint = SimulatorViaLocalProxyEndpoint,
            Direction = direction
        });
    }

    private async Task SaveDocumentAsync(PolicyDocument updated)
    {
        var normalized = updated with
        {
            RuleApplicationMode = IsImmediateMode
                ? RuleApplicationMode.ImmediateV350
                : RuleApplicationMode.PendingRestart
        };
        var json = JsonSerializer.Serialize(normalized, JsonOptions);
        var state = await _coordinator.SaveDraftAsync(new PolicySaveRequestDto { PolicyJson = json }).ConfigureAwait(false);
        ApplyState(state);
    }

    private async Task RunSafeAsync(Func<Task> operation, string errorContext)
    {
        if (Interlocked.CompareExchange(ref _isBusyFlag, 1, 0) != 0)
            return;

        NotifyBusyChanged();
        try
        {
            await operation().ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            string safe = SecretSanitizer.Sanitize(ex.Message);
            AppLoggerService.Instance.Warning("RulesNext", $"{errorContext}: {safe}");
            SetStatus(RulesStatusKind.OperationFailed, safe);
        }
        finally
        {
            Interlocked.Exchange(ref _isBusyFlag, 0);
            NotifyBusyChanged();
        }
    }

    private void NotifyBusyChanged()
    {
        var dispatcher = System.Windows.Application.Current?.Dispatcher;
        if (dispatcher != null && !dispatcher.CheckAccess())
        {
            dispatcher.Invoke(RaiseBusyNotifications);
            return;
        }

        RaiseBusyNotifications();
    }

    private void RaiseBusyNotifications()
    {
        OnPropertyChanged(nameof(IsBusy));
        if (RefreshCommand is RulesRelayCommand refreshCmd) refreshCmd.RaiseCanExecuteChanged();
        if (ApplyPendingChangesCommand is RulesRelayCommand applyCmd) applyCmd.RaiseCanExecuteChanged();
        if (ResolveConflictCommand is RulesRelayCommand resolveCmd) resolveCmd.RaiseCanExecuteChanged();
    }

    private void UpdatePendingRestartSummary()
    {
        PendingRestartSummary = PendingRestartReasons.Count > 0
            ? string.Join("; ", PendingRestartReasons.Select(LocalizePendingReason))
            : (HasPendingRestart ? GetLocalizedString("RulesNext_PendingDefaultSummary", "Pending Direct/Proxy rule changes require restart.") : string.Empty);
    }

    private void SetStatus(RulesStatusKind kind, string? detail = null)
    {
        var dispatcher = System.Windows.Application.Current?.Dispatcher;
        if (dispatcher != null && !dispatcher.CheckAccess())
        {
            dispatcher.Invoke(() => SetStatusCore(kind, detail));
            return;
        }

        SetStatusCore(kind, detail);
    }

    private void SetStatusCore(RulesStatusKind kind, string? detail = null)
    {
        _lastStatusKind = kind;
        _lastStatusDetail = detail;
        UpdateStatusMessage();
    }

    private void UpdateStatusMessage()
    {
        StatusMessage = _lastStatusKind switch
        {
            RulesStatusKind.ApplySuccess => GetLocalizedString("RulesNext_ApplySuccess", "Policy rules applied."),
            RulesStatusKind.ApplyFailed => GetLocalizedString("RulesNext_ApplyFailed", "Failed to apply policy rules."),
            RulesStatusKind.ApplyFailedMessage => _lastStatusDetail ?? string.Empty,
            RulesStatusKind.OperationFailed => $"{GetLocalizedString("RulesNext_OperationFailedPrefix", "Rules operation failed")}: {_lastStatusDetail}",
            _ => string.Empty
        };
    }
}
