using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Serialization;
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

    public void RaiseCanExecuteChanged() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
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

public sealed class AppPolicyItemViewModel : RulesObservableObject
{
    public string AppId { get; init; } = string.Empty;
    public string DisplayName { get; init; } = string.Empty;
    public string? PoliticalParentGroupId { get; set; }
    public bool IsLanOnly { get; set; }
    public TransportMode? TransportOverride { get; set; }
    public RouteAction DefaultAction { get; set; } = RouteAction.Block;
    public string? ProfileId { get; set; }
}

public sealed class GroupTreeItemViewModel : RulesObservableObject
{
    public string GroupId { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string? ParentGroupId { get; init; }
    public ObservableCollection<GroupTreeItemViewModel> Children { get; } = new();
    public ObservableCollection<AppPolicyItemViewModel> Apps { get; } = new();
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
    private string _newGroupName = string.Empty;
    private string? _selectedParentGroupId;
    private GroupTreeItemViewModel? _selectedGroup;
    private AppPolicyItemViewModel? _selectedApp;
    private string _simulatorAppId = string.Empty;
    private string _simulatorDestination = string.Empty;
    private string _simulatorZone = "Internet";
    private string _simulatorDirection = "Outbound";
    private string _lastSimulatedDirection = "Outbound";
    private bool _simulatorViaLocalProxyEndpoint = true;
    private CoordinatorSimulationResultDto? _simulationResult;
    private string _statusMessage = string.Empty;

    public RulesNextViewModel(INetworkCoordinator coordinator, Action? onRulesApplied = null)
    {
        _coordinator = coordinator ?? throw new ArgumentNullException(nameof(coordinator));
        _onRulesApplied = onRulesApplied;

        RefreshCommand = new RulesRelayCommand(_ => _ = LoadAsync());
        AddGroupCommand = new RulesRelayCommand(_ => _ = AddGroupAsync(), _ => !string.IsNullOrWhiteSpace(NewGroupName));
        ApplyPendingChangesCommand = new RulesRelayCommand(_ => _ = ApplyPendingChangesAsync(), _ => HasPendingRestart);
        SimulateCommand = new RulesRelayCommand(_ => RunSimulation());
        ToggleAppLanOnlyCommand = new RulesRelayCommand(p => _ = ToggleAppLanOnlyAsync(p as AppPolicyItemViewModel));
        SetAppTransportCommand = new RulesRelayCommand(p => _ = SetAppTransportAsync(p));
        ResolveConflictCommand = new RulesRelayCommand(p => _ = ResolveConflictAsync(p as PolicyConflictItemViewModel));
        AssignSelectedAppToSelectedGroupCommand = new RulesRelayCommand(
            _ => _ = AssignAppToGroupAsync(SelectedApp?.AppId ?? string.Empty, SelectedGroup?.GroupId),
            _ => SelectedApp != null && SelectedGroup != null);

        App.LocalizationReloaded += OnLocalizationReloaded;
    }

    public ObservableCollection<GroupTreeItemViewModel> RootGroups { get; } = new();
    public ObservableCollection<AppPolicyItemViewModel> UnassignedApps { get; } = new();
    public ObservableCollection<PolicyConflictItemViewModel> Conflicts { get; } = new();
    public ObservableCollection<string> PendingRestartReasons { get; } = new();

    public IReadOnlyList<TransportMode> AvailableTransports { get; } =
        new[] { TransportMode.ProxyOnly, TransportMode.TunOnly, TransportMode.Mixed };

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

    public string NewGroupName
    {
        get => _newGroupName;
        set
        {
            if (SetProperty(ref _newGroupName, value))
                ((RulesRelayCommand)AddGroupCommand).RaiseCanExecuteChanged();
        }
    }

    public string? SelectedParentGroupId
    {
        get => _selectedParentGroupId;
        set => SetProperty(ref _selectedParentGroupId, value);
    }

    public GroupTreeItemViewModel? SelectedGroup
    {
        get => _selectedGroup;
        set
        {
            if (SetProperty(ref _selectedGroup, value))
            {
                if (value != null)
                    SelectedParentGroupId = value.GroupId;
                ((RulesRelayCommand)AssignSelectedAppToSelectedGroupCommand).RaiseCanExecuteChanged();
            }
        }
    }

    public AppPolicyItemViewModel? SelectedApp
    {
        get => _selectedApp;
        set
        {
            if (SetProperty(ref _selectedApp, value))
                ((RulesRelayCommand)AssignSelectedAppToSelectedGroupCommand).RaiseCanExecuteChanged();
        }
    }

    public bool HasNoGroups => RootGroups.Count == 0;
    public bool HasNoConflicts => Conflicts.Count == 0;
    public bool HasUnassignedApps => UnassignedApps.Count > 0;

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
    }

    private static string LocalizeDirection(string? direction) => direction switch
    {
        "Inbound" => GetLocalizedString("Loc_Val_Inbound", "Inbound"),
        "Outbound" => GetLocalizedString("Loc_Val_Outbound", "Outbound"),
        "Both" => GetLocalizedString("Loc_Val_Both", "Both"),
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
            "MultiplePoliticalParents" => GetLocalizedString("RulesNext_SimReason_MultipleParents", result.Explanation),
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
                or "GlobalDefaultRoute"
                || result.ReasonCode.StartsWith("Group", StringComparison.Ordinal) => GetLocalizedFormat(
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
        "MultiplePoliticalParents" => GetLocalizedString("RulesNext_ConflictCode_MultipleParents", code),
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
            "MultiplePoliticalParents" => GetLocalizedFormat("RulesNext_ConflictDesc_MultipleParents", conflict.Description, conflict.ScopeId ?? target),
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
    public ICommand AddGroupCommand { get; }
    public ICommand ApplyPendingChangesCommand { get; }
    public ICommand SimulateCommand { get; }
    public ICommand ToggleAppLanOnlyCommand { get; }
    public ICommand SetAppTransportCommand { get; }
    public ICommand ResolveConflictCommand { get; }
    public ICommand AssignSelectedAppToSelectedGroupCommand { get; }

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

            RebuildTree(_currentDocument);
            RebuildConflicts(_currentDocument);
            OnPropertyChanged(nameof(HasNoGroups));
            OnPropertyChanged(nameof(HasNoConflicts));
            OnPropertyChanged(nameof(HasUnassignedApps));
        }
        finally
        {
            _isApplyingState = false;
        }
    }

    private void RebuildTree(PolicyDocument doc)
    {
        RootGroups.Clear();
        UnassignedApps.Clear();

        var groupMap = doc.Groups.ToDictionary(
            g => g.GroupId,
            g => new GroupTreeItemViewModel
            {
                GroupId = g.GroupId,
                Name = g.Name,
                ParentGroupId = g.ParentGroupId
            },
            StringComparer.OrdinalIgnoreCase);

        foreach (var g in groupMap.Values)
        {
            if (!string.IsNullOrWhiteSpace(g.ParentGroupId) && groupMap.TryGetValue(g.ParentGroupId, out var parent))
                parent.Children.Add(g);
            else
                RootGroups.Add(g);
        }

        foreach (var app in doc.Apps)
        {
            var singleParentId = app.PoliticalParentGroupIds.FirstOrDefault();
            var vm = new AppPolicyItemViewModel
            {
                AppId = app.AppId,
                DisplayName = app.DisplayName,
                PoliticalParentGroupId = singleParentId,
                IsLanOnly = app.DefaultRoute?.LanOnly ?? false,
                TransportOverride = app.TransportOverride,
                DefaultAction = app.DefaultRoute?.Action ?? RouteAction.Block,
                ProfileId = app.DefaultRoute?.ProfileId
            };

            if (!string.IsNullOrWhiteSpace(singleParentId) && groupMap.TryGetValue(singleParentId, out var parentGroup))
                parentGroup.Apps.Add(vm);
            else
                UnassignedApps.Add(vm);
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

    public Task AddGroupAsync()
    {
        if (_currentDocument == null || string.IsNullOrWhiteSpace(NewGroupName))
            return Task.CompletedTask;

        return RunSafeAsync(async () =>
        {
            var groupId = $"grp-{Guid.NewGuid():N}"[..12];
            var newGroup = new PolicyGroup(
                GroupId: groupId,
                Name: NewGroupName.Trim(),
                ParentGroupId: string.IsNullOrWhiteSpace(SelectedParentGroupId) ? null : SelectedParentGroupId);

            var updated = _currentDocument with
            {
                Groups = _currentDocument.Groups.Append(newGroup).ToList()
            };

            NewGroupName = string.Empty;
            await SaveDocumentAsync(updated).ConfigureAwait(false);
        }, nameof(AddGroupAsync));
    }

    public Task AssignAppToGroupAsync(string appId, string? targetGroupId)
    {
        if (_currentDocument == null || string.IsNullOrWhiteSpace(appId))
            return Task.CompletedTask;

        return RunSafeAsync(async () =>
        {
            var updatedApps = _currentDocument.Apps.Select(a =>
            {
                if (!string.Equals(a.AppId, appId, StringComparison.OrdinalIgnoreCase))
                    return a;

                var parents = string.IsNullOrWhiteSpace(targetGroupId)
                    ? Array.Empty<string>()
                    : new[] { targetGroupId };

                return a with { PoliticalParentGroupIds = parents };
            }).ToList();

            await SaveDocumentAsync(_currentDocument with { Apps = updatedApps }).ConfigureAwait(false);
        }, nameof(AssignAppToGroupAsync));
    }

    public Task ToggleAppLanOnlyAsync(AppPolicyItemViewModel? appVm)
    {
        if (_currentDocument == null || appVm == null)
            return Task.CompletedTask;

        return RunSafeAsync(async () =>
        {
            var newLanOnly = !appVm.IsLanOnly;
            var updatedApps = _currentDocument.Apps.Select(a =>
            {
                if (!string.Equals(a.AppId, appVm.AppId, StringComparison.OrdinalIgnoreCase))
                    return a;

                var currentRoute = a.DefaultRoute ?? new RouteDecision(RouteAction.Direct);
                var updatedRoute = newLanOnly
                    ? new RouteDecision(RouteAction.Direct, ProfileId: null, LanOnly: true)
                    : currentRoute with { LanOnly = false };
                return a with { DefaultRoute = updatedRoute };
            }).ToList();

            await SaveDocumentAsync(_currentDocument with { Apps = updatedApps }).ConfigureAwait(false);
        }, nameof(ToggleAppLanOnlyAsync));
    }

    public Task UpdateAppTransportAsync(AppPolicyItemViewModel? appVm, TransportMode? mode)
    {
        if (appVm == null || mode == null)
            return Task.CompletedTask;

        return UpdateAppTransportCoreAsync(appVm.AppId, mode.Value, nameof(UpdateAppTransportAsync));
    }

    private Task SetAppTransportAsync(object? parameter)
    {
        if (SelectedApp == null || parameter is not TransportMode mode)
            return Task.CompletedTask;

        return UpdateAppTransportCoreAsync(SelectedApp.AppId, mode, nameof(SetAppTransportAsync));
    }

    private Task UpdateAppTransportCoreAsync(string appId, TransportMode mode, string operationName)
    {
        if (_currentDocument == null || string.IsNullOrWhiteSpace(appId))
            return Task.CompletedTask;

        AppPolicyEntry? existing = _currentDocument.Apps.FirstOrDefault(a =>
            string.Equals(a.AppId, appId, StringComparison.OrdinalIgnoreCase));
        if (existing == null || existing.TransportOverride == mode)
            return Task.CompletedTask;

        return RunSafeAsync(async () =>
        {
            var updatedApps = _currentDocument.Apps.Select(a =>
                string.Equals(a.AppId, appId, StringComparison.OrdinalIgnoreCase)
                    ? a with { TransportOverride = mode }
                    : a).ToList();

            await SaveDocumentAsync(_currentDocument with { Apps = updatedApps }).ConfigureAwait(false);
        }, operationName);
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
        OnPropertyChanged(nameof(SimulationDirectionText));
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
    }

    private void UpdatePendingRestartSummary()
    {
        PendingRestartSummary = PendingRestartReasons.Count > 0
            ? string.Join("; ", PendingRestartReasons.Select(LocalizePendingReason))
            : (HasPendingRestart ? GetLocalizedString("RulesNext_PendingDefaultSummary", "Pending Direct/Proxy rule changes require restart.") : string.Empty);
    }

    private void SetStatus(RulesStatusKind kind, string? detail = null)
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
