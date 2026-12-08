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
    public ObservableCollection<string> ConflictingRuleIds { get; } = new();

    private string? _manualWinnerRuleId;
    public string? ManualWinnerRuleId
    {
        get => _manualWinnerRuleId;
        set => SetProperty(ref _manualWinnerRuleId, value);
    }
}

public sealed class RulesNextViewModel : RulesObservableObject
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly INetworkCoordinator _coordinator;
    private readonly Action? _onRulesApplied;
    private PolicyDocument? _currentDocument;
    private bool _isApplyingState;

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
    private bool _simulatorViaLocalProxyEndpoint = true;
    private CoordinatorSimulationResultDto? _simulationResult;
    private string _statusMessage = string.Empty;

    public RulesNextViewModel(INetworkCoordinator coordinator, Action? onRulesApplied = null)
    {
        _coordinator = coordinator ?? throw new ArgumentNullException(nameof(coordinator));
        _onRulesApplied = onRulesApplied;

        RefreshCommand = new RulesRelayCommand(_ => _ = RunSafeAsync(LoadAsync, "Refresh failed"));
        AddGroupCommand = new RulesRelayCommand(_ => _ = RunSafeAsync(AddGroupAsync, "Add group failed"), _ => !string.IsNullOrWhiteSpace(NewGroupName));
        ApplyPendingChangesCommand = new RulesRelayCommand(_ => _ = RunSafeAsync(ApplyPendingChangesAsync, "Apply failed"), _ => HasPendingRestart);
        SimulateCommand = new RulesRelayCommand(_ => RunSimulation());
        ToggleAppLanOnlyCommand = new RulesRelayCommand(p => _ = RunSafeAsync(() => ToggleAppLanOnlyAsync(p as AppPolicyItemViewModel), "Toggle LAN-only failed"));
        SetAppTransportCommand = new RulesRelayCommand(p => _ = RunSafeAsync(() => SetAppTransportAsync(p), "Set transport failed"));
        ResolveConflictCommand = new RulesRelayCommand(p => _ = RunSafeAsync(() => ResolveConflictAsync(p as PolicyConflictItemViewModel), "Resolve conflict failed"));
        AssignSelectedAppToSelectedGroupCommand = new RulesRelayCommand(
            _ => _ = RunSafeAsync(() => AssignAppToGroupAsync(SelectedApp?.AppId ?? string.Empty, SelectedGroup?.GroupId), "Assign app failed"),
            _ => SelectedApp != null && SelectedGroup != null);
    }

    public ObservableCollection<GroupTreeItemViewModel> RootGroups { get; } = new();
    public ObservableCollection<AppPolicyItemViewModel> UnassignedApps { get; } = new();
    public ObservableCollection<PolicyConflictItemViewModel> Conflicts { get; } = new();
    public ObservableCollection<string> PendingRestartReasons { get; } = new();

    public IReadOnlyList<TransportMode> AvailableTransports { get; } =
        new[] { TransportMode.ProxyOnly, TransportMode.TunOnly, TransportMode.Mixed };

    public IReadOnlyList<string> AvailableZones { get; } = new[] { "Internet", "LAN" };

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
                    _ = RunSafeAsync(() => SaveDocumentAsync(_currentDocument), "Failed to save rule application mode");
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

    public bool SimulatorViaLocalProxyEndpoint
    {
        get => _simulatorViaLocalProxyEndpoint;
        set => SetProperty(ref _simulatorViaLocalProxyEndpoint, value);
    }

    public CoordinatorSimulationResultDto? SimulationResult
    {
        get => _simulationResult;
        private set => SetProperty(ref _simulationResult, value);
    }

    public string StatusMessage
    {
        get => _statusMessage;
        private set => SetProperty(ref _statusMessage, value);
    }

    public ICommand RefreshCommand { get; }
    public ICommand AddGroupCommand { get; }
    public ICommand ApplyPendingChangesCommand { get; }
    public ICommand SimulateCommand { get; }
    public ICommand ToggleAppLanOnlyCommand { get; }
    public ICommand SetAppTransportCommand { get; }
    public ICommand ResolveConflictCommand { get; }
    public ICommand AssignSelectedAppToSelectedGroupCommand { get; }

    public async Task LoadAsync()
    {
        await RunSafeAsync(async () =>
        {
            var state = await _coordinator.GetPolicyStateAsync().ConfigureAwait(false);
            ApplyState(state);
        }, "Failed to load rules").ConfigureAwait(false);
    }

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

            PendingRestartSummary = state.PendingRestartReasons.Count > 0
                ? string.Join("; ", state.PendingRestartReasons)
                : (state.HasPendingRestart ? "Есть отложенные изменения правил Direct/Proxy." : string.Empty);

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

    public async Task AddGroupAsync()
    {
        if (_currentDocument == null || string.IsNullOrWhiteSpace(NewGroupName))
            return;

        await RunSafeAsync(async () =>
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
        }, "Failed to add group").ConfigureAwait(false);
    }

    public async Task AssignAppToGroupAsync(string appId, string? targetGroupId)
    {
        if (_currentDocument == null || string.IsNullOrWhiteSpace(appId))
            return;

        await RunSafeAsync(async () =>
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
        }, "Failed to assign app to group").ConfigureAwait(false);
    }

    public async Task ToggleAppLanOnlyAsync(AppPolicyItemViewModel? appVm)
    {
        if (_currentDocument == null || appVm == null)
            return;

        await RunSafeAsync(async () =>
        {
            var newLanOnly = !appVm.IsLanOnly;
            var updatedApps = _currentDocument.Apps.Select(a =>
            {
                if (!string.Equals(a.AppId, appVm.AppId, StringComparison.OrdinalIgnoreCase))
                    return a;

                var currentRoute = a.DefaultRoute ?? new RouteDecision(RouteAction.Block);
                return a with { DefaultRoute = currentRoute with { LanOnly = newLanOnly } };
            }).ToList();

            await SaveDocumentAsync(_currentDocument with { Apps = updatedApps }).ConfigureAwait(false);
        }, "Failed to toggle LAN-only").ConfigureAwait(false);
    }

    public async Task UpdateAppTransportAsync(AppPolicyItemViewModel? appVm, TransportMode? mode)
    {
        if (_currentDocument == null || appVm == null || mode == null)
            return;

        await RunSafeAsync(async () =>
        {
            var updatedApps = _currentDocument.Apps.Select(a =>
                string.Equals(a.AppId, appVm.AppId, StringComparison.OrdinalIgnoreCase)
                    ? a with { TransportOverride = mode.Value }
                    : a).ToList();

            await SaveDocumentAsync(_currentDocument with { Apps = updatedApps }).ConfigureAwait(false);
        }, "Failed to update app transport").ConfigureAwait(false);
    }

    private async Task SetAppTransportAsync(object? parameter)
    {
        if (_currentDocument == null || SelectedApp == null || parameter is not TransportMode mode)
            return;

        await RunSafeAsync(async () =>
        {
            var updatedApps = _currentDocument.Apps.Select(a =>
                string.Equals(a.AppId, SelectedApp.AppId, StringComparison.OrdinalIgnoreCase)
                    ? a with { TransportOverride = mode }
                    : a).ToList();

            await SaveDocumentAsync(_currentDocument with { Apps = updatedApps }).ConfigureAwait(false);
        }, "Failed to set app transport").ConfigureAwait(false);
    }

    public async Task ResolveConflictAsync(PolicyConflictItemViewModel? conflictVm)
    {
        if (_currentDocument == null || conflictVm == null || string.IsNullOrWhiteSpace(conflictVm.ManualWinnerRuleId))
            return;

        await RunSafeAsync(async () =>
        {
            var winners = _currentDocument.ManualConflictWinners != null
                ? new Dictionary<string, string>(_currentDocument.ManualConflictWinners, StringComparer.OrdinalIgnoreCase)
                : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            winners[conflictVm.ConflictId] = conflictVm.ManualWinnerRuleId;

            await SaveDocumentAsync(_currentDocument with { ManualConflictWinners = winners }).ConfigureAwait(false);
        }, "Failed to resolve conflict").ConfigureAwait(false);
    }

    public async Task ApplyPendingChangesAsync()
    {
        await RunSafeAsync(async () =>
        {
            var response = await _coordinator.ApplyAndRestartAsync(new PolicyApplyRestartRequestDto()).ConfigureAwait(false);
            StatusMessage = response.Success
                ? "Изменения правил применены."
                : (response.ErrorMessage ?? "Ошибка применения правил.");
            ApplyState(response.State);
            if (response.Success)
            {
                _onRulesApplied?.Invoke();
            }
        }, "Failed to apply pending rule changes").ConfigureAwait(false);
    }

    public void RunSimulation()
    {
        SimulationResult = _coordinator.EvaluateConnection(new PolicySimulateRequestDto
        {
            AppId = SimulatorAppId?.Trim() ?? string.Empty,
            Destination = SimulatorDestination?.Trim() ?? string.Empty,
            Zone = string.IsNullOrWhiteSpace(SimulatorZone) ? "Internet" : SimulatorZone,
            ViaLocalProxyEndpoint = SimulatorViaLocalProxyEndpoint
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
        try
        {
            await operation().ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            string safe = SecretSanitizer.Sanitize(ex.Message);
            AppLoggerService.Instance.Warning("RulesNext", $"{errorContext}: {safe}");
            StatusMessage = $"{errorContext}: {safe}";
        }
    }
}
