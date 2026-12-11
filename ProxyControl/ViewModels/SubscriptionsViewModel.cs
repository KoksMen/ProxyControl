using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Threading.Tasks;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Windows.Input;
using ProxyControl.Contracts;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;

namespace ProxyControl.ViewModels;

public sealed class SubscriptionServerItem
{
    public string ProfileId { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string ProtocolBadge { get; init; } = string.Empty;
    public string Endpoint { get; init; } = string.Empty;
    public bool IsEnabled { get; init; }
    public bool IsPinned { get; init; }
}

public sealed class SubscriptionGroupItem
{
    public string SubscriptionId { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string Url { get; init; } = string.Empty;
    public string MaskedUrl { get; init; } = string.Empty;
    public string LastUpdatedText { get; init; } = string.Empty;
    public string? LastError { get; init; }
    public ObservableCollection<SubscriptionServerItem> Servers { get; } = new();
}

/// <summary>
/// Isolated ViewModel for managing HTTP/HTTPS proxy subscriptions (3x-ui, SIP008, VLESS/VMess/Trojan/SS)
/// in the sidebar without coupling to MainViewModel.
/// </summary>
public sealed class SubscriptionsViewModel : INotifyPropertyChanged
{
    private static readonly System.Resources.ResourceManager StringsRes =
        new("ProxyControl.Resources.Strings", typeof(SubscriptionsViewModel).Assembly);

    private static string Loc(string key, string fallback) =>
        StringsRes.GetString(key, System.Globalization.CultureInfo.CurrentUICulture) ?? fallback;

    private static string LocFormat(string key, string fallback, params object[] args) =>
        string.Format(System.Globalization.CultureInfo.CurrentCulture, Loc(key, fallback), args);

    private readonly INetworkCoordinator _coordinator;
    private string _subscriptionUrlInput = string.Empty;
    private string _subscriptionNameInput = string.Empty;
    private bool _isBusy;
    private string? _statusMessage;

    public SubscriptionsViewModel(INetworkCoordinator coordinator)
    {
        _coordinator = coordinator ?? throw new ArgumentNullException(nameof(coordinator));
        AddSubscriptionCommand = new SubAsyncCommand(() => AddSubscriptionAsync(), () => !IsBusy);
        RefreshAllCommand = new SubAsyncCommand(() => RefreshAllAsync(), () => !IsBusy);
        RefreshSubscriptionCommand = new SubParamCommand<SubscriptionGroupItem>(item =>
        {
            if (item != null) _ = RefreshSubscriptionAsync(item);
        });
        RemoveSubscriptionCommand = new SubParamCommand<SubscriptionGroupItem>(item =>
        {
            if (item != null) _ = RemoveSubscriptionAsync(item);
        });
    }

    public event PropertyChangedEventHandler? PropertyChanged;
    public event Action<string>? NotificationRequested;

    public ObservableCollection<SubscriptionGroupItem> Subscriptions { get; } = new();

    public string SubscriptionUrlInput
    {
        get => _subscriptionUrlInput;
        set { _subscriptionUrlInput = value; OnPropertyChanged(); }
    }

    public string SubscriptionNameInput
    {
        get => _subscriptionNameInput;
        set { _subscriptionNameInput = value; OnPropertyChanged(); }
    }

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            _isBusy = value;
            OnPropertyChanged();
            (AddSubscriptionCommand as SubAsyncCommand)?.RaiseCanExecuteChanged();
            (RefreshAllCommand as SubAsyncCommand)?.RaiseCanExecuteChanged();
        }
    }

    public string? StatusMessage
    {
        get => _statusMessage;
        private set { _statusMessage = value; OnPropertyChanged(); }
    }

    public ICommand AddSubscriptionCommand { get; }
    public ICommand RefreshAllCommand { get; }
    public ICommand RefreshSubscriptionCommand { get; }
    public ICommand RemoveSubscriptionCommand { get; }

    public async Task ReloadAsync()
    {
        PolicyStateEnvelopeDto state = await _coordinator.GetPolicyStateAsync();
        ApplyState(state);
    }

    public void ApplyState(PolicyStateEnvelopeDto? state)
    {
        if (state == null || string.IsNullOrWhiteSpace(state.DraftPolicyJson)) return;

        PolicyDocument? draft = JsonSerializer.Deserialize<PolicyDocument>(state.DraftPolicyJson, JsonOpts);
        if (draft == null) return;
        IReadOnlyList<SubscriptionSource> sources = draft.Subscriptions ?? Array.Empty<SubscriptionSource>();
        IReadOnlyList<ProxyProfile> profiles = draft.Profiles ?? Array.Empty<ProxyProfile>();

        Subscriptions.Clear();
        foreach (SubscriptionSource sub in sources)
        {
            var group = new SubscriptionGroupItem
            {
                SubscriptionId = sub.SubscriptionId,
                Name = string.IsNullOrWhiteSpace(sub.Name) ? "Subscription" : sub.Name,
                Url = sub.Url,
                MaskedUrl = SecretSanitizer.MaskSubscriptionUrl(sub.Url),
                LastUpdatedText = sub.LastSuccessfulUpdateUtc.HasValue
                    ? $"Updated {sub.LastSuccessfulUpdateUtc.Value.ToLocalTime():HH:mm}"
                    : "Not yet updated",
                LastError = string.IsNullOrWhiteSpace(sub.LastError) ? null : SecretSanitizer.Sanitize(sub.LastError, sources.Select(s => s.Url))
            };

            foreach (ProxyProfile p in profiles.Where(p => string.Equals(p.SubscriptionId, sub.SubscriptionId, StringComparison.OrdinalIgnoreCase)))
            {
                group.Servers.Add(new SubscriptionServerItem
                {
                    ProfileId = p.ProfileId,
                    Name = p.Name,
                    ProtocolBadge = FormatProtocol(p.Protocol),
                    Endpoint = $"{p.Host}:{p.Port}",
                    IsEnabled = p.IsEnabled,
                    IsPinned = p.IsPinned
                });
            }

            Subscriptions.Add(group);
        }
    }

    private static bool TryValidateSubscriptionUrl(string? rawInput, out Uri? uri, out string? errorMessage)
    {
        uri = null;
        string rawUrl = (rawInput ?? string.Empty).Trim();
        if (rawUrl.StartsWith("happ://crypt", StringComparison.OrdinalIgnoreCase))
        {
            errorMessage = Loc("Sub_HappCryptUnsupported", "Encrypted happ://crypt5/ links cannot be decrypted without Happ's proprietary key. Please paste the https:// subscription URL.");
            return false;
        }

        if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            errorMessage = Loc("Sub_InvalidUrl", "Subscription URL must be a valid http:// or https:// address.");
            return false;
        }

        errorMessage = null;
        return true;
    }

    public async Task<bool> AddSubscriptionAsync()
    {
        string rawUrl = (SubscriptionUrlInput ?? string.Empty).Trim();
        if (!TryValidateSubscriptionUrl(rawUrl, out Uri? uri, out string? validationError) || uri == null)
        {
            StatusMessage = validationError;
            return false;
        }

        string requestedName = string.IsNullOrWhiteSpace(SubscriptionNameInput)
            ? string.Empty
            : SubscriptionNameInput.Trim();

        IsBusy = true;
        StatusMessage = Loc("Sub_Fetching", "Fetching subscription...");
        try
        {
            CoordinatorActionResultDto res = await _coordinator.AddAndFetchSubscriptionUrlAsync(
                new AddSubscriptionUrlRequestDto { Name = requestedName, Url = rawUrl });

            if (!res.Success)
            {
                StatusMessage = SecretSanitizer.Sanitize(res.ErrorMessage ?? Loc("Sub_FetchFailed", "Failed to fetch subscription."), GetKnownSubscriptionUrls(rawUrl));
                return false;
            }

            if (res.State != null)
            {
                ApplyState(res.State);
                NotifyIfConflicts(res.State);
            }

            string resolvedName = !string.IsNullOrWhiteSpace(requestedName)
                ? requestedName
                : (Subscriptions.FirstOrDefault(s => string.Equals(s.Url, rawUrl, StringComparison.OrdinalIgnoreCase))?.Name
                    ?? uri.Host);

            SubscriptionUrlInput = string.Empty;
            SubscriptionNameInput = string.Empty;
            StatusMessage = LocFormat("Sub_UpdatedFormat", "Subscription '{0}' updated.", resolvedName);
            return true;
        }
        catch (Exception ex)
        {
            StatusMessage = SecretSanitizer.Sanitize(LocFormat("Sub_ErrorFormat", "Subscription error: {0}", ex.Message), GetKnownSubscriptionUrls(rawUrl));
            return false;
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task<bool> RefreshSubscriptionAsync(SubscriptionGroupItem item)
    {
        if (item == null || IsBusy) return false;
        IsBusy = true;
        StatusMessage = LocFormat("Sub_RefreshingFormat", "Refreshing '{0}'...", item.Name);
        var previousProfileIds = item.Servers
            .Select(s => s.ProfileId)
            .Where(id => !string.IsNullOrWhiteSpace(id))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        try
        {
            CoordinatorActionResultDto res = await _coordinator.AddAndFetchSubscriptionUrlAsync(
                new AddSubscriptionUrlRequestDto { Name = item.Name, Url = item.Url });

            if (!res.Success)
            {
                StatusMessage = SecretSanitizer.Sanitize(res.ErrorMessage ?? Loc("Sub_RefreshFailedPreserve", "Refresh failed; existing servers preserved."), GetKnownSubscriptionUrls(item.Url));
                return false;
            }

            if (res.State != null)
            {
                ApplyState(res.State);
                var currentIds = Subscriptions
                    .FirstOrDefault(s => string.Equals(s.SubscriptionId, item.SubscriptionId, StringComparison.OrdinalIgnoreCase))
                    ?.Servers.Select(s => s.ProfileId)
                    .ToHashSet(StringComparer.OrdinalIgnoreCase)
                    ?? new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var disappearedIds = previousProfileIds.Where(id => !currentIds.Contains(id)).ToList();
                await ReconcileDisappearedProfilesInDraftAsync(res.State, disappearedIds);
                NotifyIfConflicts(res.State);
            }

            StatusMessage = LocFormat("Sub_RefreshedFormat", "Refreshed '{0}'.", item.Name);
            return true;
        }
        catch (Exception ex)
        {
            StatusMessage = SecretSanitizer.Sanitize(LocFormat("Sub_RefreshErrorFormat", "Refresh error: {0}", ex.Message), GetKnownSubscriptionUrls(item.Url));
            return false;
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task RefreshAllAsync()
    {
        if (IsBusy) return;
        IsBusy = true;
        StatusMessage = "Refreshing all subscriptions...";
        string[] knownUrls = Subscriptions.Select(s => s.Url).ToArray();
        var previousProfileIds = Subscriptions
            .SelectMany(s => s.Servers.Select(srv => srv.ProfileId))
            .Where(id => !string.IsNullOrWhiteSpace(id))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        try
        {
            CoordinatorActionResultDto res = await _coordinator.RefreshAllSubscriptionsAsync();
            if (res.State != null)
            {
                ApplyState(res.State);
                var currentIds = Subscriptions
                    .SelectMany(s => s.Servers.Select(srv => srv.ProfileId))
                    .ToHashSet(StringComparer.OrdinalIgnoreCase);
                var disappearedIds = previousProfileIds.Where(id => !currentIds.Contains(id)).ToList();
                await ReconcileDisappearedProfilesInDraftAsync(res.State, disappearedIds);
                NotifyIfConflicts(res.State);
            }

            StatusMessage = res.Success
                ? "All subscriptions refreshed."
                : SecretSanitizer.Sanitize(res.ErrorMessage ?? Loc("Sub_RefreshAllFailed", "Some subscriptions failed to refresh."), knownUrls.Concat(Subscriptions.Select(s => s.Url)));
        }
        catch (Exception ex)
        {
            StatusMessage = SecretSanitizer.Sanitize(LocFormat("Sub_RefreshErrorFormat", "Refresh error: {0}", ex.Message), knownUrls);
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task RemoveSubscriptionAsync(SubscriptionGroupItem item)
    {
        if (item == null || IsBusy) return;
        IsBusy = true;
        try
        {
            PolicyStateEnvelopeDto current = await _coordinator.GetPolicyStateAsync();
            if (string.IsNullOrWhiteSpace(current.DraftPolicyJson)) return;

            PolicyDocument? draft = JsonSerializer.Deserialize<PolicyDocument>(current.DraftPolicyJson, JsonOpts);
            if (draft == null) return;
            var removedProfileIds = draft.Profiles
                .Where(p => string.Equals(p.SubscriptionId, item.SubscriptionId, StringComparison.OrdinalIgnoreCase))
                .Select(p => p.ProfileId)
                .ToList();
            List<SubscriptionSource> nextSubs = (draft.Subscriptions ?? Array.Empty<SubscriptionSource>())
                .Where(s => !string.Equals(s.SubscriptionId, item.SubscriptionId, StringComparison.OrdinalIgnoreCase))
                .ToList();
            List<ProxyProfile> nextProfiles = draft.Profiles
                .Where(p => !string.Equals(p.SubscriptionId, item.SubscriptionId, StringComparison.OrdinalIgnoreCase))
                .ToList();

            PolicyDocument updated = draft with
            {
                Subscriptions = nextSubs,
                Profiles = nextProfiles
            };
            updated = TransitionReferencingRulesToConflictBlock(updated, removedProfileIds);

            await SaveAndApplyDraftAsync(updated);
            StatusMessage = LocFormat("Sub_RemovedFormat", "Removed subscription '{0}'.", item.Name);
        }
        catch (Exception ex)
        {
            StatusMessage = SecretSanitizer.Sanitize(LocFormat("Sub_RemoveErrorFormat", "Remove error: {0}", ex.Message), GetKnownSubscriptionUrls(item.Url));
        }
        finally
        {
            IsBusy = false;
        }
    }

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private void NotifyIfConflicts(PolicyStateEnvelopeDto state)
    {
        if (state.ConflictCount <= 0) return;

        NotificationRequested?.Invoke(
            LocFormat("Sub_ConflictRemovedFormat", "Conflict (Block): {0} rule(s) reference removed subscription server(s). Traffic is blocked until reassigned.", state.ConflictCount));
    }

    private static string FormatProtocol(ProfileProtocol protocol) => protocol switch
    {
        ProfileProtocol.VLess => "VLESS",
        ProfileProtocol.VMess => "VMess",
        ProfileProtocol.Trojan => "Trojan",
        ProfileProtocol.Shadowsocks => "SS",
        ProfileProtocol.Socks5 => "SOCKS5",
        ProfileProtocol.Http => "HTTP",
        ProfileProtocol.Https => "HTTPS",
        _ => protocol.ToString().ToUpperInvariant()
    };

    public async Task TogglePinServerAsync(string profileId)
    {
        if (string.IsNullOrWhiteSpace(profileId) || IsBusy) return;
        IsBusy = true;
        try
        {
            PolicyStateEnvelopeDto state = await _coordinator.GetPolicyStateAsync();
            if (string.IsNullOrWhiteSpace(state.DraftPolicyJson)) return;
            PolicyDocument? draft = JsonSerializer.Deserialize<PolicyDocument>(state.DraftPolicyJson, JsonOpts);
            if (draft == null) return;

            bool unpinned = false;
            var updatedProfiles = (draft.Profiles ?? Array.Empty<ProxyProfile>())
                .Select(p =>
                {
                    if (!string.Equals(p.ProfileId, profileId, StringComparison.OrdinalIgnoreCase))
                        return p;
                    bool nextPinned = !p.IsPinned;
                    unpinned = !nextPinned;
                    return p with { IsPinned = nextPinned };
                })
                .ToArray();

            PolicyDocument updatedDraft = draft with { Profiles = updatedProfiles };
            if (unpinned)
            {
                updatedDraft = TransitionReferencingRulesToConflictBlock(updatedDraft, new[] { profileId });
            }

            await SaveAndApplyDraftAsync(updatedDraft);
        }
        catch (Exception ex)
        {
            StatusMessage = SecretSanitizer.Sanitize(LocFormat("Sub_ErrorFormat", "Subscription error: {0}", ex.Message), GetKnownSubscriptionUrls());
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task<bool> UpdateSubscriptionAsync(string subscriptionId, string newName, string newUrl)
    {
        if (string.IsNullOrWhiteSpace(subscriptionId) || IsBusy) return false;
        string trimmedUrl = (newUrl ?? string.Empty).Trim();
        if (!TryValidateSubscriptionUrl(trimmedUrl, out _, out string? validationError))
        {
            StatusMessage = validationError;
            return false;
        }

        IsBusy = true;
        try
        {
            PolicyStateEnvelopeDto state = await _coordinator.GetPolicyStateAsync();
            if (string.IsNullOrWhiteSpace(state.DraftPolicyJson)) return false;
            PolicyDocument? draft = JsonSerializer.Deserialize<PolicyDocument>(state.DraftPolicyJson, JsonOpts);
            if (draft == null) return false;

            var updatedSubs = (draft.Subscriptions ?? Array.Empty<SubscriptionSource>())
                .Select(s => string.Equals(s.SubscriptionId, subscriptionId, StringComparison.OrdinalIgnoreCase)
                    ? s with { Name = string.IsNullOrWhiteSpace(newName) ? s.Name : newName.Trim(), Url = trimmedUrl }
                    : s)
                .ToArray();

            await SaveAndApplyDraftAsync(draft with { Subscriptions = updatedSubs });
            return true;
        }
        catch (Exception ex)
        {
            StatusMessage = SecretSanitizer.Sanitize(LocFormat("Sub_ErrorFormat", "Subscription error: {0}", ex.Message), GetKnownSubscriptionUrls(trimmedUrl));
            return false;
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task UpdateSubscriptionServerAsync(string profileId, string name, string host, int port, string? username, string? password, bool useTls)
    {
        if (string.IsNullOrWhiteSpace(profileId) || IsBusy) return;
        IsBusy = true;
        try
        {
            PolicyStateEnvelopeDto state = await _coordinator.GetPolicyStateAsync();
            if (string.IsNullOrWhiteSpace(state.DraftPolicyJson)) return;
            PolicyDocument? draft = JsonSerializer.Deserialize<PolicyDocument>(state.DraftPolicyJson, JsonOpts);
            if (draft == null) return;

            var updatedProfiles = (draft.Profiles ?? Array.Empty<ProxyProfile>())
                .Select(p => string.Equals(p.ProfileId, profileId, StringComparison.OrdinalIgnoreCase)
                    ? p with
                    {
                        Name = string.IsNullOrWhiteSpace(name) ? p.Name : name.Trim(),
                        Host = host,
                        Port = port,
                        Username = username,
                        Password = password,
                        UseTls = useTls
                    }
                    : p)
                .ToArray();

            await SaveAndApplyDraftAsync(draft with { Profiles = updatedProfiles });
        }
        catch (Exception ex)
        {
            StatusMessage = SecretSanitizer.Sanitize(LocFormat("Sub_ErrorFormat", "Subscription error: {0}", ex.Message), GetKnownSubscriptionUrls());
        }
        finally
        {
            IsBusy = false;
        }
    }

    private IEnumerable<string?> GetKnownSubscriptionUrls(params string?[] extraUrls) =>
        extraUrls.Concat(Subscriptions.Select(s => s.Url));

    private async Task ReconcileDisappearedProfilesInDraftAsync(PolicyStateEnvelopeDto state, IReadOnlyCollection<string> disappearedIds)
    {
        if (disappearedIds.Count == 0 || string.IsNullOrWhiteSpace(state.DraftPolicyJson))
            return;

        PolicyDocument? draft = JsonSerializer.Deserialize<PolicyDocument>(state.DraftPolicyJson, JsonOpts);
        if (draft == null) return;

        PolicyDocument reconciled = TransitionReferencingRulesToConflictBlock(draft, disappearedIds);
        if (!ReferenceEquals(reconciled, draft))
        {
            await SaveAndApplyDraftAsync(reconciled);
        }
    }

    private async Task SaveAndApplyDraftAsync(PolicyDocument updatedDraft)
    {
        PolicyStateEnvelopeDto savedState = await _coordinator.SaveDraftAsync(
            new PolicySaveRequestDto { PolicyJson = JsonSerializer.Serialize(updatedDraft, JsonOpts) });
        ApplyState(savedState);
        NotifyIfConflicts(savedState);
    }

    private PolicyDocument TransitionReferencingRulesToConflictBlock(PolicyDocument draft, IEnumerable<string> removedOrUnpinnedProfileIds)
    {
        var ids = new HashSet<string>(removedOrUnpinnedProfileIds, StringComparer.OrdinalIgnoreCase);
        if (ids.Count == 0) return draft;

        int affectedCount = 0;
        bool defaultProxyAffected = !string.IsNullOrWhiteSpace(draft.DefaultProxyProfileId)
            && ids.Contains(draft.DefaultProxyProfileId);

        RouteDecision? TryBlockDecision(RouteDecision? decision)
        {
            bool isAffected = decision?.Action == RouteAction.Proxy
                && ((decision.ProfileId != null && ids.Contains(decision.ProfileId))
                    || (string.IsNullOrWhiteSpace(decision.ProfileId) && defaultProxyAffected));
            if (!isAffected) return null;
            affectedCount++;
            return new RouteDecision(RouteAction.Block, null, decision!.LanOnly);
        }

        var updatedGroups = (draft.Groups ?? Array.Empty<PolicyGroup>())
            .Select(g => TryBlockDecision(g.DefaultRoute) is RouteDecision blocked ? g with { DefaultRoute = blocked } : g)
            .ToArray();

        var updatedApps = (draft.Apps ?? Array.Empty<AppPolicyEntry>())
            .Select(a => TryBlockDecision(a.DefaultRoute) is RouteDecision blocked ? a with { DefaultRoute = blocked } : a)
            .ToArray();

        var updatedRules = (draft.Rules ?? Array.Empty<PolicyRule>())
            .Select(r => r.IsEnabled && TryBlockDecision(r.Decision) is RouteDecision blocked ? r with { Decision = blocked } : r)
            .ToArray();

        RouteDecision nextGlobalDefault = TryBlockDecision(draft.GlobalDefaultRoute) ?? draft.GlobalDefaultRoute!;
        string? nextDefaultProxyId = defaultProxyAffected ? null : draft.DefaultProxyProfileId;

        if (affectedCount == 0 && !defaultProxyAffected)
        {
            return draft;
        }

        int reportedCount = affectedCount > 0 ? affectedCount : 1;
        NotificationRequested?.Invoke(
            LocFormat("Sub_ConflictUnpinnedFormat", "Rule(s) transitioned to Conflict (Block): {0} rule(s) referenced an unpinned or removed subscription server.", reportedCount));

        return draft with
        {
            Groups = updatedGroups,
            Apps = updatedApps,
            Rules = updatedRules,
            DefaultProxyProfileId = nextDefaultProxyId,
            GlobalDefaultRoute = draft.GlobalDefaultRoute == null ? null : nextGlobalDefault
        };
    }

    private void OnPropertyChanged([CallerMemberName] string? name = null)
        => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));

    private sealed class SubAsyncCommand : ICommand
    {
        private readonly Func<Task> _execute;
        private readonly Func<bool> _canExecute;

        public SubAsyncCommand(Func<Task> execute, Func<bool> canExecute)
        {
            _execute = execute;
            _canExecute = canExecute;
        }

        public event EventHandler? CanExecuteChanged;
        public bool CanExecute(object? parameter) => _canExecute();
        public async void Execute(object? parameter) => await _execute();
        public void RaiseCanExecuteChanged() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
    }

    private sealed class SubParamCommand<T> : ICommand
    {
        private readonly Action<T?> _execute;
        public SubParamCommand(Action<T?> execute) => _execute = execute;
        public event EventHandler? CanExecuteChanged { add { } remove { } }
        public bool CanExecute(object? parameter) => true;
        public void Execute(object? parameter) => _execute(parameter is T t ? t : default);
    }
}
