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
                MaskedUrl = SecretSanitizer.Sanitize(sub.Url),
                LastUpdatedText = sub.LastSuccessfulUpdateUtc.HasValue
                    ? $"Updated {sub.LastSuccessfulUpdateUtc.Value.ToLocalTime():HH:mm}"
                    : "Not yet updated",
                LastError = string.IsNullOrWhiteSpace(sub.LastError) ? null : SecretSanitizer.Sanitize(sub.LastError)
            };

            foreach (ProxyProfile p in profiles.Where(p => string.Equals(p.SubscriptionId, sub.SubscriptionId, StringComparison.OrdinalIgnoreCase)))
            {
                group.Servers.Add(new SubscriptionServerItem
                {
                    ProfileId = p.ProfileId,
                    Name = p.Name,
                    ProtocolBadge = FormatProtocol(p.Protocol),
                    Endpoint = $"{p.Host}:{p.Port}",
                    IsEnabled = p.IsEnabled
                });
            }

            Subscriptions.Add(group);
        }
    }

    public async Task AddSubscriptionAsync()
    {
        string rawUrl = (SubscriptionUrlInput ?? string.Empty).Trim();
        if (rawUrl.StartsWith("happ://crypt", StringComparison.OrdinalIgnoreCase))
        {
            StatusMessage = "Encrypted happ://crypt5/ links cannot be decrypted without Happ's proprietary key. Please paste the https:// subscription URL.";
            return;
        }

        if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out Uri? uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            StatusMessage = "Subscription URL must be a valid http:// or https:// address.";
            return;
        }

        string name = string.IsNullOrWhiteSpace(SubscriptionNameInput)
            ? uri.Host
            : SubscriptionNameInput.Trim();

        IsBusy = true;
        StatusMessage = "Fetching subscription...";
        try
        {
            CoordinatorActionResultDto res = await _coordinator.AddAndFetchSubscriptionUrlAsync(
                new AddSubscriptionUrlRequestDto { Name = name, Url = rawUrl });

            if (!res.Success)
            {
                StatusMessage = SecretSanitizer.Sanitize(res.ErrorMessage ?? "Failed to fetch subscription.");
                return;
            }

            if (res.State != null)
            {
                ApplyState(res.State);
                NotifyIfConflicts(res.State);
            }

            SubscriptionUrlInput = string.Empty;
            SubscriptionNameInput = string.Empty;
            StatusMessage = $"Subscription '{name}' updated.";
        }
        catch (Exception ex)
        {
            StatusMessage = SecretSanitizer.Sanitize($"Subscription error: {ex.Message}");
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task RefreshSubscriptionAsync(SubscriptionGroupItem item)
    {
        if (item == null || IsBusy) return;
        IsBusy = true;
        StatusMessage = $"Refreshing '{item.Name}'...";
        try
        {
            CoordinatorActionResultDto res = await _coordinator.AddAndFetchSubscriptionUrlAsync(
                new AddSubscriptionUrlRequestDto { Name = item.Name, Url = item.Url });

            if (!res.Success)
            {
                StatusMessage = SecretSanitizer.Sanitize(res.ErrorMessage ?? "Refresh failed; existing servers preserved.");
                return;
            }

            if (res.State != null)
            {
                ApplyState(res.State);
                NotifyIfConflicts(res.State);
            }

            StatusMessage = $"Refreshed '{item.Name}'.";
        }
        catch (Exception ex)
        {
            StatusMessage = SecretSanitizer.Sanitize($"Refresh error: {ex.Message}");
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
        try
        {
            CoordinatorActionResultDto res = await _coordinator.RefreshAllSubscriptionsAsync();
            if (res.State != null)
            {
                ApplyState(res.State);
                NotifyIfConflicts(res.State);
            }

            StatusMessage = res.Success
                ? "All subscriptions refreshed."
                : SecretSanitizer.Sanitize(res.ErrorMessage ?? "Some subscriptions failed to refresh.");
        }
        catch (Exception ex)
        {
            StatusMessage = SecretSanitizer.Sanitize($"Refresh error: {ex.Message}");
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

            PolicyStateEnvelopeDto nextState = await _coordinator.SaveDraftAsync(new PolicySaveRequestDto
            {
                PolicyJson = JsonSerializer.Serialize(updated, JsonOpts)
            });

            ApplyState(nextState);
            NotifyIfConflicts(nextState);
            StatusMessage = $"Removed subscription '{item.Name}'.";
        }
        catch (Exception ex)
        {
            StatusMessage = SecretSanitizer.Sanitize($"Remove error: {ex.Message}");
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
            $"Conflict (Block): {state.ConflictCount} rule(s) reference removed subscription server(s). Traffic is blocked until reassigned.");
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
