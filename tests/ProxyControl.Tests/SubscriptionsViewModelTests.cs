using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using ProxyControl.Contracts;
using ProxyControl.Domain;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

public sealed class SubscriptionsViewModelTests
{
    private sealed class FakeCoordinator : INetworkCoordinator
    {
        private static readonly JsonSerializerOptions JsonOptions = new()
        {
            PropertyNameCaseInsensitive = true,
            Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() }
        };

        public PolicyDocument Draft { get; set; } = PolicyDocument.CreateEmpty();

        public List<PolicyConflict> Conflicts { get; set; } = new();
        public Func<AddSubscriptionUrlRequestDto, CoordinatorActionResultDto>? OnAddUrl { get; set; }
        public Func<CoordinatorActionResultDto>? OnRefreshAll { get; set; }
        public int SaveDraftCalls { get; private set; }

        public int LocalProxyPort { get; set; } = 8000;
        public int LocalDnsPort => 53;
        public Contracts.RuleApplicationMode RuleApplicationMode { get; set; }
        public bool HasActivePolicy => true;
        public FirewallMode ActiveProtectionMode => FirewallMode.Normal;
        public string? GetActiveCoreAuthPassword() => null;
        public event Action? PolicyChanged;

        public PolicyStateEnvelopeDto BuildEnvelope()
        {
            string json = JsonSerializer.Serialize(Draft);
            return new PolicyStateEnvelopeDto
            {
                DraftPolicyJson = json,
                ActivePolicyJson = json,
                HasPendingRestart = false,
                ConflictCount = Conflicts.Count
            };
        }

        public Task<PolicyStateEnvelopeDto> InitializeAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(BuildEnvelope());

        public Task<PolicyStateEnvelopeDto> GetPolicyStateAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(BuildEnvelope());

        public Task<PolicyStateEnvelopeDto> SaveDraftAsync(PolicySaveRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            SaveDraftCalls++;
            Draft = JsonSerializer.Deserialize<PolicyDocument>(request.PolicyJson, JsonOptions) ?? Draft;
            var env = BuildEnvelope();
            PolicyChanged?.Invoke();
            return Task.FromResult(env);
        }

        public Task<CoordinatorActionResultDto> AddAndFetchSubscriptionUrlAsync(AddSubscriptionUrlRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            if (OnAddUrl != null)
            {
                var res = OnAddUrl(request);
                if (res.Success && res.State != null && !string.IsNullOrWhiteSpace(res.State.DraftPolicyJson))
                {
                    Draft = JsonSerializer.Deserialize<PolicyDocument>(res.State.DraftPolicyJson, JsonOptions) ?? Draft;
                    Conflicts = new();
                }
                return Task.FromResult(res);
            }

            return Task.FromResult(new CoordinatorActionResultDto
            {
                Success = true,
                State = BuildEnvelope()
            });
        }

        public Task<CoordinatorActionResultDto> RefreshAllSubscriptionsAsync(string? correlationId = null, CancellationToken cancellationToken = default)
        {
            if (OnRefreshAll != null)
            {
                var res = OnRefreshAll();
                if (res.Success && res.State != null && !string.IsNullOrWhiteSpace(res.State.DraftPolicyJson))
                {
                    Draft = JsonSerializer.Deserialize<PolicyDocument>(res.State.DraftPolicyJson, JsonOptions) ?? Draft;
                    Conflicts = new();
                }
                return Task.FromResult(res);
            }

            return Task.FromResult(new CoordinatorActionResultDto
            {
                Success = true,
                State = BuildEnvelope()
            });
        }

        public Task<PolicyApplyResponseDto> ApplyAndRestartAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new PolicyApplyResponseDto { Success = true, State = BuildEnvelope() });

        public Task<PolicyApplyResponseDto> ApplyFirewallOnlyAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new PolicyApplyResponseDto { Success = true, State = BuildEnvelope() });

        public CoordinatorSimulationResultDto EvaluateConnection(PolicySimulateRequestDto request)
            => new();

        public string EvaluateDomainAction(string domain) => "Block";

        public Task<CoordinatorActionResultDto> ImportShareUriAsync(ImportUriRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildEnvelope() });

        public Task<CoordinatorActionResultDto> ImportSubscriptionAsync(ImportSubscriptionRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildEnvelope() });

        public Task<PolicyStateEnvelopeDto> StopProtectionAsync(ProtectionStopRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(BuildEnvelope());

        public Task<NetworkServiceStatusDto> GetStatusAsync(string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new NetworkServiceStatusDto());

        public Task<IReadOnlyList<BlockedConnectionEventDto>> GetBlockedEventsAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<BlockedConnectionEventDto>>(Array.Empty<BlockedConnectionEventDto>());

        public Task<IReadOnlyList<CoreConnectionLogDto>> GetRecentCoreConnectionLogsAsync(long afterSequence = 0, DateTimeOffset? sinceUtc = null, CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyList<CoreConnectionLogDto>>(Array.Empty<CoreConnectionLogDto>());
        public Task RecordBlockedEventAsync(BlockedConnectionEventDto blockedEvent, CancellationToken cancellationToken = default)
            => Task.CompletedTask;

        public int? GetActiveCoreSocksPort() => null;
        public Task<HostsStatusDto?> GetHostsStatusAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<HostsStatusDto?>(null);

        public Task<HostsStatusDto?> ApproveHostsBaselineAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<HostsStatusDto?>(null);

        public Task<HostsStatusDto?> SetHostsPolicyAsync(SetHostsPolicyRequestDto request, CancellationToken cancellationToken = default)
            => Task.FromResult<HostsStatusDto?>(null);

        public Task<HostsStatusDto?> RestoreHostsBaselineAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<HostsStatusDto?>(null);

        public Task<HostsStatusDto?> TemporaryUnlockHostsAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<HostsStatusDto?>(null);

        public Task<HostsStatusDto?> RelockHostsAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<HostsStatusDto?>(null);

        public void Dispose() { }
    }

    [Fact]
    public async Task AddSubscriptionAsync_ValidUrl_AddsGroupedServersAndMasksUrl()
    {
        var coord = new FakeCoordinator();
        coord.OnAddUrl = req =>
        {
            var sub = new SubscriptionSource("sub-1", "My 3x-ui", req.Url, false, DateTimeOffset.UtcNow, null);
            var profiles = new[]
            {
                new ProxyProfile("p1", "NL-VLESS", ProfileProtocol.VLess, "1.2.3.4", 443, true, SubscriptionId: "sub-1"),
                new ProxyProfile("p2", "DE-VMess", ProfileProtocol.VMess, "5.6.7.8", 8443, true, SubscriptionId: "sub-1")
            };
            var nextDraft = coord.Draft with
            {
                Subscriptions = new[] { sub },
                Profiles = profiles
            };
            string json = JsonSerializer.Serialize(nextDraft);
            return new CoordinatorActionResultDto
            {
                Success = true,
                State = new PolicyStateEnvelopeDto
                {
                    DraftPolicyJson = json,
                    ActivePolicyJson = json,
                    ConflictCount = 0
                }
            };
        };

        var vm = new SubscriptionsViewModel(coord);
        vm.SubscriptionUrlInput = "https://panel.example.com/custom3xui/secret-token-123";
        vm.SubscriptionNameInput = "My 3x-ui";

        await vm.AddSubscriptionAsync();

        Assert.Single(vm.Subscriptions);
        Assert.Equal("My 3x-ui", vm.Subscriptions[0].Name);
        Assert.Equal(2, vm.Subscriptions[0].Servers.Count);
        Assert.Equal("https://panel.example.com/***REDACTED***", vm.Subscriptions[0].MaskedUrl);
        Assert.DoesNotContain("custom3xui", vm.Subscriptions[0].MaskedUrl);
        Assert.DoesNotContain("secret-token-123", vm.Subscriptions[0].MaskedUrl);
        Assert.Equal(string.Empty, vm.SubscriptionUrlInput);
    }

    [Fact]
    public async Task AddSubscriptionAsync_InvalidUrl_SetsErrorAndDoesNotThrow()
    {
        var coord = new FakeCoordinator();
        var vm = new SubscriptionsViewModel(coord);
        vm.SubscriptionUrlInput = "ftp://invalid.example.com/sub";

        await vm.AddSubscriptionAsync();

        Assert.Empty(vm.Subscriptions);
        Assert.Contains("http://", vm.StatusMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task AddSubscriptionAsync_Failure_PreservesExistingServersAndSanitizesError()
    {
        var existingSub = new SubscriptionSource("sub-1", "Existing", "https://a.example.com/sub/tok1", false, DateTimeOffset.UtcNow, null);
        var existingProfile = new ProxyProfile("p1", "Existing-1", ProfileProtocol.Trojan, "9.9.9.9", 443, true, SubscriptionId: "sub-1");
        var coord = new FakeCoordinator
        {
            Draft = PolicyDocument.CreateEmpty() with
            {
                Profiles = new[] { existingProfile },
                Subscriptions = new[] { existingSub }
            }
        };
        coord.OnAddUrl = _ => new CoordinatorActionResultDto
        {
            Success = false,
            ErrorMessage = "Failed: https://bad.example.com/sub/secret999"
        };

        var vm = new SubscriptionsViewModel(coord);
        await vm.ReloadAsync();
        Assert.Single(vm.Subscriptions);

        vm.SubscriptionUrlInput = "https://bad.example.com/sub/secret999";
        await vm.AddSubscriptionAsync();

        Assert.Single(vm.Subscriptions);
        Assert.Single(vm.Subscriptions[0].Servers);
        Assert.DoesNotContain("secret999", vm.StatusMessage ?? string.Empty);
    }

    [Fact]
    public async Task RemoveSubscriptionAsync_WithRuleConflict_RaisesConflictBlockNotification()
    {
        var sub = new SubscriptionSource("sub-1", "Provider", "https://a.example.com/sub/tok1", false, DateTimeOffset.UtcNow, null);
        var profile = new ProxyProfile("p1", "Server-1", ProfileProtocol.VLess, "1.1.1.1", 443, true, SubscriptionId: "sub-1");
        var coord = new FakeCoordinator
        {
            Draft = PolicyDocument.CreateEmpty() with
            {
                Profiles = new[] { profile },
                Subscriptions = new[] { sub }
            },
            Conflicts = new List<PolicyConflict>
            {
                new("c1", RuleScopeKind.Global, null, null, "MissingProxyProfile", "Rule 'r1' references missing profile 'p1'", new[] { "r1" })
            }
        };

        var notifications = new List<string>();
        var vm = new SubscriptionsViewModel(coord);
        vm.NotificationRequested += msg => notifications.Add(msg);
        await vm.ReloadAsync();

        await vm.RemoveSubscriptionAsync(vm.Subscriptions[0]);

        Assert.Equal(1, coord.SaveDraftCalls);
        Assert.Empty(vm.Subscriptions);
        Assert.Contains(notifications, n => n.Contains("Conflict (Block)", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task TogglePinServerAsync_UnpinningReferencedServer_TransitionsRuleToConflictBlockWithNotification()
    {
        var sub = new SubscriptionSource("sub-1", "Provider", "https://a.example.com/sub/tok1", LastSuccessfulUpdateUtc: DateTimeOffset.UtcNow);
        var profile = new ProxyProfile("p1", "Server-1", ProfileProtocol.VLess, "1.1.1.1", 443, true, SubscriptionId: "sub-1", IsPinned: true);
        var app = new AppPolicyEntry("app-1", "Chrome", Array.Empty<string>(), DefaultRoute: new RouteDecision(RouteAction.Proxy, "p1"));
        var coord = new FakeCoordinator
        {
            Draft = PolicyDocument.CreateEmpty() with
            {
                Profiles = new[] { profile },
                Subscriptions = new[] { sub },
                Apps = new[] { app }
            }
        };

        var notifications = new List<string>();
        var vm = new SubscriptionsViewModel(coord);
        vm.NotificationRequested += msg => notifications.Add(msg);
        await vm.ReloadAsync();
        Assert.True(vm.Subscriptions[0].Servers[0].IsPinned);

        await vm.TogglePinServerAsync("p1");

        Assert.False(vm.Subscriptions[0].Servers[0].IsPinned);
        Assert.Equal(RouteAction.Block, coord.Draft.Apps[0].DefaultRoute?.Action);
        Assert.Null(coord.Draft.Apps[0].DefaultRoute?.ProfileId);
        Assert.Contains(notifications, n => n.Contains("Conflict (Block)", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task UpdateSubscriptionAsync_UpdatesNameAndUrl()
    {
        var sub = new SubscriptionSource("sub-1", "OldName", "https://old.example.com/sub", LastSuccessfulUpdateUtc: DateTimeOffset.UtcNow);
        var coord = new FakeCoordinator
        {
            Draft = PolicyDocument.CreateEmpty() with
            {
                Subscriptions = new[] { sub }
            }
        };

        var vm = new SubscriptionsViewModel(coord);
        await vm.ReloadAsync();

        await vm.UpdateSubscriptionAsync("sub-1", "NewName", "https://new.example.com/sub");

        Assert.Equal("NewName", vm.Subscriptions[0].Name);
        Assert.Equal("https://new.example.com/sub", vm.Subscriptions[0].Url);
    }

    [Fact]
    public async Task AddSubscriptionAsync_EmptyName_PassesEmptyNameToCoordinator_ForProfileTitleFallback()
    {
        var coord = new FakeCoordinator();
        string? capturedName = null;
        coord.OnAddUrl = req =>
        {
            capturedName = req.Name;
            string effectiveName = string.IsNullOrWhiteSpace(req.Name) ? "Server Profile-Title" : req.Name;
            var sub = new SubscriptionSource("sub-1", effectiveName, req.Url, false, DateTimeOffset.UtcNow, null);
            var nextDraft = coord.Draft with { Subscriptions = new[] { sub } };
            string json = JsonSerializer.Serialize(nextDraft);
            return new CoordinatorActionResultDto
            {
                Success = true,
                State = new PolicyStateEnvelopeDto { DraftPolicyJson = json, ActivePolicyJson = json }
            };
        };

        var vm = new SubscriptionsViewModel(coord);
        vm.SubscriptionUrlInput = "https://panel.example.com/sub/tok";
        vm.SubscriptionNameInput = "";

        await vm.AddSubscriptionAsync();

        Assert.Equal(string.Empty, capturedName);
        Assert.Equal("Server Profile-Title", vm.Subscriptions[0].Name);
        Assert.Contains("Server Profile-Title", vm.StatusMessage ?? string.Empty);
    }

    [Fact]
    public async Task TogglePinServerAsync_Unpinning_TransitionsDraftRules_ClearsDefaultProxy_And_AppliesReturnedEnvelope()
    {
        var sub = new SubscriptionSource("sub-1", "Provider", "https://a.example.com/sub/tok1", LastSuccessfulUpdateUtc: DateTimeOffset.UtcNow);
        var profile = new ProxyProfile("p1", "Server-1", ProfileProtocol.VLess, "1.1.1.1", 443, true, SubscriptionId: "sub-1", IsPinned: true);
        var explicitRule = new PolicyRule("r-explicit", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "a.example", new RouteDecision(RouteAction.Proxy, "p1"));
        var defaultRefRule = new PolicyRule("r-default", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "b.example", new RouteDecision(RouteAction.Proxy, null));
        var coord = new FakeCoordinator
        {
            Draft = PolicyDocument.CreateEmpty() with
            {
                Profiles = new[] { profile },
                Subscriptions = new[] { sub },
                Rules = new[] { explicitRule, defaultRefRule },
                DefaultProxyProfileId = "p1"
            },
            Conflicts = new List<PolicyConflict>
            {
                new("c-env", RuleScopeKind.Global, null, "c.example", "UnpinnedSubscriptionProfile", "Conflict from coordinator", new[] { "r-other" })
            }
        };

        var notifications = new List<string>();
        var vm = new SubscriptionsViewModel(coord);
        vm.NotificationRequested += msg => notifications.Add(msg);
        await vm.ReloadAsync();

        await vm.TogglePinServerAsync("p1");

        Assert.False(vm.Subscriptions[0].Servers[0].IsPinned);
        Assert.Null(coord.Draft.DefaultProxyProfileId);
        Assert.Equal(RouteAction.Block, coord.Draft.ProxyRules!.Single(r => r.RuleId == "r-explicit").Decision.Action);
        Assert.Null(coord.Draft.ProxyRules!.Single(r => r.RuleId == "r-explicit").Decision.ProfileId);
        Assert.Equal(RouteAction.Block, coord.Draft.ProxyRules!.Single(r => r.RuleId == "r-default").Decision.Action);
        Assert.Null(coord.Draft.ProxyRules!.Single(r => r.RuleId == "r-default").Decision.ProfileId);
        Assert.Equal(2, notifications.Count);
        Assert.All(notifications, n => Assert.Contains("Conflict (Block)", n, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task UpdateSubscriptionAsync_InvalidUrl_RejectsAndPreservesExistingUrl()
    {
        var sub = new SubscriptionSource("sub-1", "OldName", "https://old.example.com/sub", LastSuccessfulUpdateUtc: DateTimeOffset.UtcNow);
        var coord = new FakeCoordinator
        {
            Draft = PolicyDocument.CreateEmpty() with { Subscriptions = new[] { sub } }
        };

        var vm = new SubscriptionsViewModel(coord);
        await vm.ReloadAsync();

        bool badScheme = await vm.UpdateSubscriptionAsync("sub-1", "NewName", "ftp://invalid.example.com/sub");
        Assert.False(badScheme);
        Assert.Equal(0, coord.SaveDraftCalls);
        Assert.Equal("https://old.example.com/sub", vm.Subscriptions[0].Url);
        Assert.Contains("http://", vm.StatusMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        bool happUrl = await vm.UpdateSubscriptionAsync("sub-1", "NewName", "happ://crypt5/abcdef");
        Assert.False(happUrl);
        Assert.Equal(0, coord.SaveDraftCalls);
        Assert.Contains("happ://crypt5", vm.StatusMessage ?? string.Empty, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task RefreshSubscriptionAsync_ReturnsBoolReflectingOutcome()
    {
        var sub = new SubscriptionSource("sub-1", "Provider", "https://a.example.com/sub/tok1", LastSuccessfulUpdateUtc: DateTimeOffset.UtcNow);
        var coord = new FakeCoordinator
        {
            Draft = PolicyDocument.CreateEmpty() with { Subscriptions = new[] { sub } }
        };

        var vm = new SubscriptionsViewModel(coord);
        await vm.ReloadAsync();

        coord.OnAddUrl = _ => new CoordinatorActionResultDto { Success = false, ErrorMessage = "Network down" };
        bool failed = await vm.RefreshSubscriptionAsync(vm.Subscriptions[0]);
        Assert.False(failed);

        coord.OnAddUrl = _ => new CoordinatorActionResultDto { Success = true, State = coord.BuildEnvelope() };
        bool succeeded = await vm.RefreshSubscriptionAsync(vm.Subscriptions[0]);
        Assert.True(succeeded);
    }

    [Fact]
    public async Task SubscriptionsViewModel_Masks_Custom3xUiUrls_WithoutSubOrQuery_InUiErrors_And_LastError()
    {
        const string customUrl = "https://panel.example.com:2096/custom3xui/my-secret-token";
        var sub = new SubscriptionSource(
            "sub-1",
            "CustomPanel",
            customUrl,
            LastSuccessfulUpdateUtc: DateTimeOffset.UtcNow,
            LastError: $"GET {customUrl} timed out");
        var coord = new FakeCoordinator
        {
            Draft = PolicyDocument.CreateEmpty() with { Subscriptions = new[] { sub } }
        };

        var vm = new SubscriptionsViewModel(coord);
        await vm.ReloadAsync();

        // 1. ApplyState LastError must mask custom 3x-ui URL
        Assert.DoesNotContain("custom3xui", vm.Subscriptions[0].LastError ?? string.Empty);
        Assert.DoesNotContain("my-secret-token", vm.Subscriptions[0].LastError ?? string.Empty);
        Assert.Contains("https://panel.example.com:2096/***REDACTED***", vm.Subscriptions[0].LastError ?? string.Empty);

        // 2. AddSubscriptionAsync error must mask custom 3x-ui URL
        coord.OnAddUrl = _ => new CoordinatorActionResultDto
        {
            Success = false,
            ErrorMessage = $"Failed to fetch {customUrl}"
        };
        vm.SubscriptionUrlInput = customUrl;
        bool added = await vm.AddSubscriptionAsync();
        Assert.False(added);
        Assert.DoesNotContain("custom3xui", vm.StatusMessage ?? string.Empty);
        Assert.DoesNotContain("my-secret-token", vm.StatusMessage ?? string.Empty);
        Assert.Contains("https://panel.example.com:2096/***REDACTED***", vm.StatusMessage ?? string.Empty);

        // 3. RefreshSubscriptionAsync error must mask custom 3x-ui URL
        bool refreshed = await vm.RefreshSubscriptionAsync(vm.Subscriptions[0]);
        Assert.False(refreshed);
        Assert.DoesNotContain("custom3xui", vm.StatusMessage ?? string.Empty);
        Assert.DoesNotContain("my-secret-token", vm.StatusMessage ?? string.Empty);
        Assert.Contains("https://panel.example.com:2096/***REDACTED***", vm.StatusMessage ?? string.Empty);

        // 4. RefreshAllAsync error must mask custom 3x-ui URL
        coord.OnRefreshAll = () => new CoordinatorActionResultDto
        {
            Success = false,
            ErrorMessage = $"CustomPanel: Connection failed for {customUrl}"
        };
        await vm.RefreshAllAsync();
        Assert.DoesNotContain("custom3xui", vm.StatusMessage ?? string.Empty);
        Assert.DoesNotContain("my-secret-token", vm.StatusMessage ?? string.Empty);
        Assert.Contains("https://panel.example.com:2096/***REDACTED***", vm.StatusMessage ?? string.Empty);
    }
}
