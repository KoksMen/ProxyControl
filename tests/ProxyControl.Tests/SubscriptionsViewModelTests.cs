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
        public PolicyDocument Draft { get; set; } = new(
            SchemaVersion: 1,
            Revision: 1,
            DefaultPolicy: DefaultPolicyAction.Block,
            Profiles: Array.Empty<ProxyProfile>(),
            Rules: Array.Empty<TrafficRule>(),
            ActiveCore: CoreKind.SingBox,
            RuleApplicationMode: RuleApplicationMode.PendingRestart,
            Subscriptions: Array.Empty<SubscriptionSource>());

        public List<PolicyConflict> Conflicts { get; set; } = new();
        public Func<AddSubscriptionUrlRequestDto, CoordinatorActionResultDto>? OnAddUrl { get; set; }
        public Func<CoordinatorActionResultDto>? OnRefreshAll { get; set; }
        public int SaveDraftCalls { get; private set; }

        public bool IsRunning => false;
        public int LocalProxyPort { get; set; } = 8000;
        public bool RuleApplicationMode { get; set; }
        public event EventHandler<PolicyStateEnvelopeDto>? PolicyChanged;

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

        public Task<PolicyStateEnvelopeDto> SaveDraftAsync(PolicySaveRequestDto request, CancellationToken cancellationToken = default)
        {
            SaveDraftCalls++;
            Draft = JsonSerializer.Deserialize<PolicyDocument>(request.PolicyJson, new JsonSerializerOptions { PropertyNameCaseInsensitive = true }) ?? Draft;
            var env = BuildEnvelope();
            PolicyChanged?.Invoke(this, env);
            return Task.FromResult(env);
        }

        public Task<CoordinatorActionResultDto> AddAndFetchSubscriptionUrlAsync(AddSubscriptionUrlRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            if (OnAddUrl != null)
            {
                var res = OnAddUrl(request);
                if (res.Success && res.State != null && !string.IsNullOrWhiteSpace(res.State.DraftPolicyJson))
                {
                    Draft = JsonSerializer.Deserialize<PolicyDocument>(res.State.DraftPolicyJson, new JsonSerializerOptions { PropertyNameCaseInsensitive = true }) ?? Draft;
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
                    Draft = JsonSerializer.Deserialize<PolicyDocument>(res.State.DraftPolicyJson, new JsonSerializerOptions { PropertyNameCaseInsensitive = true }) ?? Draft;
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

        public Task<PolicyApplyResponseDto> ApplyAndRestartAsync(string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new PolicyApplyResponseDto { Success = true, State = BuildEnvelope() });

        public Task<CoordinatorActionResultDto> ImportSubscriptionAsync(ImportSubscriptionRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildEnvelope() });

        public Task<CoordinatorActionResultDto> SetBlockOverlayAsync(bool enabled, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildEnvelope() });

        public Task<CoordinatorActionResultDto> ResolveConflictAsync(string conflictId, string winnerRuleId, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildEnvelope() });

        public Task<CoordinatorActionResultDto> SwitchCoreAsync(CoreKind core, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildEnvelope() });

        public Task<CoreDiagnosticsDto> GetDiagnosticsAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(new CoreDiagnosticsDto());

        public Task<FirewallStatusDto> GetFirewallStatusAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(new FirewallStatusDto());

        public Task<CoordinatorActionResultDto> ApplyFirewallModeAsync(FirewallMode mode, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildEnvelope() });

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
        vm.SubscriptionUrlInput = "https://panel.example.com/sub/secret-token-123";
        vm.SubscriptionNameInput = "My 3x-ui";

        await vm.AddSubscriptionAsync();

        Assert.Single(vm.Subscriptions);
        Assert.Equal("My 3x-ui", vm.Subscriptions[0].Name);
        Assert.Equal(2, vm.Subscriptions[0].Servers.Count);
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
            Draft = new PolicyDocument(
                1, 1, DefaultPolicyAction.Block,
                new[] { existingProfile },
                Array.Empty<TrafficRule>(),
                CoreKind.SingBox,
                RuleApplicationMode.PendingRestart,
                new[] { existingSub })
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
            Draft = new PolicyDocument(
                1, 1, DefaultPolicyAction.Block,
                new[] { profile },
                Array.Empty<TrafficRule>(),
                CoreKind.SingBox,
                RuleApplicationMode.PendingRestart,
                new[] { sub }),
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
}
