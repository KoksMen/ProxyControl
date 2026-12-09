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

public sealed class RulesNextViewModelTests
{
    private static PolicyDocument CreateSampleDocument()
    {
        return new PolicyDocument(
            SchemaVersion: 1,
            Generation: 1,
            PolicyId: "pol-1",
            ProtectionMode: FirewallProtectionMode.Normal,
            GlobalTransportMode: TransportMode.ProxyOnly,
            GlobalDefaultRoute: new RouteDecision(RouteAction.Block),
            Profiles: new[]
            {
                new ProxyProfile("p1", "TestProxy", ProfileProtocol.Socks5, "127.0.0.1", 1080)
            },
            Subscriptions: Array.Empty<SubscriptionSource>(),
            Groups: new[]
            {
                new PolicyGroup("grp-root", "Browsers"),
                new PolicyGroup("grp-child", "Work Browsers", ParentGroupId: "grp-root")
            },
            Apps: new[]
            {
                new AppPolicyEntry("chrome.exe", "Chrome", new[] { "grp-child" }, new RouteDecision(RouteAction.Proxy, "p1", LanOnly: false), TransportMode.Mixed),
                new AppPolicyEntry("notepad.exe", "Notepad", Array.Empty<string>(), new RouteDecision(RouteAction.Block, LanOnly: true), TransportMode.ProxyOnly)
            },
            Rules: new[]
            {
                new PolicyRule("r1", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Direct)),
                new PolicyRule("r2", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Proxy, "p1"))
            },
            BlockOverlays: Array.Empty<BlockOverlayEntry>());
    }

    [Fact]
    public async Task LoadAsync_BuildsMultiLevelTree_AndConflicts_AndPendingRestart()
    {
        var doc = CreateSampleDocument();
        var coordinator = new FakeNetworkCoordinator(doc)
        {
            HasPendingRestart = true,
            PendingRestartReasons = new List<string> { "Direct/Proxy rule changed" }
        };

        var vm = new RulesNextViewModel(coordinator);
        await vm.LoadAsync();

        Assert.Single(vm.RootGroups);
        Assert.Equal("Browsers", vm.RootGroups[0].Name);
        Assert.Single(vm.RootGroups[0].Children);
        Assert.Equal("Work Browsers", vm.RootGroups[0].Children[0].Name);
        Assert.Single(vm.RootGroups[0].Children[0].Apps);
        Assert.Equal("chrome.exe", vm.RootGroups[0].Children[0].Apps[0].AppId);
        Assert.Single(vm.UnassignedApps);
        Assert.Equal("notepad.exe", vm.UnassignedApps[0].AppId);
        Assert.True(vm.UnassignedApps[0].IsLanOnly);
        Assert.Single(vm.Conflicts);
        Assert.True(vm.HasPendingRestart);
        Assert.Contains("Direct/Proxy", vm.PendingRestartSummary);
    }

    [Fact]
    public async Task AddGroup_AssignApp_ToggleLanOnly_ResolveConflict_AndApplyPending()
    {
        var doc = CreateSampleDocument();
        var coordinator = new FakeNetworkCoordinator(doc);
        var vm = new RulesNextViewModel(coordinator);
        await vm.LoadAsync();

        // Add subgroup under grp-root
        vm.SelectedParentGroupId = "grp-root";
        vm.NewGroupName = "Dev Browsers";
        await vm.AddGroupAsync();
        Assert.Equal(2, vm.RootGroups[0].Children.Count);

        // Assign notepad.exe to grp-root (single political parent)
        await vm.AssignAppToGroupAsync("notepad.exe", "grp-root");
        Assert.Empty(vm.UnassignedApps);
        Assert.Single(vm.RootGroups[0].Apps);

        // Toggle LAN-only on chrome.exe
        var chrome = vm.RootGroups[0].Children[0].Apps[0];
        Assert.False(chrome.IsLanOnly);
        await vm.ToggleAppLanOnlyAsync(chrome);
        Assert.True(vm.RootGroups[0].Children[0].Apps[0].IsLanOnly);

        // Resolve conflict
        var conflict = vm.Conflicts[0];
        conflict.ManualWinnerRuleId = "r2";
        await vm.ResolveConflictAsync(conflict);
        Assert.NotNull(coordinator.CurrentDocument.ManualConflictWinners);
        Assert.Equal("r2", coordinator.CurrentDocument.ManualConflictWinners![conflict.ConflictId]);

        // Apply pending restart
        Assert.True(vm.HasPendingRestart);
        await vm.ApplyPendingChangesAsync();
        Assert.False(vm.HasPendingRestart);
    }

    [Fact]
    public void RunSimulation_PopulatesSimulationResult()
    {
        var coordinator = new FakeNetworkCoordinator(CreateSampleDocument());
        var vm = new RulesNextViewModel(coordinator)
        {
            SimulatorAppId = "notepad.exe",
            SimulatorDestination = "1.1.1.1",
            SimulatorZone = "Internet",
            SimulatorViaLocalProxyEndpoint = true
        };

        vm.RunSimulation();

        Assert.NotNull(vm.SimulationResult);
        Assert.Equal("Block", vm.SimulationResult!.Action);
        Assert.Equal("LanOnlyBlocked", vm.SimulationResult.ReasonCode);
        Assert.True(vm.SimulationResult.IsLanOnly);
    }

    [Fact]
    public async Task LoadAsync_DeserializesStringEnumJsonFromPolicyStore()
    {
        var doc = CreateSampleDocument();
        var coordinator = new FakeNetworkCoordinator(doc)
        {
            UsePolicyStoreJsonOptions = true,
            HasPendingRestart = true,
            PendingRestartReasons = new List<string> { "Pending" }
        };

        var vm = new RulesNextViewModel(coordinator);
        await vm.LoadAsync();

        Assert.Single(vm.RootGroups);
        Assert.Single(vm.Conflicts);
        Assert.True(string.IsNullOrEmpty(vm.StatusMessage));
    }

    [Fact]
    public async Task LoadAsync_AndAsyncCommands_CatchExceptions_AndPopulateStatusMessage()
    {
        var doc = CreateSampleDocument();
        var coordinator = new FakeNetworkCoordinator(doc)
        {
            UsePolicyStoreJsonOptions = true,
            ThrowOnGetPolicyState = true
        };

        var vm = new RulesNextViewModel(coordinator);
        await vm.LoadAsync();

        Assert.Contains("Simulated state error", vm.StatusMessage);

        coordinator.ThrowOnGetPolicyState = false;
        await vm.LoadAsync();
        coordinator.ThrowOnApplyAndRestart = true;
        await vm.ApplyPendingChangesAsync();

        Assert.Contains("Simulated apply error", vm.StatusMessage);
    }

    [Fact]
    public async Task IsImmediateMode_PersistsRuleApplicationModeInDocument_AndApplyPendingInvokesRefreshCallback()
    {
        var doc = CreateSampleDocument();
        var coordinator = new FakeNetworkCoordinator(doc)
        {
            UsePolicyStoreJsonOptions = true,
            HasPendingRestart = true
        };
        int refreshCount = 0;
        var vm = new RulesNextViewModel(coordinator, () => refreshCount++);
        await vm.LoadAsync();

        vm.IsImmediateMode = true;
        await Task.Delay(50);

        Assert.Equal(RuleApplicationMode.ImmediateV350, coordinator.CurrentDocument.RuleApplicationMode);

        await vm.ApplyPendingChangesAsync();
        Assert.Equal(1, refreshCount);
    }

    [Fact]
    public async Task SwitchLanguage_RuToEnAndBack_UpdatesAllLocalizedStrings_WithoutMixedTexts()
    {
        var originalUiCulture = System.Globalization.CultureInfo.CurrentUICulture;
        var originalCulture = System.Globalization.CultureInfo.CurrentCulture;
        try
        {
            var doc = CreateSampleDocument();
            var coordinator = new FakeNetworkCoordinator(doc)
            {
                HasPendingRestart = true
            };

            System.Globalization.CultureInfo.CurrentUICulture = new System.Globalization.CultureInfo("ru-RU");
            System.Globalization.CultureInfo.CurrentCulture = new System.Globalization.CultureInfo("ru-RU");
            App.LoadLocalizationResources();

            using var vm = new RulesNextViewModel(coordinator);
            Assert.Contains("Введите AppId", vm.SimulationRouteText);

            await vm.LoadAsync();
            Assert.Equal("Есть отложенные изменения правил Direct/Proxy.", vm.PendingRestartSummary);

            vm.SimulatorAppId = "notepad.exe";
            vm.SimulatorDestination = "1.1.1.1";
            vm.RunSimulation();

            Assert.StartsWith("Маршрут:", vm.SimulationRouteText);
            Assert.Contains("Блокировать", vm.SimulationRouteText);
            Assert.StartsWith("Уровень приоритета:", vm.SimulationLevelText);
            Assert.StartsWith("Правило/группа:", vm.SimulationRuleText);
            Assert.Contains("локальной сетью", vm.SimulationExplanationText);

            await vm.ApplyPendingChangesAsync();
            Assert.Equal("Изменения правил применены.", vm.StatusMessage);

            // Switch to English dynamically
            System.Globalization.CultureInfo.CurrentUICulture = new System.Globalization.CultureInfo("en-US");
            System.Globalization.CultureInfo.CurrentCulture = new System.Globalization.CultureInfo("en-US");
            App.LoadLocalizationResources();

            Assert.StartsWith("Route:", vm.SimulationRouteText);
            Assert.Contains("Block", vm.SimulationRouteText);
            Assert.DoesNotContain("Маршрут", vm.SimulationRouteText);
            Assert.StartsWith("Priority level:", vm.SimulationLevelText);
            Assert.StartsWith("Rule/group:", vm.SimulationRuleText);
            Assert.Contains("LAN-only", vm.SimulationExplanationText);
            Assert.Equal("Policy rules applied.", vm.StatusMessage);

            coordinator.ThrowOnGetPolicyState = true;
            await vm.LoadAsync();
            Assert.StartsWith("Rules operation failed:", vm.StatusMessage);

            // Switch back to Russian dynamically
            System.Globalization.CultureInfo.CurrentUICulture = new System.Globalization.CultureInfo("ru-RU");
            System.Globalization.CultureInfo.CurrentCulture = new System.Globalization.CultureInfo("ru-RU");
            App.LoadLocalizationResources();

            Assert.StartsWith("Ошибка операции с правилами:", vm.StatusMessage);
            Assert.StartsWith("Маршрут:", vm.SimulationRouteText);

            // Real PolicyEvaluator ReasonCode ("LanOnlyInternetBlocked"), conflict localization, and ClassifyChanges PendingRestartReasons
            var realStyleCoord = new FakeNetworkCoordinator(doc)
            {
                HasPendingRestart = true,
                PendingRestartReasons = new List<string> { "ProtectionMode changed: Normal -> AllowOutgoing" },
                SimulatedReasonCodeOverride = "LanOnlyInternetBlocked"
            };
            using var vmReal = new RulesNextViewModel(realStyleCoord);
            await vmReal.LoadAsync();
            Assert.StartsWith("Изменён режим защиты фаервола:", vmReal.PendingRestartSummary);
            Assert.Equal("Конфликт правил одного уровня", vmReal.Conflicts[0].LocalizedCode);
            Assert.Contains("противоречащие маршруты", vmReal.Conflicts[0].LocalizedDescription);

            vmReal.SimulatorAppId = "notepad.exe";
            vmReal.SimulatorDestination = "1.1.1.1";
            vmReal.RunSimulation();
            Assert.Contains("локальной сетью", vmReal.SimulationExplanationText);

            System.Globalization.CultureInfo.CurrentUICulture = new System.Globalization.CultureInfo("en-US");
            System.Globalization.CultureInfo.CurrentCulture = new System.Globalization.CultureInfo("en-US");
            App.LoadLocalizationResources();

            Assert.StartsWith("Firewall protection mode changed:", vmReal.PendingRestartSummary);
            Assert.Equal("Conflicting rules on same level", vmReal.Conflicts[0].LocalizedCode);
            Assert.Contains("conflicting decisions", vmReal.Conflicts[0].LocalizedDescription);
            Assert.Contains("LAN-only", vmReal.SimulationExplanationText);
        }
        finally
        {
            System.Globalization.CultureInfo.CurrentUICulture = originalUiCulture;
            System.Globalization.CultureInfo.CurrentCulture = originalCulture;
            App.LoadLocalizationResources();
        }
    }

    private sealed class FakeNetworkCoordinator : INetworkCoordinator
    {
        public PolicyDocument CurrentDocument { get; private set; }
        public bool HasPendingRestart { get; set; }
        public List<string> PendingRestartReasons { get; set; } = new();
        public bool UsePolicyStoreJsonOptions { get; set; }
        public bool ThrowOnGetPolicyState { get; set; }
        public bool ThrowOnApplyAndRestart { get; set; }
        public string SimulatedReasonCodeOverride { get; set; } = "LanOnlyBlocked";

        public FakeNetworkCoordinator(PolicyDocument doc) => CurrentDocument = doc;

        public event Action? PolicyChanged { add { } remove { } }
        public int LocalProxyPort { get; set; } = 8000;
        public int LocalDnsPort => 5353;
        public RuleApplicationMode RuleApplicationMode { get; set; } = RuleApplicationMode.PendingRestart;
        public bool HasActivePolicy => true;
        public FirewallMode ActiveProtectionMode => FirewallMode.Normal;
        public string? GetActiveCoreAuthPassword() => null;

        private JsonSerializerOptions SerializerOptions => UsePolicyStoreJsonOptions
            ? ProxyControl.Network.Service.PolicyStore.JsonOptions
            : new JsonSerializerOptions
            {
                PropertyNameCaseInsensitive = true,
                Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() }
            };

        private PolicyStateEnvelopeDto BuildState() => new()
        {
            ActivePolicyJson = JsonSerializer.Serialize(CurrentDocument, SerializerOptions),
            DraftPolicyJson = JsonSerializer.Serialize(CurrentDocument, SerializerOptions),
            HasPendingRestart = HasPendingRestart,
            PendingRestartReasons = new List<string>(PendingRestartReasons),
            ConflictCount = new ProxyControl.Policy.PolicyEvaluator(CurrentDocument).Validate().Conflicts.Count,
            RuleApplicationMode = RuleApplicationMode
        };

        public Task<PolicyStateEnvelopeDto> InitializeAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(BuildState());

        public Task<PolicyStateEnvelopeDto> GetPolicyStateAsync(CancellationToken cancellationToken = default)
        {
            if (ThrowOnGetPolicyState) throw new InvalidOperationException("Simulated state error");
            return Task.FromResult(BuildState());
        }

        public Task<PolicyStateEnvelopeDto> SaveDraftAsync(PolicySaveRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            CurrentDocument = JsonSerializer.Deserialize<PolicyDocument>(request.PolicyJson, SerializerOptions)!;
            HasPendingRestart = true;
            PendingRestartReasons = new List<string> { "Draft updated" };
            return Task.FromResult(BuildState());
        }

        public Task<PolicyApplyResponseDto> ApplyAndRestartAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            if (ThrowOnApplyAndRestart) throw new InvalidOperationException("Simulated apply error");
            HasPendingRestart = false;
            PendingRestartReasons.Clear();
            return Task.FromResult(new PolicyApplyResponseDto { Success = true, State = BuildState() });
        }

        public Task<PolicyApplyResponseDto> ApplyFirewallOnlyAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            HasPendingRestart = false;
            PendingRestartReasons.Clear();
            return Task.FromResult(new PolicyApplyResponseDto { Success = true, State = BuildState() });
        }

        public CoordinatorSimulationResultDto EvaluateConnection(PolicySimulateRequestDto request)
        {
            return new CoordinatorSimulationResultDto
            {
                Action = "Block",
                ReasonCode = SimulatedReasonCodeOverride,
                Explanation = "App is marked LAN-only and cannot access Internet.",
                IsLanOnly = true,
                WinningLevel = 1
            };
        }

        public string EvaluateDomainAction(string domain) => "Block";
        public Task<CoordinatorActionResultDto> ImportShareUriAsync(ImportUriRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<CoordinatorActionResultDto> ImportSubscriptionAsync(ImportSubscriptionRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<CoordinatorActionResultDto> AddAndFetchSubscriptionUrlAsync(AddSubscriptionUrlRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<CoordinatorActionResultDto> RefreshAllSubscriptionsAsync(string? correlationId = null, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<PolicyStateEnvelopeDto> StopProtectionAsync(ProtectionStopRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<NetworkServiceStatusDto> GetStatusAsync(string? correlationId = null, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<IReadOnlyList<BlockedConnectionEventDto>> GetBlockedEventsAsync(CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task RecordBlockedEventAsync(BlockedConnectionEventDto blockedEvent, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public int? GetActiveCoreSocksPort() => null;
        public Task<HostsStatusDto?> GetHostsStatusAsync(CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<HostsStatusDto?> ApproveHostsBaselineAsync(CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<HostsStatusDto?> SetHostsPolicyAsync(SetHostsPolicyRequestDto request, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<HostsStatusDto?> RestoreHostsBaselineAsync(CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<HostsStatusDto?> TemporaryUnlockHostsAsync(CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<HostsStatusDto?> RelockHostsAsync(CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public void Dispose() { }
    }
}
