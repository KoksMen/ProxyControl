using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Xml.Linq;
using ProxyControl.Contracts;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Policy;
using ProxyControl.Services;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

[CollectionDefinition("UiLocalization", DisableParallelization = true)]
public sealed class UiLocalizationCollectionDefinition
{
}

[Collection("UiLocalization")]
public sealed class Ticket16eFirewallUiAndSchemaTests
{
    [Fact]
    public void BuildPolicyDocumentFromUi_And_Normalize_DoNotEmitLegacyMixedRules_WhilePreservingLegacyMigration()
    {
        var sync = new UiPolicySynchronizer();
        var baseDoc = PolicyDocument.CreateEmpty() with
        {
            FirewallRules = new[]
            {
                new PolicyRule(
                    RuleId: EssentialRuleConventions.ProxyControlRuleId,
                    ScopeKind: RuleScopeKind.App,
                    ScopeId: @"D:\ProxyControl\ProxyControl.exe",
                    MatchKind: DestinationMatchKind.Any,
                    DestinationPattern: "*",
                    Decision: new RouteDecision(RouteAction.Direct),
                    Origin: PolicyRuleOrigin.Firewall)
            }
        };

        var config = new AppConfig
        {
            CurrentMode = RuleMode.BlackList,
            BlackListRules = new List<TrafficRule>
            {
                new TrafficRule
                {
                    Id = "r-1",
                    IsEnabled = true,
                    Action = RuleAction.Proxy,
                    ProxyId = "p1",
                    TargetApps = new List<string> { "chrome.exe" },
                    TargetHosts = new List<string> { "google.com" }
                }
            },
            FirewallRules = new List<SavedFirewallRule>
            {
                new SavedFirewallRule
                {
                    RuleId = "fw-chrome",
                    ScopeKind = "App",
                    ScopeId = @"C:\Program Files\Google\Chrome\Application\chrome.exe",
                    MatchKind = "Any",
                    DestinationPattern = "*",
                    Action = "Direct",
                    Direction = "Outbound",
                    IsEnabled = true
                }
            }
        };

        var proxies = new List<ProxyItem>
        {
            new ProxyItem
            {
                Id = "p1",
                Name = "Main",
                Type = ProxyType.Socks5,
                IpAddress = "127.0.0.1",
                Port = 1080,
                IsEnabled = true
            }
        };

        var input = new UiPolicySyncInput(
            SelectedFirewallMode: FirewallMode.Normal,
            RoutingMode: ProxyRoutingMode.SystemProxy,
            LocalProxyPort: 8000,
            UseImmediateRuleReapplyV350: false,
            ActiveCoreEngine: CoreEngineKind.SingBox,
            LocalDnsPort: 53,
            SelectedBlackListProfileId: "p1");

        PolicyDocument built = sync.BuildPolicyDocumentFromUi(baseDoc, config, proxies, input);

        Assert.Equal(2, built.FirewallRules!.Count);
        Assert.Single(built.ProxyRules!);
        Assert.Empty(built.Rules);

        // Legacy file migration still splits Rules -> FirewallRules & ProxyRules and clears legacy Rules
        string legacyJson = """
            {
              "SchemaVersion": 1,
              "Generation": 2,
              "PolicyId": "p-legacy-16e",
              "ProtectionMode": "Normal",
              "GlobalTransportMode": "ProxyOnly",
              "Profiles": [],
              "Groups": [],
              "Apps": [],
              "Rules": [
                {
                  "RuleId": "monitor-1",
                  "ScopeKind": "App",
                  "ScopeId": "curl.exe",
                  "MatchKind": "ExactDomain",
                  "DestinationPattern": "example.com",
                  "Decision": { "Action": "Proxy", "ProfileId": "p1", "LanOnly": false },
                  "IsEnabled": true,
                  "Direction": "Outbound",
                  "Origin": "Firewall"
                },
                {
                  "RuleId": "ui-BlackList-1",
                  "ScopeKind": "Global",
                  "ScopeId": null,
                  "MatchKind": "ExactDomain",
                  "DestinationPattern": "google.com",
                  "Decision": { "Action": "Proxy", "ProfileId": "p1", "LanOnly": false },
                  "IsEnabled": true,
                  "Direction": "Both",
                  "Origin": "Proxy"
                }
              ],
              "BlockOverlays": []
            }
            """;

        PolicyDocument migrated = UiPolicySynchronizer.DeserializePolicyDocument(legacyJson);
        Assert.Single(migrated.FirewallRules!);
        Assert.Single(migrated.ProxyRules!);
        Assert.Empty(migrated.Rules);
    }

    private sealed class CapturingCoord16e : INetworkCoordinator
    {
        public PolicyDocument CurrentDoc { get; set; } = PolicyDocument.CreateEmpty();
        public int ApplyFirewallOnlyCalls { get; private set; }
        public int ApplyAndRestartCalls { get; private set; }

        public event Action? PolicyChanged;
        public int LocalProxyPort { get; set; } = 8000;
        public int LocalDnsPort => 53;
        public RuleApplicationMode RuleApplicationMode { get => CurrentDoc.RuleApplicationMode; set => CurrentDoc = CurrentDoc with { RuleApplicationMode = value }; }
        public FirewallMode ActiveProtectionMode => FirewallMode.Normal;
        public bool HasActivePolicy => true;

        public Task<PolicyStateEnvelopeDto> InitializeAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(BuildEnvelope());

        public Task<PolicyStateEnvelopeDto> GetPolicyStateAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(BuildEnvelope());

        public bool FailSaveDraft { get; set; }

        public Task<PolicyStateEnvelopeDto> SaveDraftAsync(PolicySaveRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            if (FailSaveDraft)
            {
                throw new InvalidOperationException("Simulated SaveDraft failure");
            }
            PolicyDocument? parsed = JsonSerializer.Deserialize<PolicyDocument>(request.PolicyJson, UiPolicySynchronizer.CoordinatorJsonOptions);
            CurrentDoc = PolicyDocumentSchemaMigrator.Normalize(parsed ?? PolicyDocument.CreateEmpty());
            PolicyChanged?.Invoke();
            return Task.FromResult(BuildEnvelope());
        }

        public Task<PolicyApplyResponseDto> ApplyAndRestartAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            ApplyAndRestartCalls++;
            return Task.FromResult(new PolicyApplyResponseDto { Success = true, State = BuildEnvelope() });
        }

        public Task<PolicyApplyResponseDto> ApplyFirewallOnlyAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            ApplyFirewallOnlyCalls++;
            return Task.FromResult(new PolicyApplyResponseDto { Success = true, State = BuildEnvelope() });
        }

        public Task<PolicyStateEnvelopeDto> StopProtectionAsync(ProtectionStopRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) =>
            Task.FromResult(BuildEnvelope());

        public CoordinatorSimulationResultDto EvaluateConnection(PolicySimulateRequestDto request) => new() { Action = "Direct" };
        public string EvaluateDomainAction(string domain) => "Direct";
        public Task<CoordinatorActionResultDto> ImportShareUriAsync(ImportUriRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) =>
            Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildEnvelope() });
        public Task<CoordinatorActionResultDto> ImportSubscriptionAsync(ImportSubscriptionRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) =>
            Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildEnvelope() });
        public Task<CoordinatorActionResultDto> AddAndFetchSubscriptionUrlAsync(AddSubscriptionUrlRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) =>
            Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildEnvelope() });
        public Task<CoordinatorActionResultDto> RefreshAllSubscriptionsAsync(string? correlationId = null, CancellationToken cancellationToken = default) =>
            Task.FromResult(new CoordinatorActionResultDto { Success = true, State = BuildEnvelope() });
        public Task<NetworkServiceStatusDto> GetStatusAsync(string? correlationId = null, CancellationToken cancellationToken = default) =>
            Task.FromResult(new NetworkServiceStatusDto());
        public Task<IReadOnlyList<BlockedConnectionEventDto>> GetBlockedEventsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<BlockedConnectionEventDto>>(Array.Empty<BlockedConnectionEventDto>());
        public Task<IReadOnlyList<CoreConnectionLogDto>> GetRecentCoreConnectionLogsAsync(long afterSequence = 0, DateTimeOffset? sinceUtc = null, CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyList<CoreConnectionLogDto>>(Array.Empty<CoreConnectionLogDto>());
        public Task RecordBlockedEventAsync(BlockedConnectionEventDto blockedEvent, CancellationToken cancellationToken = default) =>
            Task.CompletedTask;
        public Task<HostsStatusDto?> GetHostsStatusAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> ApproveHostsBaselineAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> SetHostsPolicyAsync(SetHostsPolicyRequestDto request, CancellationToken cancellationToken = default) =>
            Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RestoreHostsBaselineAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> TemporaryUnlockHostsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RelockHostsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<HostsStatusDto?>(null);
        public int? GetActiveCoreSocksPort() => null;
        public string? GetActiveCoreAuthPassword() => null;
        public void Dispose() { }

        private PolicyStateEnvelopeDto BuildEnvelope() => new()
        {
            ActivePolicyJson = JsonSerializer.Serialize(CurrentDoc, UiPolicySynchronizer.CoordinatorJsonOptions),
            DraftPolicyJson = JsonSerializer.Serialize(CurrentDoc, UiPolicySynchronizer.CoordinatorJsonOptions),
            ActiveGeneration = CurrentDoc.Generation,
            RuleApplicationMode = CurrentDoc.RuleApplicationMode
        };
    }

    [Fact]
    public async Task ImportProxyToFirewall_ShowsCountsInConfirmation_CopiesAllowingRulesIncludingGlobal_SkipsBlockAndDuplicates()
    {
        var coord = new CapturingCoord16e
        {
            CurrentDoc = PolicyDocument.CreateEmpty() with
            {
                FirewallRules = new[]
                {
                    new PolicyRule("fw-existing", RuleScopeKind.App, @"C:\Apps\edge.exe", DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
                },
                ProxyRules = new[]
                {
                    new PolicyRule("ui-BlackList-1", RuleScopeKind.App, @"C:\Apps\chrome.exe", DestinationMatchKind.ExactDomain, "google.com", new RouteDecision(RouteAction.Proxy, "p1"), IsEnabled: true, Direction: TrafficDirection.Outbound, Origin: PolicyRuleOrigin.Proxy),
                    new PolicyRule("ui-BlackList-2", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "github.com", new RouteDecision(RouteAction.Direct), IsEnabled: true, Direction: TrafficDirection.Both, Origin: PolicyRuleOrigin.Proxy),
                    new PolicyRule("ui-BlackList-3", RuleScopeKind.App, @"C:\Apps\chrome.exe", DestinationMatchKind.ExactDomain, "ads.test", new RouteDecision(RouteAction.Block), IsEnabled: true, Origin: PolicyRuleOrigin.Proxy),
                    new PolicyRule("ui-BlackList-4", RuleScopeKind.App, @"C:\Apps\edge.exe", DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Proxy, "p1"), IsEnabled: true, Origin: PolicyRuleOrigin.Proxy),
                    new PolicyRule("ui-BlackList-5", RuleScopeKind.App, @"C:\Apps\disabled.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), IsEnabled: false, Origin: PolicyRuleOrigin.Proxy)
                }
            }
        };

        bool confirmReturn = false;
        string? capturedConfirmTitle = null;
        string? capturedConfirmMessage = null;

        var applier = new CoordinatorFirewallMonitorRuleApplier(coord);
        var vm = new FirewallMonitorViewModel(
            applier,
            confirmActionCallback: (title, msg) =>
            {
                capturedConfirmTitle = title;
                capturedConfirmMessage = msg;
                return Task.FromResult(confirmReturn);
            });

        // 1. Cancel confirmation -> nothing added, counts shown
        await vm.ExecuteImportProxyToFirewallAsync();
        Assert.NotNull(capturedConfirmTitle);
        Assert.NotNull(capturedConfirmMessage);
        Assert.Contains("2", capturedConfirmMessage);
        Assert.Contains("1", capturedConfirmMessage);
        Assert.Single(coord.CurrentDoc.FirewallRules!);
        Assert.Equal(5, coord.CurrentDoc.ProxyRules!.Count);
        Assert.Equal(0, coord.ApplyFirewallOnlyCalls);

        // 2. Confirm -> 2 rules added as FireWall Allow, Block & duplicate skipped, ProxyRules unchanged
        confirmReturn = true;
        await vm.ExecuteImportProxyToFirewallAsync();

        Assert.Equal(1, coord.ApplyFirewallOnlyCalls);
        Assert.Equal(0, coord.ApplyAndRestartCalls);
        Assert.Equal(3, coord.CurrentDoc.FirewallRules!.Count);
        Assert.Equal(5, coord.CurrentDoc.ProxyRules!.Count);

        Assert.Contains(coord.CurrentDoc.FirewallRules, r =>
            r.ScopeKind == RuleScopeKind.App
            && string.Equals(r.ScopeId, @"C:\Apps\chrome.exe", StringComparison.OrdinalIgnoreCase)
            && r.DestinationPattern == "google.com"
            && r.Decision.Action == RouteAction.Direct
            && r.Decision.ProfileId == null
            && !r.Decision.LanOnly
            && r.Direction == TrafficDirection.Outbound
            && r.Origin == PolicyRuleOrigin.Firewall);

        Assert.Contains(coord.CurrentDoc.FirewallRules, r =>
            r.ScopeKind == RuleScopeKind.Global
            && r.ScopeId == null
            && r.DestinationPattern == "github.com"
            && r.Decision.Action == RouteAction.Direct
            && r.Origin == PolicyRuleOrigin.Firewall);

        Assert.DoesNotContain(coord.CurrentDoc.FirewallRules, r => r.DestinationPattern == "ads.test");
        Assert.DoesNotContain(coord.CurrentDoc.FirewallRules, r => string.Equals(r.ScopeId, @"C:\Apps\disabled.exe", StringComparison.OrdinalIgnoreCase));

        // 3. Re-running import when 0 rules remain does NOT pop confirmation dialog (informational status only; all 3 allowing rules are now duplicates)
        capturedConfirmTitle = null;
        capturedConfirmMessage = null;
        await vm.ExecuteImportProxyToFirewallAsync();
        Assert.Null(capturedConfirmTitle);
        Assert.Contains("3", vm.LastActionStatus);

        // 4. Relative exe filename ("chrome.exe") resolves consistently against rooted Firewall rule ("C:\\Apps\\chrome.exe") or itself without Path.GetFullPath CWD corruption
        var coord2 = new CapturingCoord16e
        {
            CurrentDoc = PolicyDocument.CreateEmpty() with
            {
                FirewallRules = new[]
                {
                    new PolicyRule("fw-rel", RuleScopeKind.App, "customapp.exe", DestinationMatchKind.ExactDomain, "example.org", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
                },
                ProxyRules = new[]
                {
                    new PolicyRule("ui-dup-rel", RuleScopeKind.App, "customapp.exe", DestinationMatchKind.ExactDomain, "https://example.org/", new RouteDecision(RouteAction.Proxy, "p1"), IsEnabled: true, Origin: PolicyRuleOrigin.Proxy),
                    new PolicyRule("ui-empty-scope", RuleScopeKind.App, "  ", DestinationMatchKind.ExactDomain, "ignored.test", new RouteDecision(RouteAction.Direct), IsEnabled: true, Origin: PolicyRuleOrigin.Proxy)
                }
            }
        };
        var plan2 = await new CoordinatorFirewallMonitorRuleApplier(coord2).PreviewProxyToFirewallImportAsync();
        Assert.Empty(plan2.RulesToAdd);
        Assert.Equal(1, plan2.SkippedDuplicatesCount);
        Assert.Equal(1, plan2.SkippedBlockedOrUnsupportedCount);
    }

    [Fact]
    public async Task MonitorOneClickActions_OpenEditablePresetModal_InsteadOfInstantHybridRule_AndConfirmCreatesIndependentRules()
    {
        var p1 = new ProxyProfile("p1", "Primary", ProfileProtocol.Socks5, "127.0.0.1", 1080, IsEnabled: true);
        var p2 = new ProxyProfile("p2", "Secondary", ProfileProtocol.Socks5, "127.0.0.1", 1081, IsEnabled: true);
        var coord = new CapturingCoord16e
        {
            CurrentDoc = PolicyDocument.CreateEmpty() with
            {
                Profiles = new[] { p1, p2 },
                DefaultProxyProfileId = "p1"
            }
        };

        var applier = new CoordinatorFirewallMonitorRuleApplier(coord);
        var vm = new FirewallMonitorViewModel(applier);
        var evt = new FirewallMonitorEvent
        {
            ProcessName = "chrome.exe",
            ProcessPath = @"C:\Apps\chrome.exe",
            Destination = "google.com",
            Port = 443,
            Transport = MonitorTransport.Wfp,
            Direction = TrafficDirection.Outbound,
            Decision = MonitorDecision.BlockedDefaultDeny
        };

        // 1. Clicking Proxy action opens modal and does NOT create rules yet
        vm.AllowDomainProxyCommand.Execute(evt);
        await Task.Delay(50);

        Assert.True(vm.IsPresetModalVisible);
        Assert.Equal(@"C:\Apps\chrome.exe", vm.PresetProcessName);
        Assert.Equal("google.com", vm.PresetDestination);
        Assert.True(vm.PresetCreateFirewallRule);
        Assert.Equal("Allow", vm.PresetFirewallAction);
        Assert.True(vm.PresetCreateProxyRule);
        Assert.Equal("Proxy", vm.PresetProxyAction);
        Assert.Equal("p1", vm.PresetSelectedProxyProfileId);
        Assert.Empty(coord.CurrentDoc.FirewallRules!);
        Assert.Empty(coord.CurrentDoc.ProxyRules!);

        // 2. Edit preset (switch profile to p2, keep both checkpoints checked) and confirm
        vm.PresetSelectedProxyProfileId = "p2";
        await vm.ConfirmPresetModalAsync();

        Assert.False(vm.IsPresetModalVisible);
        PolicyRule fwRule = Assert.Single(coord.CurrentDoc.FirewallRules!);
        PolicyRule proxyRule = Assert.Single(coord.CurrentDoc.ProxyRules!);

        Assert.Equal(PolicyRuleOrigin.Firewall, fwRule.Origin);
        Assert.Equal(RouteAction.Direct, fwRule.Decision.Action);
        Assert.Null(fwRule.Decision.ProfileId);
        Assert.Equal("google.com", fwRule.DestinationPattern);

        Assert.Equal(PolicyRuleOrigin.Proxy, proxyRule.Origin);
        Assert.Equal(RouteAction.Proxy, proxyRule.Decision.Action);
        Assert.Equal("p2", proxyRule.Decision.ProfileId);
        Assert.Equal("google.com", proxyRule.DestinationPattern);

        // 3. Rules are independent: deleting KPP 1 rule leaves KPP 2 rule intact
        await applier.DeleteRuleAsync(fwRule.RuleId);
        Assert.Empty(coord.CurrentDoc.FirewallRules!);
        Assert.Single(coord.CurrentDoc.ProxyRules!);

        // 4. Switching PresetFirewallAction to Block on an Allow preset automatically unchecks KPP 2
        vm.PresetFirewallAction = "Block";
        Assert.False(vm.PresetCreateProxyRule);

        // 5. Clicking Block action defaults to KPP 1 only (KPP 2 unchecked)
        vm.BlockForeverCommand.Execute(evt);
        await Task.Delay(50);

        Assert.True(vm.IsPresetModalVisible);
        Assert.True(vm.PresetCreateFirewallRule);
        Assert.Equal("Block", vm.PresetFirewallAction);
        Assert.False(vm.PresetCreateProxyRule);

        await vm.ConfirmPresetModalAsync();
        PolicyRule blockFwRule = Assert.Single(coord.CurrentDoc.FirewallRules!);
        Assert.Equal(RouteAction.Block, blockFwRule.Decision.Action);
        Assert.Single(coord.CurrentDoc.ProxyRules!); // KPP 2 untouched
    }

    [Fact]
    public void XamlToolbarsAndActionBars_UseWrapPanelWithoutClippingDockPanels_AndImportButtonIsPresent()
    {
        string repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        string fwViewPath = Path.Combine(repoRoot, "ProxyControl", "Views", "FirewallMonitorView.xaml");
        string rulesNextPath = Path.Combine(repoRoot, "ProxyControl", "Views", "RulesNextView.xaml");
        string mainWindowPath = Path.Combine(repoRoot, "ProxyControl", "MainWindow.xaml");

        string fwXaml = File.ReadAllText(fwViewPath);
        string rulesNextXaml = File.ReadAllText(rulesNextPath);
        string mainXaml = File.ReadAllText(mainWindowPath);

        Assert.Contains("ImportProxyToFirewallCommand", fwXaml, StringComparison.Ordinal);
        Assert.Contains("Fw_ImportProxyButton", fwXaml, StringComparison.Ordinal);
        Assert.DoesNotContain("LastChildFill=\"False\"", fwXaml, StringComparison.Ordinal);

        XDocument fwDoc = XDocument.Parse(fwXaml);
        XNamespace xamlNs = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
        Assert.Contains(fwDoc.Descendants(xamlNs + "WrapPanel"), el =>
            el.Descendants(xamlNs + "Button").Any(b => (b.Attribute("Command")?.Value ?? string.Empty).Contains("ImportProxyToFirewallCommand", StringComparison.Ordinal)));

        XDocument rulesNextDoc = XDocument.Parse(rulesNextXaml);
        Assert.Contains(rulesNextDoc.Descendants(xamlNs + "WrapPanel"), el =>
            el.Descendants(xamlNs + "Button").Any(b => (b.Attribute("Command")?.Value ?? string.Empty).Contains("ResolveConflictCommand", StringComparison.Ordinal)));
        Assert.Contains(rulesNextDoc.Descendants(xamlNs + "ListBox"), lb =>
            string.Equals((string?)lb.Attribute("ScrollViewer.HorizontalScrollBarVisibility"), "Disabled", StringComparison.OrdinalIgnoreCase));

        XDocument mainDoc = XDocument.Parse(mainXaml);
        var presetOverlay = mainDoc.Descendants(xamlNs + "Grid").FirstOrDefault(g => g.Attributes().Any(a => a.Name.LocalName == "Name" && a.Value == "MonitorPresetModalOverlay"));
        var confirmOverlay = mainDoc.Descendants(xamlNs + "Grid").FirstOrDefault(g => g.Attributes().Any(a => a.Name.LocalName == "Name" && a.Value == "ConfirmModalOverlay"));
        Assert.NotNull(presetOverlay);
        Assert.NotNull(confirmOverlay);
        int presetZ = int.Parse(presetOverlay!.Attributes().First(a => a.Name.LocalName.EndsWith("ZIndex", StringComparison.Ordinal)).Value);
        int confirmZ = int.Parse(confirmOverlay!.Attributes().First(a => a.Name.LocalName.EndsWith("ZIndex", StringComparison.Ordinal)).Value);
        Assert.True(confirmZ > presetZ, $"ConfirmModalOverlay ZIndex ({confirmZ}) must be above MonitorPresetModalOverlay ({presetZ}).");

        Assert.Contains(mainDoc.Descendants(xamlNs + "WrapPanel"), el =>
            el.Descendants(xamlNs + "Button").Any(b => (b.Attribute("Command")?.Value ?? string.Empty).Contains("OpenRuleModalCommand", StringComparison.Ordinal)));
        Assert.Contains(mainDoc.Descendants(xamlNs + "WrapPanel"), el =>
            el.Descendants(xamlNs + "Button").Any(b => (b.Attribute("Command")?.Value ?? string.Empty).Contains("SavePresetCommand", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task MainViewModel_MonitorPresetModal_CreatesIndependentRulesAndRoutesThroughTwoCheckpoints()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-16e-mvm-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var p1 = new ProxyProfile("p1", "MainProxy", ProfileProtocol.Socks5, "127.0.0.1", 1080, IsEnabled: true);
            var coord = new CapturingCoord16e
            {
                CurrentDoc = PolicyDocument.CreateEmpty() with
                {
                    ProtectionMode = FirewallProtectionMode.Normal,
                    ListMode = PolicyListMode.WhiteList,
                    Profiles = new[] { p1 },
                    DefaultProxyProfileId = "p1"
                }
            };
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps16e(), skipStartupSideEffects: true);
            try
            {
                var evt = new FirewallMonitorEvent
                {
                    ProcessName = "chrome.exe",
                    ProcessPath = @"C:\Apps\chrome.exe",
                    Destination = "google.com",
                    Port = 443,
                    Transport = MonitorTransport.Wfp,
                    Direction = TrafficDirection.Outbound,
                    Decision = MonitorDecision.BlockedDefaultDeny
                };

                await vm.FirewallMonitorVm.OpenPresetModalAsync(evt, OneClickRuleActionKind.AllowDomainProxy);
                Assert.True(vm.FirewallMonitorVm.IsPresetModalVisible);
                Assert.True(vm.FirewallMonitorVm.PresetCreateFirewallRule);
                Assert.True(vm.FirewallMonitorVm.PresetCreateProxyRule);
                Assert.Equal("p1", vm.FirewallMonitorVm.PresetSelectedProxyProfileId);

                // Verify atomic failure handling: failed SaveDraftAsync must NOT leak an orphaned rule into RulesList or settings
                coord.FailSaveDraft = true;
                await vm.FirewallMonitorVm.ConfirmPresetModalAsync();
                Assert.True(vm.FirewallMonitorVm.IsPresetModalVisible);
                Assert.Empty(vm.RulesList);

                // Retry with coordinator succeeding -> saves both checkpoints + commits RulesList atomically
                coord.FailSaveDraft = false;
                await vm.FirewallMonitorVm.ConfirmPresetModalAsync();

                Assert.Single(coord.CurrentDoc.FirewallRules!);
                Assert.Single(coord.CurrentDoc.ProxyRules!);
                Assert.Single(vm.RulesList);
                Assert.Single(settingsSvc.Load().Config.FirewallRules);

                var eval = new PolicyEvaluator(coord.CurrentDoc);
                var chromeGoogle = eval.Evaluate(new ConnectionQuery(@"C:\Apps\chrome.exe", "google.com", NetworkZone.Internet));
                Assert.Equal(RouteAction.Proxy, chromeGoogle.Action);
                Assert.Equal("p1", chromeGoogle.ProfileId);

                var edgeGoogle = eval.Evaluate(new ConnectionQuery(@"C:\Apps\edge.exe", "google.com", NetworkZone.Internet));
                Assert.Equal(RouteAction.Block, edgeGoogle.Action);
                Assert.NotNull(edgeGoogle.Checkpoint1);
                Assert.False(edgeGoogle.Checkpoint1!.IsAllowed);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void WpfLiveLayout_FirewallMonitorView_And_RulesNextView_RenderWithoutClipping_WithRussianLocale()
    {
        Exception? captured = null;
        var thread = new Thread(() =>
        {
            try
            {
                // Ensure pack://application URI scheme is registered for DarkTheme.xaml
                _ = new ResourceDictionary();
                if (Application.ResourceAssembly == null)
                {
                    Application.ResourceAssembly = typeof(ProxyControl.App).Assembly;
                }

                string repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
                var resDict = new ResourceDictionary();
                string darkThemePath = Path.Combine(repoRoot, "ProxyControl", "Themes", "DarkTheme.xaml");
                using (var fs = File.OpenRead(darkThemePath))
                {
                    var loadedTheme = (ResourceDictionary)System.Windows.Markup.XamlReader.Load(fs);
                    resDict.MergedDictionaries.Add(loadedTheme);
                }

                XDocument ruResx = XDocument.Load(Path.Combine(repoRoot, "ProxyControl", "Resources", "Strings.ru.resx"));
                foreach (XElement data in ruResx.Root!.Elements("data"))
                {
                    string? key = (string?)data.Attribute("name");
                    string? val = data.Element("value")?.Value;
                    if (!string.IsNullOrEmpty(key) && val is not null)
                    {
                        resDict[key] = val;
                    }
                }

                var coord = new CapturingCoord16e();
                var applier = new CoordinatorFirewallMonitorRuleApplier(coord);
                using var fwVm = new FirewallMonitorViewModel(applier);
                fwVm.FilteredEvents.Add(new FirewallMonitorEvent
                {
                    ProcessName = "chrome.exe",
                    ProcessPath = @"C:\Apps\chrome.exe",
                    Destination = "example.com",
                    Port = 443,
                    Transport = MonitorTransport.Wfp,
                    Direction = TrafficDirection.Outbound,
                    Decision = MonitorDecision.BlockedDefaultDeny
                });
                fwVm.ActiveRules.Add(new ActiveRuleItem
                {
                    RuleId = "fw-test-1",
                    Scope = "App: chrome.exe",
                    Pattern = "*",
                    Action = "Direct",
                    Direction = "Both",
                    Origin = PolicyRuleOrigin.Firewall
                });

                var fwView = new ProxyControl.Views.FirewallMonitorView
                {
                    DataContext = fwVm,
                    Resources = resDict
                };

                var window = new Window
                {
                    Width = 1200,
                    Height = 740,
                    WindowStyle = WindowStyle.None,
                    ShowActivated = false,
                    ShowInTaskbar = false,
                    Left = -20000,
                    Top = -20000,
                    Content = fwView
                };

                try
                {
                    window.Show();
                    window.UpdateLayout();

                    static void AssertButtonsLayoutClean(DependencyObject root, Window win, string contextLabel)
                    {
                        foreach (Button btn in FindVisualDescendants<Button>(root).Where(b => b.IsVisible))
                        {
                            Assert.True(btn.ActualWidth > 0, $"{contextLabel}: Button '{btn.Content}' rendered with 0 width.");
                            DataGridCell? cell = FindVisualAncestor<DataGridCell>(btn);
                            if (cell != null)
                            {
                                Point cellBottomRight = btn.TranslatePoint(new Point(btn.ActualWidth, btn.ActualHeight), cell);
                                Assert.True(cellBottomRight.X <= cell.ActualWidth + 1.0,
                                    $"{contextLabel}: Cell button '{btn.Content}' clipped inside DataGridCell ({cellBottomRight.X:F1} > {cell.ActualWidth:F1}).");
                            }
                            else
                            {
                                Point winBottomRight = btn.TranslatePoint(new Point(btn.ActualWidth, btn.ActualHeight), win);
                                Assert.True(winBottomRight.X <= win.ActualWidth + 1.0,
                                    $"{contextLabel}: Toolbar button '{btn.Content}' overflows window width ({winBottomRight.X:F1} > {win.ActualWidth:F1}).");
                            }
                        }
                    }

                    var tabs = FindVisualDescendants<TabControl>(fwView).First();

                    // Tab 1: Monitor toolbar & EventsGrid QuickActions at wide (1200) & narrow (720)
                    tabs.SelectedIndex = 0;
                    window.UpdateLayout();
                    Assert.True(fwView.ActualWidth > 0);
                    AssertButtonsLayoutClean(fwView, window, "Monitor Tab1 1200px");

                    window.Width = 720;
                    window.UpdateLayout();
                    AssertButtonsLayoutClean(fwView, window, "Monitor Tab1 720px");

                    // Tab 2: FireWall Rules & manual Proxy -> FireWall button at wide (1200) and narrow (720)
                    window.Width = 1200;
                    tabs.SelectedIndex = 1;
                    window.UpdateLayout();

                    Button importBtn = FindVisualDescendants<Button>(fwView)
                        .Single(b => ReferenceEquals(b.Command, fwVm.ImportProxyToFirewallCommand));
                    Assert.True(importBtn.IsVisible);
                    Assert.True(importBtn.ActualWidth > 40);
                    AssertButtonsLayoutClean(fwView, window, "Monitor Tab2 1200px");

                    window.Width = 720;
                    window.UpdateLayout();
                    AssertButtonsLayoutClean(fwView, window, "Monitor Tab2 720px");

                    // RulesNextView layout check at wide & narrow widths
                    var rulesNextView = new ProxyControl.Views.RulesNextView { Resources = resDict };
                    window.Content = rulesNextView;
                    window.Width = 1200;
                    window.UpdateLayout();
                    Assert.True(rulesNextView.ActualWidth > 0);
                    AssertButtonsLayoutClean(rulesNextView, window, "RulesNext 1200px");

                    window.Width = 720;
                    window.UpdateLayout();
                    AssertButtonsLayoutClean(rulesNextView, window, "RulesNext 720px");
                }
                finally
                {
                    window.Close();
                }
            }
            catch (Exception ex)
            {
                captured = ex;
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();

        if (captured != null)
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(captured).Throw();
        }
    }

    private static T? FindVisualAncestor<T>(DependencyObject current) where T : DependencyObject
    {
        DependencyObject? parent = VisualTreeHelper.GetParent(current);
        while (parent != null)
        {
            if (parent is T typed)
                return typed;
            parent = VisualTreeHelper.GetParent(parent);
        }
        return null;
    }

    private static IEnumerable<T> FindVisualDescendants<T>(DependencyObject root) where T : DependencyObject
    {
        int count = VisualTreeHelper.GetChildrenCount(root);
        for (int i = 0; i < count; i++)
        {
            DependencyObject child = VisualTreeHelper.GetChild(root, i);
            if (child is T typed)
                yield return typed;

            foreach (T descendant in FindVisualDescendants<T>(child))
                yield return descendant;
        }
    }

    private sealed class FakeLifecycleOps16e : ILifecycleSystemOperations
    {
        public bool IsAdministrator => true;
        public void DisableSafetyNet() { }
        public void RestoreSystemProxy() { }
        public void RestoreSystemDnsIfManagedByProxyControl() { }
        public void FlushSystemDnsCache() { }
        public void StopOrphanedManagedProcesses() { }
        public Task CleanupFirewallServiceAndWfpAsync() => Task.CompletedTask;
        public Task RemoveTunAdaptersAsync() => Task.CompletedTask;
        public bool RestoreHostsBaselineFallback() => true;
        public Task<ExitWfpPromptResult> ShowWfpExitPromptAsync(CancellationToken cancellationToken = default) => Task.FromResult(new ExitWfpPromptResult(ExitWfpChoice.KeepWfpAndExit));
        public Task<bool> ShowWfpCleanupFailurePromptAsync(string sanitizedError, CancellationToken cancellationToken = default) => Task.FromResult(false);
        public void ShutdownApplication() { }
        public bool RestartAsAdmin() => true;
        public Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default) => Task.FromResult("Running");
    }
}
