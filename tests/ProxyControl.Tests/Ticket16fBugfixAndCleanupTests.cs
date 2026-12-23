using System.Globalization;
using System.IO;
using System.Text.Json;
using ProxyControl.Contracts;
using ProxyControl.Cores;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Services;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

[Collection("UiLocalization")]
public sealed class Ticket16fBugfixAndCleanupTests
{
    [Fact]
    public async Task FirewallActiveRules_NeverIncludesProxyRules_AndToggleIsRemovedFromFirewallView()
    {
        var doc = PolicyDocument.CreateEmpty() with
        {
            FirewallRules = new[]
            {
                new PolicyRule("fw-chrome", RuleScopeKind.App, @"C:\Apps\chrome.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("ui-BlackList-1", RuleScopeKind.App, @"C:\Apps\chrome.exe", DestinationMatchKind.ExactDomain, "google.com", new RouteDecision(RouteAction.Proxy, "p1"), Origin: PolicyRuleOrigin.Proxy)
            }
        };

        var coord = new CapturingCoord16f(doc);
        var applier = new CoordinatorFirewallMonitorRuleApplier(coord);
        using var vm = new FirewallMonitorViewModel(applier);

        await vm.LoadActiveRulesAsync();
        ActiveRuleItem onlyRule = Assert.Single(vm.ActiveRules);
        Assert.Equal("fw-chrome", onlyRule.RuleId);
        Assert.Equal(PolicyRuleOrigin.Firewall, onlyRule.Origin);

        string repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        string fwViewXaml = File.ReadAllText(Path.Combine(repoRoot, "ProxyControl", "Views", "FirewallMonitorView.xaml"));
        Assert.DoesNotContain("ShowProxySyncedRules", fwViewXaml, StringComparison.Ordinal);
        Assert.DoesNotContain("Fw_ShowProxyRulesCheck", fwViewXaml, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ApplyFirewallOnly_InProxyOnlyWhiteList_RoutesAllowedAppOutsideDomainsDirect_AndClearsPendingRestart()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-16f-coord-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        string pipeName = "pcn-16f-fw-" + Guid.NewGuid().ToString("N");
        using var fwServer = new NamedPipeIpcServer(
            pipeName,
            (req, _) => Task.FromResult(IpcResponse.Ok(req.CorrelationId)));
        fwServer.Start();

        try
        {
            var store = new PolicyStore(tempDir);
            var fwClient = new NamedPipeIpcClient(pipeName, "Test", "4.0.0");
            using var coordinator = new PolicyCoordinator(
                store,
                fwClient,
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());

            string chromeExe = Path.Combine(tempDir, "chrome.exe");
            string edgeExe = Path.Combine(tempDir, "edge.exe");
            string blockedAppExe = Path.Combine(tempDir, "unknown-app.exe");
            var profile = new ProxyProfile("p1", "MainHttp", ProfileProtocol.Http, "127.0.0.1", 8888, IsEnabled: true);

            var initial = PolicyDocument.CreateEmpty() with
            {
                ProtectionMode = FirewallProtectionMode.Normal,
                GlobalTransportMode = TransportMode.ProxyOnly,
                ListMode = PolicyListMode.WhiteList,
                GlobalDefaultRoute = new RouteDecision(RouteAction.Direct),
                DefaultProxyProfileId = "p1",
                Profiles = new[] { profile },
                FirewallRules = new[]
                {
                    new PolicyRule("fw-chrome", RuleScopeKind.App, chromeExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
                },
                ProxyRules = new[]
                {
                    new PolicyRule("ui-WhiteList-1", RuleScopeKind.App, chromeExe, DestinationMatchKind.ExactDomain, "site.test", new RouteDecision(RouteAction.Proxy, "p1"), Origin: PolicyRuleOrigin.Proxy)
                }
            };

            await coordinator.SaveDraftAsync(initial, "init-save", CancellationToken.None);
            var (ok, _, err, state1) = await coordinator.ApplyAndRestartAsync("init-apply", simulateFirewallFailure: false, CancellationToken.None);
            Assert.True(ok, err);
            Assert.False(state1.HasPendingRestart);

            // In WhiteList + ProxyOnly: chrome.exe site.test -> Proxy(p1), outside.test -> Direct, blockedApp -> Block (KPP 1)
            Assert.Equal("Proxy", coordinator.EvaluateConnection(new PolicySimulateRequestDto { AppId = chromeExe, Destination = "site.test" }).Action);
            Assert.Equal("Direct", coordinator.EvaluateConnection(new PolicySimulateRequestDto { AppId = chromeExe, Destination = "outside.test" }).Action);
            Assert.Equal("Block", coordinator.EvaluateConnection(new PolicySimulateRequestDto { AppId = blockedAppExe, Destination = "outside.test" }).Action);

            // Add FireWall Allow * for edge.exe (no edge.exe rule in KPP 2 WhiteList!) and apply via ApplyFirewallOnlyAsync
            var withEdgeFw = initial with
            {
                FirewallRules = initial.FirewallRules.Concat(new[]
                {
                    new PolicyRule("fw-edge", RuleScopeKind.App, edgeExe, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
                }).ToArray()
            };

            var draftState = await coordinator.SaveDraftAsync(withEdgeFw, "add-edge-fw", CancellationToken.None);
            Assert.True(draftState.HasPendingRestart);

            var (fwOk, _, fwErr, afterFwOnly) = await coordinator.ApplyFirewallOnlyAsync("fw-only-edge", simulateFirewallFailure: false, CancellationToken.None);
            Assert.True(fwOk, fwErr);
            // Pure FireWall change in ProxyOnly does NOT leave spurious "Confirm & Restart Tunnel" button visible
            Assert.False(afterFwOnly.HasPendingRestart);

            // edge.exe outside domains now route Direct in WhiteList without any KPP 2 App * rule
            Assert.Equal("Direct", coordinator.EvaluateConnection(new PolicySimulateRequestDto { AppId = edgeExe, Destination = "outside.test" }).Action);

            // Verify TunOnly & Mixed core compilation also emit Direct fallback for KPP 1 allowed apps (never falling into final=block)
            foreach (TransportMode mode in new[] { TransportMode.TunOnly, TransportMode.Mixed })
            {
                PolicyDocument tunDoc = withEdgeFw with { GlobalTransportMode = mode };
                string sbJson = SingBoxConfigGenerator.GenerateMultiProfileTransportConfig(
                    tunDoc.Profiles,
                    new SingBoxRuntimeOptions(TransportMode: mode),
                    tunDoc,
                    tunDoc.DefaultProxyProfileId);
                using var sbParsed = JsonDocument.Parse(sbJson);
                JsonElement route = sbParsed.RootElement.GetProperty("route");
                Assert.Equal("block", route.GetProperty("final").GetString());

                // Both chrome.exe and edge.exe must have an explicit "direct" rule in sing-box route.rules for unmatched WhiteList destinations
                bool hasEdgeDirectRule = route.GetProperty("rules").EnumerateArray().Any(r =>
                    r.TryGetProperty("outbound", out JsonElement ob)
                    && ob.GetString() == "direct"
                    && r.TryGetProperty("process_path", out JsonElement pp)
                    && pp.EnumerateArray().Any(p => string.Equals(p.GetString(), edgeExe, StringComparison.OrdinalIgnoreCase))
                    && !r.TryGetProperty("domain", out _));
                Assert.True(hasEdgeDirectRule, $"Mode {mode} missed Direct fallback rule for KPP1-allowed app.");
            }
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }
    }

    [Fact]
    public async Task PresetModal_LocalizesStatusSummary_AndRollsBackDraftOnApplyFailure()
    {
        var originalUi = CultureInfo.CurrentUICulture;
        var originalCulture = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentUICulture = new CultureInfo("ru-RU");
            CultureInfo.CurrentCulture = new CultureInfo("ru-RU");
            App.LoadLocalizationResources();

            var coord = new CapturingCoord16f(PolicyDocument.CreateEmpty() with
            {
                Profiles = new[] { new ProxyProfile("p1", "MainProxy", ProfileProtocol.Socks5, "127.0.0.1", 1080, IsEnabled: true) },
                DefaultProxyProfileId = "p1"
            });

            var applier = new CoordinatorFirewallMonitorRuleApplier(coord);
            using var vm = new FirewallMonitorViewModel(applier);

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

            await vm.OpenPresetModalAsync(evt, OneClickRuleActionKind.AllowDomainProxy);

            // Simulate ApplyFirewallOnly failure -> coordinator Draft MUST roll back to empty
            coord.FailApplyFirewallOnly = true;
            await vm.ConfirmPresetModalAsync();
            Assert.True(vm.IsPresetModalVisible);
            Assert.Empty(coord.CurrentDoc.FirewallRules!);
            Assert.Empty(coord.CurrentDoc.ProxyRules!);

            // Now succeed -> LastActionStatus uses localized Russian action names (no raw "Allow"/"Proxy")
            coord.FailApplyFirewallOnly = false;
            await vm.ConfirmPresetModalAsync();
            Assert.False(vm.IsPresetModalVisible);
            Assert.DoesNotContain("(Allow)", vm.LastActionStatus, StringComparison.Ordinal);
            Assert.DoesNotContain("(Proxy)", vm.LastActionStatus, StringComparison.Ordinal);
        }
        finally
        {
            CultureInfo.CurrentUICulture = originalUi;
            CultureInfo.CurrentCulture = originalCulture;
            App.LoadLocalizationResources();
        }
    }

    private sealed class CapturingCoord16f : INetworkCoordinator
    {
        public PolicyDocument CurrentDoc { get; set; }
        public bool FailApplyFirewallOnly { get; set; }

        public CapturingCoord16f(PolicyDocument initialDoc)
        {
            CurrentDoc = PolicyDocumentSchemaMigrator.Normalize(initialDoc);
        }

        public event Action? PolicyChanged;
        public PolicyGenerationStatus Status => PolicyGenerationStatus.Active;
        public bool HasPendingRestart => false;
        public bool IsInitialSetupRequired => false;
        public int LocalProxyPort { get; set; } = 8000;
        public int LocalDnsPort => 53;
        public RuleApplicationMode RuleApplicationMode { get => CurrentDoc.RuleApplicationMode; set => CurrentDoc = CurrentDoc with { RuleApplicationMode = value }; }
        public FirewallMode ActiveProtectionMode => FirewallMode.Normal;
        public bool HasActivePolicy => true;

        public Task<PolicyStateEnvelopeDto> InitializeAsync(CancellationToken cancellationToken = default) => Task.FromResult(BuildEnvelope());
        public Task<PolicyStateEnvelopeDto> GetPolicyStateAsync(CancellationToken cancellationToken = default) => Task.FromResult(BuildEnvelope());

        public Task<PolicyStateEnvelopeDto> SaveDraftAsync(PolicySaveRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            CurrentDoc = PolicyDocumentSchemaMigrator.Normalize(
                JsonSerializer.Deserialize<PolicyDocument>(request.PolicyJson, UiPolicySynchronizer.CoordinatorJsonOptions) ?? PolicyDocument.CreateEmpty());
            PolicyChanged?.Invoke();
            return Task.FromResult(BuildEnvelope());
        }

        public Task<PolicyApplyResponseDto> ApplyAndRestartAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default) =>
            Task.FromResult(new PolicyApplyResponseDto { Success = true, State = BuildEnvelope() });

        public Task<PolicyApplyResponseDto> ApplyFirewallOnlyAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            if (FailApplyFirewallOnly)
            {
                return Task.FromResult(new PolicyApplyResponseDto
                {
                    Success = false,
                    ErrorCode = IpcErrorCode.ApplyFailedRolledBack,
                    ErrorMessage = "Simulated ApplyFirewallOnly failure",
                    State = BuildEnvelope()
                });
            }
            return Task.FromResult(new PolicyApplyResponseDto { Success = true, State = BuildEnvelope() });
        }

        public Task<PolicyStateEnvelopeDto> StopProtectionAsync(ProtectionStopRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(BuildEnvelope());
        public CoordinatorSimulationResultDto EvaluateConnection(PolicySimulateRequestDto request) => new() { Action = "Direct" };
        public string EvaluateDomainAction(string domain) => "Direct";
        public Task<CoordinatorActionResultDto> ImportShareUriAsync(ImportUriRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto { Success = true });
        public Task<CoordinatorActionResultDto> ImportSubscriptionAsync(ImportSubscriptionRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto { Success = true });
        public Task<CoordinatorActionResultDto> AddAndFetchSubscriptionUrlAsync(AddSubscriptionUrlRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto { Success = true });
        public Task<CoordinatorActionResultDto> RefreshAllSubscriptionsAsync(string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto { Success = true });
        public Task<NetworkServiceStatusDto> GetStatusAsync(string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new NetworkServiceStatusDto());
        public Task<IReadOnlyList<BlockedConnectionEventDto>> GetBlockedEventsAsync(CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyList<BlockedConnectionEventDto>>(Array.Empty<BlockedConnectionEventDto>());
        public Task<IReadOnlyList<CoreConnectionLogDto>> GetRecentCoreConnectionLogsAsync(long afterSequence = 0, DateTimeOffset? sinceUtc = null, CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyList<CoreConnectionLogDto>>(Array.Empty<CoreConnectionLogDto>());
        public Task RecordBlockedEventAsync(BlockedConnectionEventDto blockedEvent, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task<HostsStatusDto?> GetHostsStatusAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> ApproveHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> SetHostsPolicyAsync(SetHostsPolicyRequestDto request, CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RestoreHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> TemporaryUnlockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RelockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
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
}
