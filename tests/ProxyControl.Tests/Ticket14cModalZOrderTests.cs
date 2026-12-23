using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Input;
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

public sealed class Ticket14cModalZOrderTests
{
    private static readonly XNamespace WpfNs = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static readonly XNamespace XamlNs = "http://schemas.microsoft.com/winfx/2006/xaml";

    private static string FindRepoRoot()
    {
        var dir = AppContext.BaseDirectory;
        while (!string.IsNullOrEmpty(dir))
        {
            if (File.Exists(Path.Combine(dir, "ProxyControl.Next.sln")))
                return dir;
            dir = Directory.GetParent(dir)?.FullName ?? string.Empty;
        }
        throw new DirectoryNotFoundException("Could not locate ProxyControl.Next.sln");
    }

    [Fact]
    public void MainWindowXaml_ConfirmModalOverlay_HasHighestZIndex_AndAllModalsSpanFullWindowRootGrid()
    {
        string root = FindRepoRoot();
        string mainWindowPath = Path.Combine(root, "ProxyControl", "MainWindow.xaml");
        XDocument doc = XDocument.Load(mainWindowPath);

        XElement rootBorder = doc.Descendants(WpfNs + "Border")
            .Single(b => (string?)b.Attribute(XamlNs + "Name") == "WindowRootBorder");

        XElement rootGrid = rootBorder.Elements(WpfNs + "Grid").Single();

        // Root grid defines the 2 rows (title bar + body) and spans full client width (no column definitions).
        Assert.Equal(2, rootGrid.Elements(WpfNs + "Grid.RowDefinitions")
            .Elements(WpfNs + "RowDefinition")
            .Count());
        Assert.Empty(rootGrid.Elements(WpfNs + "Grid.ColumnDefinitions"));

        string[] namedModalOverlays =
        [
            "RuleModalOverlay",
            "ProxyModalOverlay",
            "DeleteModalOverlay",
            "UpdateModalOverlay",
            "UpdateFoundModalOverlay",
            "WhatsNewModalOverlay"
        ];

        var modalGrids = new List<(string Label, XElement Element)>();

        foreach (string name in namedModalOverlays)
        {
            XElement overlay = doc.Descendants(WpfNs + "Grid")
                .Single(g => (string?)g.Attribute(XamlNs + "Name") == name);
            modalGrids.Add((name, overlay));
        }

        XElement confirmModal = doc.Descendants(WpfNs + "Grid")
            .Single(g => ((string?)g.Attribute("Visibility") ?? string.Empty).Contains("IsConfirmModalVisible", StringComparison.Ordinal));
        modalGrids.Add(("ConfirmModalOverlay", confirmModal));

        var zIndices = new Dictionary<string, int>(StringComparer.Ordinal);

        foreach (var (label, element) in modalGrids)
        {
            // Must sit directly under rootGrid so it covers title bar + proxy sidebar + main workspace.
            Assert.True(
                ReferenceEquals(rootGrid, element.Parent),
                $"{label} must be a direct child of the root Grid so it spans the full window client area.");

            string? rowAttr = (string?)element.Attribute("Grid.Row");
            Assert.True(rowAttr is null or "0", $"{label} must start at Grid.Row 0 (actual: '{rowAttr}').");
            Assert.Equal("2", (string?)element.Attribute("Grid.RowSpan"));

            string? zAttr = (string?)element.Attribute("Panel.ZIndex");
            Assert.True(int.TryParse(zAttr, out int zIndex), $"{label} must declare an integer Panel.ZIndex (actual: '{zAttr}').");
            zIndices[label] = zIndex;

            Assert.Equal("True", (string?)element.Attribute("WindowChrome.IsHitTestVisibleInChrome"));
        }

        int confirmZ = zIndices["ConfirmModalOverlay"];
        foreach (string other in namedModalOverlays)
        {
            Assert.True(
                confirmZ > zIndices[other],
                $"ConfirmModalOverlay Panel.ZIndex ({confirmZ}) must be strictly greater than {other} ({zIndices[other]}).");
        }
    }

    [Fact]
    public void MainWindow_TryHandleModalPreviewKey_PrioritizesConfirmModal_OverActiveDialogs()
    {
        string tempDir = CreateTempDir();
        try
        {
            var vm = CreateViewModel(tempDir);
            try
            {
                // 1. Confirm modal over ProxyModalOverlay
                AssertConfirmModalPriority(
                    vm,
                    () => vm.IsProxyModalVisible,
                    visible => vm.IsProxyModalVisible = visible,
                    "Subscription",
                    "Invalid URL");

                // 2. Confirm modal over RuleModalOverlay
                AssertConfirmModalPriority(
                    vm,
                    () => vm.IsModalVisible,
                    visible => vm.IsModalVisible = visible,
                    "Rule",
                    "Invalid rule");

                // 3. Confirm modal over UpdateFoundModalOverlay / WhatsNewModalOverlay
                vm.IsWhatsNewModalVisible = true;
                AssertConfirmModalPriority(
                    vm,
                    () => vm.IsUpdateFoundModalVisible,
                    visible => vm.IsUpdateFoundModalVisible = visible,
                    "Update",
                    "Download failed");
                Assert.True(vm.IsWhatsNewModalVisible);
                vm.IsWhatsNewModalVisible = false;

                // 4. Confirmation callback: Esc cancels without confirming, Enter confirms
                bool confirmed = false;
                vm.IsProxyModalVisible = true;
                vm.ShowConfirmation("Confirm", "Apply?", () => confirmed = true);
                Assert.True(MainWindow.TryHandleModalPreviewKey(vm, Key.Escape, ModifierKeys.None));
                Assert.False(vm.IsConfirmModalVisible);
                Assert.False(confirmed);
                Assert.True(vm.IsProxyModalVisible);

                vm.ShowConfirmation("Confirm", "Apply?", () => confirmed = true);
                Assert.True(MainWindow.TryHandleModalPreviewKey(vm, Key.Enter, ModifierKeys.None));
                Assert.False(vm.IsConfirmModalVisible);
                Assert.True(confirmed);
                Assert.True(vm.IsProxyModalVisible);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public async Task SaveProxyFromModalAsync_SubscriptionFailure_OpensConfirmModalAboveProxyModal_AndOkClosesOnlyError()
    {
        string tempDir = CreateTempDir();
        try
        {
            var vm = CreateViewModel(tempDir);
            try
            {
                vm.OpenAddProxyModalCommand.Execute(null);
                vm.SelectedProxyModalKind = "Подписка";
                vm.ProxyModalName = "BrokenSub";
                vm.ProxyModalSubscriptionUrl = "not-a-valid-url";

                await vm.SaveProxyFromModalAsync();

                Assert.True(vm.IsConfirmModalVisible);
                Assert.True(vm.IsProxyModalVisible);

                vm.ConfirmActionCommand.Execute(null);

                Assert.False(vm.IsConfirmModalVisible);
                Assert.True(vm.IsProxyModalVisible);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            TryDeleteDir(tempDir);
        }
    }

    private static void AssertConfirmModalPriority(
        MainViewModel vm,
        Func<bool> isUnderlyingVisible,
        Action<bool> setUnderlyingVisible,
        string title,
        string message)
    {
        setUnderlyingVisible(true);
        vm.ShowMessage(title, message);
        Assert.True(MainWindow.TryHandleModalPreviewKey(vm, Key.Escape, ModifierKeys.None));
        Assert.False(vm.IsConfirmModalVisible);
        Assert.True(isUnderlyingVisible());

        vm.ShowMessage(title, message);
        Assert.True(MainWindow.TryHandleModalPreviewKey(vm, Key.Enter, ModifierKeys.None));
        Assert.False(vm.IsConfirmModalVisible);
        Assert.True(isUnderlyingVisible());
        setUnderlyingVisible(false);
    }

    private static MainViewModel CreateViewModel(string tempDir)
    {
        var coord = new StubNetworkCoordinator14c(PolicyDocument.CreateEmpty());
        var settings = new SettingsService(Path.Combine(tempDir, "settings.json"));
        return new MainViewModel(coord, settings, new FakeLifecycleOps14c(), skipStartupSideEffects: true);
    }

    private static string CreateTempDir()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"pcn-14c-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void TryDeleteDir(string dir)
    {
        try
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
        catch (IOException ex)
        {
            Trace.WriteLine($"Ticket14cModalZOrderTests temp cleanup skipped: {ex.Message}");
        }
        catch (UnauthorizedAccessException ex)
        {
            Trace.WriteLine($"Ticket14cModalZOrderTests temp cleanup skipped: {ex.Message}");
        }
    }

    private sealed class StubNetworkCoordinator14c : INetworkCoordinator
    {
        private string _draftJson;

        public StubNetworkCoordinator14c(PolicyDocument initial)
        {
            _draftJson = JsonSerializer.Serialize(initial, PolicyStore.JsonOptions);
        }

        public event Action? PolicyChanged { add { } remove { } }
        public int LocalProxyPort { get; set; } = 8000;
        public int LocalDnsPort => 53;
        public RuleApplicationMode RuleApplicationMode { get; set; } = RuleApplicationMode.PendingRestart;
        public bool HasActivePolicy => true;
        public FirewallMode ActiveProtectionMode => FirewallMode.Normal;
        public int? GetActiveCoreSocksPort() => null;
        public string? GetActiveCoreAuthPassword() => null;
        public void Dispose() { }
        public Task<PolicyStateEnvelopeDto> InitializeAsync(CancellationToken cancellationToken = default) => Task.FromResult(GetState());
        public Task<PolicyStateEnvelopeDto> GetPolicyStateAsync(CancellationToken cancellationToken = default) => Task.FromResult(GetState());
        public Task<PolicyStateEnvelopeDto> SaveDraftAsync(PolicySaveRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            _draftJson = request.PolicyJson;
            return Task.FromResult(GetState());
        }
        public Task<PolicyApplyResponseDto> ApplyAndRestartAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new PolicyApplyResponseDto());
        public Task<PolicyApplyResponseDto> ApplyFirewallOnlyAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new PolicyApplyResponseDto());
        public CoordinatorSimulationResultDto EvaluateConnection(PolicySimulateRequestDto request) => new();
        public string EvaluateDomainAction(string domain) => "Direct";
        public Task<CoordinatorActionResultDto> ImportShareUriAsync(ImportUriRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new CoordinatorActionResultDto());
        public Task<CoordinatorActionResultDto> ImportSubscriptionAsync(ImportSubscriptionRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new CoordinatorActionResultDto());
        public Task<CoordinatorActionResultDto> AddAndFetchSubscriptionUrlAsync(AddSubscriptionUrlRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new CoordinatorActionResultDto { Success = false, ErrorMessage = "Invalid subscription URL" });
        public Task<CoordinatorActionResultDto> RefreshAllSubscriptionsAsync(string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new CoordinatorActionResultDto());
        public Task<PolicyStateEnvelopeDto> StopProtectionAsync(ProtectionStopRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(GetState());
        public Task<NetworkServiceStatusDto> GetStatusAsync(string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new NetworkServiceStatusDto());
        public Task<IReadOnlyList<BlockedConnectionEventDto>> GetBlockedEventsAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<BlockedConnectionEventDto>>(Array.Empty<BlockedConnectionEventDto>());
        public Task<IReadOnlyList<CoreConnectionLogDto>> GetRecentCoreConnectionLogsAsync(long afterSequence = 0, DateTimeOffset? sinceUtc = null, CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyList<CoreConnectionLogDto>>(Array.Empty<CoreConnectionLogDto>());
        public Task RecordBlockedEventAsync(BlockedConnectionEventDto blockedEvent, CancellationToken cancellationToken = default)
            => Task.CompletedTask;
        public Task<HostsStatusDto?> GetHostsStatusAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> ApproveHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> SetHostsPolicyAsync(SetHostsPolicyRequestDto request, CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RestoreHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> TemporaryUnlockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RelockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        private PolicyStateEnvelopeDto GetState() => new() { ActivePolicyJson = _draftJson, DraftPolicyJson = _draftJson };
    }

    private sealed class FakeLifecycleOps14c : ILifecycleSystemOperations
    {
        public bool IsAdministrator => false;
        public void DisableSafetyNet() { }
        public void RestoreSystemProxy() { }
        public void RestoreSystemDnsIfManagedByProxyControl() { }
        public void FlushSystemDnsCache() { }
        public void StopOrphanedManagedProcesses() { }
        public Task CleanupFirewallServiceAndWfpAsync() => Task.CompletedTask;
        public Task RemoveTunAdaptersAsync() => Task.CompletedTask;
        public bool RestoreHostsBaselineFallback() => true;
        public Task<ExitWfpPromptResult> ShowWfpExitPromptAsync(CancellationToken cancellationToken = default) => Task.FromResult(new ExitWfpPromptResult(ExitWfpChoice.DisableWfpAndExit));
        public Task<bool> ShowWfpCleanupFailurePromptAsync(string sanitizedError, CancellationToken cancellationToken = default) => Task.FromResult(false);
        public void ShutdownApplication() { }
        public bool RestartAsAdmin() => false;
        public Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default)
            => Task.FromResult("Running");
        public Task<int> UnregisterFirewallServiceAsync(CancellationToken cancellationToken = default) => Task.FromResult(0);
    }
}
