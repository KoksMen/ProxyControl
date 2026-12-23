using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Input;
using System.Xml.Linq;
using ProxyControl.Contracts;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Services;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Ticket14fWfpExitDialogTests
{
    private static readonly XNamespace WpfNs = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static readonly XNamespace XamlNs = "http://schemas.microsoft.com/winfx/2006/xaml";

    [Fact]
    public async Task ExitApplicationAsync_CancelChoice_AbortsExit_AndDoesNotMutateAskOrKeepSettings()
    {
        string tempDir = CreateTempDir();
        try
        {
            var coord = new StubNetworkCoordinator14f(PolicyDocument.CreateEmpty());
            var settings = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var lifecycle = new FakeLifecycleOps14f
            {
                WfpExitPromptResult = new ExitWfpPromptResult(ExitWfpChoice.CancelExit, DontAskAgain: true)
            };
            var vm = new MainViewModel(coord, settings, lifecycle, skipStartupSideEffects: true);
            try
            {
                vm.AskWfpOnExit = true;
                vm.KeepWfpOnExit = false;

                await vm.ExitApplicationAsync();

                Assert.Equal(1, lifecycle.WfpExitPromptCalls);
                Assert.Empty(coord.StopCalls);
                Assert.Equal(0, lifecycle.RestoreProxyCalls);
                Assert.Equal(0, lifecycle.ShutdownCalls);
                Assert.True(vm.AskWfpOnExit);
                Assert.False(vm.KeepWfpOnExit);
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

    [Theory]
    [InlineData(nameof(ExitWfpChoice.KeepWfpAndExit), false, true, true, false)]
    [InlineData(nameof(ExitWfpChoice.KeepWfpAndExit), true, true, false, true)]
    [InlineData(nameof(ExitWfpChoice.DisableWfpAndExit), true, false, false, false)]
    public async Task ExitApplicationAsync_NonCancelChoices_ApplyWfpPolicy_AndSyncDontAskAgainWithSettings(
        string choiceName,
        bool dontAskAgain,
        bool expectedKeepWfpPolicy,
        bool expectedAskAfterExit,
        bool expectedKeepAfterExit)
    {
        ExitWfpChoice choice = Enum.Parse<ExitWfpChoice>(choiceName);
        string tempDir = CreateTempDir();
        try
        {
            string settingsPath = Path.Combine(tempDir, "settings.json");
            var coord = new StubNetworkCoordinator14f(PolicyDocument.CreateEmpty());
            var lifecycle = new FakeLifecycleOps14f
            {
                WfpExitPromptResult = new ExitWfpPromptResult(choice, DontAskAgain: dontAskAgain)
            };
            var vm = new MainViewModel(coord, new SettingsService(settingsPath), lifecycle, skipStartupSideEffects: true);
            try
            {
                vm.AskWfpOnExit = true;
                vm.KeepWfpOnExit = !expectedKeepWfpPolicy;

                await vm.ExitApplicationAsync();

                Assert.Equal(1, lifecycle.WfpExitPromptCalls);
                Assert.Single(coord.StopCalls);
                Assert.Equal(expectedKeepWfpPolicy, coord.StopCalls[0].KeepWfpPolicy);
                Assert.Equal(1, lifecycle.RestoreProxyCalls);
                Assert.Equal(1, lifecycle.ShutdownCalls);
                Assert.Equal(expectedAskAfterExit, vm.AskWfpOnExit);
                Assert.Equal(expectedKeepAfterExit, vm.KeepWfpOnExit);
            }
            finally
            {
                vm.Cleanup();
            }

            // Verify persistence across reload when DontAskAgain was checked
            var reloadedVm = new MainViewModel(
                new StubNetworkCoordinator14f(PolicyDocument.CreateEmpty()),
                new SettingsService(settingsPath),
                new FakeLifecycleOps14f(),
                skipStartupSideEffects: true);
            try
            {
                Assert.Equal(expectedAskAfterExit, reloadedVm.AskWfpOnExit);
                Assert.Equal(expectedKeepAfterExit, reloadedVm.KeepWfpOnExit);
            }
            finally
            {
                reloadedVm.Cleanup();
            }
        }
        finally
        {
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public async Task ExitApplicationAsync_CleanupFailure_StayRunningAborts_AndExitAnywayForcesCoreStopAndShutdown()
    {
        string tempDir = CreateTempDir();
        try
        {
            var coord = new StubNetworkCoordinator14f(PolicyDocument.CreateEmpty())
            {
                StopLastErrorToReturn = "Service pipe timeout token=secret123"
            };
            var lifecycle = new FakeLifecycleOps14f
            {
                WfpExitPromptResult = new ExitWfpPromptResult(ExitWfpChoice.DisableWfpAndExit),
                WfpCleanupFailureProceedResult = false
            };
            var vm = new MainViewModel(coord, new SettingsService(Path.Combine(tempDir, "settings.json")), lifecycle, skipStartupSideEffects: true);
            try
            {
                vm.AskWfpOnExit = true;

                // 1. Stay running aborts exit
                await vm.ExitApplicationAsync();
                Assert.Equal(1, lifecycle.WfpCleanupFailurePromptCalls);
                Assert.Equal(0, lifecycle.RestoreProxyCalls);
                Assert.Equal(0, lifecycle.ShutdownCalls);

                // 2. Exit anyway proceeds with core stop (KeepWfpPolicy=true) and shutdown
                lifecycle.WfpCleanupFailureProceedResult = true;
                coord.StopCalls.Clear();
                await vm.ExitApplicationAsync();
                Assert.Equal(2, lifecycle.WfpCleanupFailurePromptCalls);
                Assert.Equal(2, coord.StopCalls.Count);
                Assert.False(coord.StopCalls[0].KeepWfpPolicy);
                Assert.True(coord.StopCalls[1].KeepWfpPolicy);
                Assert.False(coord.StopCancellationStates[1]);
                Assert.Equal(1, lifecycle.RestoreProxyCalls);
                Assert.Equal(1, lifecycle.ShutdownCalls);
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
    public async Task ExitPromptOverlay_CommandsAndPreviewKeys_ResolveExpectedChoicesAndRespectModalPriority()
    {
        string tempDir = CreateTempDir();
        try
        {
            var vm = new MainViewModel(
                new StubNetworkCoordinator14f(PolicyDocument.CreateEmpty()),
                new SettingsService(Path.Combine(tempDir, "settings.json")),
                new FakeLifecycleOps14f(),
                skipStartupSideEffects: true);
            try
            {
                // 1. Keep WFP + DontAskAgain
                Task<ExitWfpPromptResult> keepTask = vm.ShowWfpExitPromptOverlayAsync();
                Assert.True(vm.IsExitPromptModalVisible);
                Assert.False(vm.IsExitWfpCleanupWarningMode);
                vm.ExitPromptDontAskAgain = true;
                vm.ExitKeepWfpCommand.Execute(null);
                var keepResult = await keepTask;
                Assert.False(vm.IsExitPromptModalVisible);
                Assert.Equal(new ExitWfpPromptResult(ExitWfpChoice.KeepWfpAndExit, true), keepResult);

                // 2. Disable WFP
                Task<ExitWfpPromptResult> disableTask = vm.ShowWfpExitPromptOverlayAsync();
                Assert.False(vm.ExitPromptDontAskAgain);
                vm.ExitDisableWfpCommand.Execute(null);
                var disableResult = await disableTask;
                Assert.Equal(new ExitWfpPromptResult(ExitWfpChoice.DisableWfpAndExit, false), disableResult);

                // 3. Cleanup failure warning sanitizes secret error & Enter stays safe (does NOT force exit)
                Task<bool> failTask = vm.ShowWfpCleanupFailurePromptOverlayAsync("Authorization: Bearer super-secret-token-xyz");
                Assert.True(vm.IsExitPromptModalVisible);
                Assert.True(vm.IsExitWfpCleanupWarningMode);
                Assert.DoesNotContain("super-secret-token-xyz", vm.ExitPromptErrorDetails, StringComparison.Ordinal);

                // ConfirmModal (Z=3000) still has higher priority than ExitPromptModal (Z=2500)
                vm.ShowMessage("Err", "Details");
                Assert.True(MainWindow.TryHandleModalPreviewKey(vm, Key.Escape, ModifierKeys.None));
                Assert.False(vm.IsConfirmModalVisible);
                Assert.True(vm.IsExitPromptModalVisible);

                // ExitPromptModal (Z=2500) has priority over UpdateFoundModal (Z=1900)
                vm.IsUpdateFoundModalVisible = true;
                Assert.True(MainWindow.TryHandleModalPreviewKey(vm, Key.Enter, ModifierKeys.None));
                bool proceedExit = await failTask;
                Assert.False(proceedExit);
                Assert.False(vm.IsExitPromptModalVisible);
                Assert.True(vm.IsUpdateFoundModalVisible);
                vm.IsUpdateFoundModalVisible = false;

                // 4. Force exit command resolves true
                Task<bool> forceTask = vm.ShowWfpCleanupFailurePromptOverlayAsync("Service unavailable");
                vm.ExitForceOnFailureCommand.Execute(null);
                Assert.True(await forceTask);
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
    public async Task DefaultLifecycleSystemOperations_ShowWfpExitPromptAsync_BringsHiddenMinimizedWindowToForeground()
    {
        var fakeWindow = new FakeWindowHost
        {
            IsVisible = false,
            WindowState = WindowState.Minimized,
            Topmost = false
        };
        fakeWindow.TopmostTransitions.Clear();

        bool handlerCalledAfterForeground = false;
        var ops = new DefaultLifecycleSystemOperations(
            wfpExitPromptHandler: _ =>
            {
                handlerCalledAfterForeground = fakeWindow.IsVisible
                    && fakeWindow.WindowState == WindowState.Normal
                    && fakeWindow.ActivateCalls == 1
                    && fakeWindow.FocusCalls == 1;
                return Task.FromResult(new ExitWfpPromptResult(ExitWfpChoice.KeepWfpAndExit));
            },
            wfpCleanupFailureHandler: (_, _) => Task.FromResult(false),
            windowHostProvider: () => fakeWindow);

        var result = await ops.ShowWfpExitPromptAsync();

        Assert.True(handlerCalledAfterForeground);
        Assert.Equal(ExitWfpChoice.KeepWfpAndExit, result.Choice);
        Assert.Equal(1, fakeWindow.ShowCalls);
        Assert.False(fakeWindow.Topmost);
        Assert.Equal(new[] { true, false }, fakeWindow.TopmostTransitions);
    }

    [Fact]
    public void MainWindowXaml_ExitPromptModalOverlay_SpansFullRootGrid_AndRespectsModalZOrder()
    {
        string root = FindRepoRoot();
        string mainWindowPath = Path.Combine(root, "ProxyControl", "MainWindow.xaml");
        XDocument doc = XDocument.Load(mainWindowPath);

        XElement rootBorder = doc.Descendants(WpfNs + "Border")
            .Single(b => (string?)b.Attribute(XamlNs + "Name") == "WindowRootBorder");
        XElement rootGrid = rootBorder.Elements(WpfNs + "Grid").Single();

        XElement exitModal = doc.Descendants(WpfNs + "Grid")
            .Single(g => (string?)g.Attribute(XamlNs + "Name") == "ExitPromptModalOverlay");

        Assert.True(ReferenceEquals(rootGrid, exitModal.Parent));
        string? rowAttr = (string?)exitModal.Attribute("Grid.Row");
        Assert.True(rowAttr is null or "0");
        Assert.Equal("2", (string?)exitModal.Attribute("Grid.RowSpan"));
        Assert.Equal("True", (string?)exitModal.Attribute("WindowChrome.IsHitTestVisibleInChrome"));

        Assert.True(int.TryParse((string?)exitModal.Attribute("Panel.ZIndex"), out int exitZ));

        XElement updateModal = doc.Descendants(WpfNs + "Grid")
            .Single(g => (string?)g.Attribute(XamlNs + "Name") == "UpdateModalOverlay");
        Assert.True(int.TryParse((string?)updateModal.Attribute("Panel.ZIndex"), out int updateZ));

        XElement confirmModal = doc.Descendants(WpfNs + "Grid")
            .Single(g => (string?)g.Attribute(XamlNs + "Name") == "ConfirmModalOverlay");
        Assert.True(int.TryParse((string?)confirmModal.Attribute("Panel.ZIndex"), out int confirmZ));

        Assert.True(exitZ > updateZ, $"ExitPromptModalOverlay ZIndex ({exitZ}) must be > UpdateModalOverlay ({updateZ}).");
        Assert.True(confirmZ > exitZ, $"ConfirmModalOverlay ZIndex ({confirmZ}) must remain > ExitPromptModalOverlay ({exitZ}).");

        string rawModalXml = exitModal.ToString();
        Assert.Contains("SurfaceMediumBrush", rawModalXml, StringComparison.Ordinal);
        Assert.Contains("AccentBtn", rawModalXml, StringComparison.Ordinal);
        Assert.Contains("DangerBtn", rawModalXml, StringComparison.Ordinal);
    }

    [Fact]
    public void LifecycleSystemOperations_DoesNotUseWin32MessageBox()
    {
        string root = FindRepoRoot();
        string lifecyclePath = Path.Combine(root, "ProxyControl", "Services", "LifecycleSystemOperations.cs");
        string source = File.ReadAllText(lifecyclePath);
        Assert.DoesNotContain("MessageBox.Show", source, StringComparison.Ordinal);
    }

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

    private sealed class FakeWindowHost : ILifecycleWindowHost
    {
        private bool _topmost;
        public bool IsVisible { get; set; }
        public WindowState WindowState { get; set; }
        public int ShowCalls { get; private set; }
        public int ActivateCalls { get; private set; }
        public int FocusCalls { get; private set; }
        public List<bool> TopmostTransitions { get; } = new();

        public bool Topmost
        {
            get => _topmost;
            set
            {
                _topmost = value;
                TopmostTransitions.Add(value);
            }
        }

        public void Show()
        {
            ShowCalls++;
            IsVisible = true;
        }

        public bool Activate()
        {
            ActivateCalls++;
            return true;
        }

        public void Focus() => FocusCalls++;
    }

    private static string CreateTempDir()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"pcn-14f-{Guid.NewGuid():N}");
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
            Trace.WriteLine($"Ticket14fWfpExitDialogTests temp cleanup skipped: {ex.Message}");
        }
        catch (UnauthorizedAccessException ex)
        {
            Trace.WriteLine($"Ticket14fWfpExitDialogTests temp cleanup skipped: {ex.Message}");
        }
    }

    private sealed class FakeLifecycleOps14f : ILifecycleSystemOperations
    {
        public bool IsAdministrator => true;
        public ExitWfpPromptResult WfpExitPromptResult { get; set; } = new(ExitWfpChoice.DisableWfpAndExit, false);
        public bool WfpCleanupFailureProceedResult { get; set; }
        public int WfpExitPromptCalls { get; private set; }
        public int WfpCleanupFailurePromptCalls { get; private set; }
        public string? LastCleanupFailureError { get; private set; }
        public int RestoreProxyCalls { get; private set; }
        public int ShutdownCalls { get; private set; }

        public void DisableSafetyNet() { }
        public void RestoreSystemProxy() => RestoreProxyCalls++;
        public void RestoreSystemDnsIfManagedByProxyControl() { }
        public void FlushSystemDnsCache() { }
        public void StopOrphanedManagedProcesses() { }
        public Task CleanupFirewallServiceAndWfpAsync() => Task.CompletedTask;
        public Task RemoveTunAdaptersAsync() => Task.CompletedTask;
        public bool RestoreHostsBaselineFallback() => true;

        public Task<ExitWfpPromptResult> ShowWfpExitPromptAsync(CancellationToken cancellationToken = default)
        {
            WfpExitPromptCalls++;
            return Task.FromResult(WfpExitPromptResult);
        }

        public Task<bool> ShowWfpCleanupFailurePromptAsync(string sanitizedError, CancellationToken cancellationToken = default)
        {
            WfpCleanupFailurePromptCalls++;
            LastCleanupFailureError = sanitizedError;
            return Task.FromResult(WfpCleanupFailureProceedResult);
        }

        public void ShutdownApplication() => ShutdownCalls++;
        public bool RestartAsAdmin() => false;
        public Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default) => Task.FromResult("Running");
        public Task<int> UnregisterFirewallServiceAsync(CancellationToken cancellationToken = default) => Task.FromResult(0);
    }

    private sealed class StubNetworkCoordinator14f : INetworkCoordinator
    {
        private string _draftJson;
        public List<ProtectionStopRequestDto> StopCalls { get; } = new();
        public List<bool> StopCancellationStates { get; } = new();
        public string? StopLastErrorToReturn { get; set; }
        public Exception? StopExceptionToThrow { get; set; }

        public StubNetworkCoordinator14f(PolicyDocument initial)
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
            => Task.FromResult(new CoordinatorActionResultDto());
        public Task<CoordinatorActionResultDto> RefreshAllSubscriptionsAsync(string? correlationId = null, CancellationToken cancellationToken = default)
            => Task.FromResult(new CoordinatorActionResultDto());
        public Task<PolicyStateEnvelopeDto> StopProtectionAsync(ProtectionStopRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default)
        {
            StopCalls.Add(request);
            StopCancellationStates.Add(cancellationToken.IsCancellationRequested);
            if (StopExceptionToThrow != null) throw StopExceptionToThrow;
            var state = GetState();
            state.LastError = StopLastErrorToReturn;
            return Task.FromResult(state);
        }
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
}
