using System.IO;
using System.Net;
using System.Text.Json.Nodes;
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

public sealed class Ticket17cDnsThreeModeTests
{
    private static ProxyProfile CreateTestProfile() => new(
        ProfileId: "p1",
        Name: "MainVless",
        Protocol: ProfileProtocol.VLess,
        Host: "203.0.113.10",
        Port: 443,
        IsEnabled: true,
        Password: "11111111-1111-1111-1111-111111111111",
        Encryption: "none",
        UseTls: true);

    [Fact]
    public async Task SingBox_SystemDnsMode_OmitsHijackDns_AndForcedDohOrLocalProxy_AndPassesCliCheck()
    {
        ProxyProfile profile = CreateTestProfile();
        string json = SingBoxConfigGenerator.GenerateTransportConfig(
            profile,
            new SingBoxRuntimeOptions(
                TransportMode: TransportMode.Mixed,
                Ipv4OnlyDns: true,
                BootstrapDnsServer: "8.8.8.8",
                EnableLocalDnsProxy: true,
                LocalDnsPort: 5353,
                EnableDoh: true,
                DohEndpoint: "https://cloudflare-dns.com/dns-query",
                DnsManagementMode: DnsManagementMode.System));

        JsonNode root = JsonNode.Parse(json)!;
        JsonArray routeRules = root["route"]!["rules"]!.AsArray();
        Assert.DoesNotContain(routeRules, r =>
            string.Equals(r?["action"]?.GetValue<string>(), "hijack-dns", StringComparison.OrdinalIgnoreCase));

        JsonObject dns = root["dns"]!.AsObject();
        JsonArray servers = dns["servers"]!.AsArray();
        Assert.Single(servers);
        Assert.Equal("local", servers[0]!["type"]?.GetValue<string>());
        Assert.Equal("local-resolver", dns["final"]?.GetValue<string>());
        Assert.DoesNotContain(servers, s => s?["tag"]?.GetValue<string>() == "local-dns-proxy");
        Assert.DoesNotContain(servers, s => s?["tag"]?.GetValue<string>() == "doh-dns");
        Assert.DoesNotContain(servers, s => s?["tag"]?.GetValue<string>() == "bootstrap-dns");
        Assert.Null(dns["rules"]);

        Assert.Equal("local-resolver", root["route"]!["default_domain_resolver"]?.GetValue<string>());
        foreach (JsonNode? ob in root["outbounds"]!.AsArray())
        {
            if (ob?["domain_resolver"] != null)
            {
                Assert.Equal("local-resolver", ob["domain_resolver"]?.GetValue<string>());
            }
        }

        string? sbExe = EssentialRuleConventions.FindCoreExecutable("sing-box.exe");
        Assert.NotNull(sbExe);
        var mgr = new CoreProcessManager(new InMemoryDiagnosticSink());
        CliConfigValidationResult check = await mgr.ValidateConfigViaCliAsync(CoreEngineKind.SingBox, sbExe!, json, "17c-sb-system");
        Assert.True(check.IsValid, check.SanitizedOutput);
    }

    [Fact]
    public async Task Xray_SystemDnsMode_OmitsDnsSection_AndPassesCliCheck()
    {
        ProxyProfile profile = CreateTestProfile();
        string json = XrayConfigGenerator.GenerateTransportConfig(
            profile,
            new XrayRuntimeOptions(
                TransportMode: TransportMode.Mixed,
                Ipv4OnlyDns: true,
                BootstrapDnsServer: "8.8.8.8",
                EnableLocalDnsProxy: true,
                LocalDnsPort: 5353,
                EnableDoh: true,
                DohEndpoint: "https://cloudflare-dns.com/dns-query",
                DnsManagementMode: DnsManagementMode.System));

        JsonNode root = JsonNode.Parse(json)!;
        Assert.Null(root["dns"]);

        string? xrayExe = EssentialRuleConventions.FindCoreExecutable("xray.exe");
        Assert.NotNull(xrayExe);
        var mgr = new CoreProcessManager(new InMemoryDiagnosticSink());
        CliConfigValidationResult check = await mgr.ValidateConfigViaCliAsync(CoreEngineKind.Xray, xrayExe!, json, "17c-xray-system");
        Assert.True(check.IsValid, check.SanitizedOutput);
    }

    [Fact]
    public void ConfigGenerators_ProxyControlAndActiveEngineModes_RouteDnsToExpectedTarget()
    {
        ProxyProfile profile = CreateTestProfile();

        // 1. sing-box + ProxyControl -> hijack-dns + local-dns-proxy
        string sbProxyCtrl = SingBoxConfigGenerator.GenerateTransportConfig(
            profile,
            new SingBoxRuntimeOptions(
                TransportMode: TransportMode.Mixed,
                BootstrapDnsServer: "8.8.8.8",
                EnableLocalDnsProxy: false,
                LocalDnsPort: 5353,
                EnableDoh: true,
                DohEndpoint: "https://cloudflare-dns.com/dns-query",
                DnsManagementMode: DnsManagementMode.ProxyControl));
        JsonNode sbPcRoot = JsonNode.Parse(sbProxyCtrl)!;
        Assert.Contains(sbPcRoot["route"]!["rules"]!.AsArray(), r => r?["action"]?.GetValue<string>() == "hijack-dns");
        Assert.Equal("local-dns-proxy", sbPcRoot["dns"]!["final"]?.GetValue<string>());

        // 2. sing-box + ActiveEngine (DoH enabled) -> hijack-dns + doh-dns (NO local-dns-proxy)
        string sbEngine = SingBoxConfigGenerator.GenerateTransportConfig(
            profile,
            new SingBoxRuntimeOptions(
                TransportMode: TransportMode.Mixed,
                BootstrapDnsServer: "8.8.8.8",
                EnableLocalDnsProxy: true,
                LocalDnsPort: 5353,
                EnableDoh: true,
                DohEndpoint: "https://cloudflare-dns.com/dns-query",
                DnsManagementMode: DnsManagementMode.ActiveEngine));
        JsonNode sbEngRoot = JsonNode.Parse(sbEngine)!;
        Assert.Contains(sbEngRoot["route"]!["rules"]!.AsArray(), r => r?["action"]?.GetValue<string>() == "hijack-dns");
        Assert.Equal("doh-dns", sbEngRoot["dns"]!["final"]?.GetValue<string>());
        Assert.DoesNotContain(sbEngRoot["dns"]!["servers"]!.AsArray(), s => s?["tag"]?.GetValue<string>() == "local-dns-proxy");

        // 3. xray + ProxyControl -> 127.0.0.1:5353 first
        string xrayPc = XrayConfigGenerator.GenerateTransportConfig(
            profile,
            new XrayRuntimeOptions(
                TransportMode: TransportMode.Mixed,
                BootstrapDnsServer: "8.8.8.8",
                EnableLocalDnsProxy: false,
                LocalDnsPort: 5353,
                EnableDoh: true,
                DohEndpoint: "https://cloudflare-dns.com/dns-query",
                DnsManagementMode: DnsManagementMode.ProxyControl));
        JsonArray xrayPcServers = JsonNode.Parse(xrayPc)!["dns"]!["servers"]!.AsArray();
        Assert.Equal("127.0.0.1", xrayPcServers[0]!["address"]?.GetValue<string>());
        Assert.Equal(5353, xrayPcServers[0]!["port"]?.GetValue<int>());

        // 4. xray + ActiveEngine (DoH enabled) -> https+local:// first (NO 127.0.0.1)
        string xrayEng = XrayConfigGenerator.GenerateTransportConfig(
            profile,
            new XrayRuntimeOptions(
                TransportMode: TransportMode.Mixed,
                BootstrapDnsServer: "8.8.8.8",
                EnableLocalDnsProxy: true,
                LocalDnsPort: 5353,
                EnableDoh: true,
                DohEndpoint: "https://cloudflare-dns.com/dns-query",
                DnsManagementMode: DnsManagementMode.ActiveEngine));
        JsonArray xrayEngServers = JsonNode.Parse(xrayEng)!["dns"]!["servers"]!.AsArray();
        Assert.Contains("https+local://cloudflare-dns.com/dns-query", xrayEngServers[0]!.GetValue<string>(), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(xrayEngServers, s => s is JsonObject o && o["address"]?.GetValue<string>() == "127.0.0.1");
    }

    [Fact]
    public void UiPolicySynchronizer_MapsThreeDnsModes_Correctly()
    {
        var sync = new UiPolicySynchronizer();
        var baseDoc = PolicyDocument.CreateEmpty();
        var input = new UiPolicySyncInput(
            SelectedFirewallMode: FirewallMode.Normal,
            RoutingMode: ProxyRoutingMode.Mixed,
            LocalProxyPort: 8000,
            UseImmediateRuleReapplyV350: false,
            ActiveCoreEngine: CoreEngineKind.SingBox,
            LocalDnsPort: 5353);

        // 1. Master toggle OFF -> System
        var systemCfg = new AppConfig
        {
            EnableDnsProtection = false,
            DnsManager = DnsManagementMode.ActiveEngine,
            DnsHost = "8.8.4.4",
            EnableDoh = true,
            DohEndpoint = "https://dns.google/dns-query"
        };
        PolicyDocument systemDoc = sync.BuildPolicyDocumentFromUi(baseDoc, systemCfg, Array.Empty<ProxyItem>(), input);
        Assert.Equal(DnsManagementMode.System, systemDoc.DnsManagementMode);
        Assert.False(systemDoc.EnableLocalDnsProxy);
        Assert.False(systemDoc.EnableDoh);
        Assert.Null(systemDoc.DohEndpoint);
        Assert.True(IPAddress.TryParse(systemDoc.BootstrapDnsServer, out _));

        // 2. Master toggle ON + ProxyControl
        var pcCfg = new AppConfig
        {
            EnableDnsProtection = true,
            DnsManager = DnsManagementMode.ProxyControl,
            DnsHost = "8.8.4.4",
            EnableDoh = true,
            AutoDetectDohEndpoint = false,
            DohEndpoint = "https://dns.google/dns-query"
        };
        PolicyDocument pcDoc = sync.BuildPolicyDocumentFromUi(baseDoc, pcCfg, Array.Empty<ProxyItem>(), input);
        Assert.Equal(DnsManagementMode.ProxyControl, pcDoc.DnsManagementMode);
        Assert.True(pcDoc.EnableLocalDnsProxy);
        Assert.True(pcDoc.EnableDoh);
        Assert.Equal("8.8.4.4", pcDoc.BootstrapDnsServer);
        Assert.Equal("https://dns.google/dns-query", pcDoc.DohEndpoint);

        // 3. Master toggle ON + ActiveEngine (Xray)
        var engCfg = new AppConfig
        {
            EnableDnsProtection = true,
            DnsManager = DnsManagementMode.ActiveEngine,
            DnsHost = "1.1.1.1",
            EnableDoh = true,
            AutoDetectDohEndpoint = false,
            DohEndpoint = "https://cloudflare-dns.com/dns-query"
        };
        PolicyDocument engDoc = sync.BuildPolicyDocumentFromUi(
            baseDoc,
            engCfg,
            Array.Empty<ProxyItem>(),
            input with { ActiveCoreEngine = CoreEngineKind.Xray });
        Assert.Equal(DnsManagementMode.ActiveEngine, engDoc.DnsManagementMode);
        Assert.False(engDoc.EnableLocalDnsProxy);
        Assert.True(engDoc.EnableDoh);
        Assert.Equal(CoreEngineKind.Xray, engDoc.ActiveCore);
        Assert.Equal("1.1.1.1", engDoc.BootstrapDnsServer);
        Assert.Equal("https://cloudflare-dns.com/dns-query", engDoc.DohEndpoint);
    }

    [Fact]
    public async Task SettingsService_SaveDnsAsync_PersistsDnsManager_AndAppConfigNormalizeFixesInvalidValue()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-17c-settings-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string path = Path.Combine(tempDir, "settings.json");
            var settingsSvc = new SettingsService(path);
            var cfg = new AppConfig
            {
                EnableDnsProtection = true,
                DnsManager = DnsManagementMode.ActiveEngine,
                DnsHost = "9.9.9.9"
            };
            bool saved = await settingsSvc.SaveDnsAsync(cfg);
            Assert.True(saved);

            AppSettings loaded = settingsSvc.Load(path);
            Assert.True(loaded.Config.EnableDnsProtection);
            Assert.Equal(DnsManagementMode.ActiveEngine, loaded.Config.DnsManager);
            Assert.Equal("9.9.9.9", loaded.Config.DnsHost);

            var invalid = new AppConfig { DnsManager = DnsManagementMode.System };
            Assert.Equal(DnsManagementMode.ProxyControl, AppConfig.Normalize(invalid).DnsManager);
        }
        finally
        {
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public async Task MainViewModel_DnsManagerCheckboxes_AreMutuallyExclusive_AndFollowActiveCoreLabel()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-17c-vm-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = "pcn-17c-fw-" + Guid.NewGuid().ToString("N");
        using var fwServer = new NamedPipeIpcServer(pipeName, (req, _) => Task.FromResult(IpcResponse.Ok(req.CorrelationId)));
        fwServer.Start();

        try
        {
            var store = new PolicyStore(tempDir);
            var fwClient = new NamedPipeIpcClient(pipeName, "Test", "4.0.0");
            using var coord = new PolicyCoordinator(
                store,
                fwClient,
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
            await coord.InitializeAsync();

            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                Assert.True(vm.IsProxyControlDnsManaged);
                Assert.False(vm.IsCoreEngineDnsManaged);
                Assert.Contains("sing-box", vm.ActiveDnsEngineLabel, StringComparison.OrdinalIgnoreCase);

                // Attempting to uncheck active checkbox must keep it checked (mutually exclusive)
                vm.IsProxyControlDnsManaged = false;
                Assert.True(vm.IsProxyControlDnsManaged);
                Assert.False(vm.IsCoreEngineDnsManaged);

                // Selecting ActiveEngine unchecks ProxyControl
                vm.IsCoreEngineDnsManaged = true;
                Assert.False(vm.IsProxyControlDnsManaged);
                Assert.True(vm.IsCoreEngineDnsManaged);

                // Attempting to uncheck ActiveEngine keeps it checked
                vm.IsCoreEngineDnsManaged = false;
                Assert.True(vm.IsCoreEngineDnsManaged);
                Assert.False(vm.IsProxyControlDnsManaged);

                // Switching active core updates the second checkbox label
                vm.ActiveCoreEngine = CoreEngineKind.Xray;
                Assert.Contains("Xray", vm.ActiveDnsEngineLabel, StringComparison.OrdinalIgnoreCase);

                // Enabling DNS protection in ActiveEngine mode builds policy with DnsManagementMode.ActiveEngine
                vm.IsDnsProtectionEnabled = true;
                PolicyDocument doc = vm.BuildPolicyDocumentFromUi(
                    PolicyDocument.CreateEmpty(),
                    new AppConfig
                    {
                        EnableDnsProtection = true,
                        DnsManager = DnsManagementMode.ActiveEngine,
                        DnsHost = "1.1.1.1",
                        EnableDoh = true,
                        AutoDetectDohEndpoint = false,
                        DohEndpoint = "https://cloudflare-dns.com/dns-query"
                    },
                    new List<ProxyItem>());
                Assert.Equal(DnsManagementMode.ActiveEngine, doc.DnsManagementMode);
                Assert.False(doc.EnableLocalDnsProxy);
                Assert.True(doc.EnableDoh);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            await fwServer.StopAsync();
            TryDeleteDir(tempDir);
        }
    }

    [Fact]
    public void MainWindowXaml_InnerDnsManagerCheckboxes_AreInsideMasterToggleVisibilityBlock()
    {
        string root = FindRepoRoot();
        string xaml = File.ReadAllText(Path.Combine(root, "ProxyControl", "MainWindow.xaml"));

        int detailsPanelIdx = xaml.IndexOf("Visibility=\"{Binding IsDnsProtectionEnabled, Converter={StaticResource BoolToVis}}\"", StringComparison.Ordinal);
        int pcCheckboxIdx = xaml.IndexOf("IsChecked=\"{Binding IsProxyControlDnsManaged}\"", StringComparison.Ordinal);
        int engineCheckboxIdx = xaml.IndexOf("IsChecked=\"{Binding IsCoreEngineDnsManaged}\"", StringComparison.Ordinal);
        int nextSectionIdx = xaml.IndexOf("Section 4: Data & Backup", StringComparison.Ordinal);

        Assert.True(detailsPanelIdx >= 0, "Expected DNS details panel bound to IsDnsProtectionEnabled.");
        Assert.True(pcCheckboxIdx > detailsPanelIdx && pcCheckboxIdx < nextSectionIdx, "ProxyControl DNS checkbox must be inside master toggle visibility block.");
        Assert.True(engineCheckboxIdx > detailsPanelIdx && engineCheckboxIdx < nextSectionIdx, "ActiveEngine DNS checkbox must be inside master toggle visibility block.");
    }

    private static string FindRepoRoot()
    {
        string? dir = AppContext.BaseDirectory;
        for (int i = 0; i < 8 && !string.IsNullOrEmpty(dir); i++)
        {
            if (File.Exists(Path.Combine(dir, "Directory.Build.props")) && Directory.Exists(Path.Combine(dir, "ProxyControl")))
            {
                return dir;
            }
            dir = Directory.GetParent(dir)?.FullName;
        }
        throw new DirectoryNotFoundException("Could not locate ProxyControl repo root.");
    }

    [Fact]
    public void UiPolicySynchronizer_ToCoreGenerators_EndToEnd_SystemMode_NeverInterceptsDns()
    {
        var sync = new UiPolicySynchronizer();
        var profile = CreateTestProfile();
        var config = new AppConfig
        {
            EnableDnsProtection = false,
            DnsManager = DnsManagementMode.ActiveEngine,
            DnsHost = "8.8.4.4",
            EnableDoh = true,
            DohEndpoint = "https://dns.google/dns-query"
        };
        var input = new UiPolicySyncInput(
            SelectedFirewallMode: FirewallMode.Normal,
            RoutingMode: ProxyRoutingMode.Mixed,
            LocalProxyPort: 8000,
            UseImmediateRuleReapplyV350: false,
            ActiveCoreEngine: CoreEngineKind.SingBox,
            LocalDnsPort: 5353);

        PolicyDocument doc = sync.BuildPolicyDocumentFromUi(PolicyDocument.CreateEmpty(), config, Array.Empty<ProxyItem>(), input);

        string sbJson = SingBoxConfigGenerator.GenerateTransportConfig(
            profile,
            new SingBoxRuntimeOptions(
                TransportMode: doc.GlobalTransportMode,
                BootstrapDnsServer: doc.BootstrapDnsServer,
                EnableLocalDnsProxy: doc.EnableLocalDnsProxy,
                LocalDnsPort: doc.LocalDnsPort,
                EnableDoh: doc.EnableDoh,
                DohEndpoint: doc.DohEndpoint,
                DnsManagementMode: doc.DnsManagementMode),
            doc);
        JsonNode sbRoot = JsonNode.Parse(sbJson)!;
        Assert.DoesNotContain(sbRoot["route"]!["rules"]!.AsArray(), r =>
            string.Equals(r?["action"]?.GetValue<string>(), "hijack-dns", StringComparison.OrdinalIgnoreCase));
        Assert.Equal("local-resolver", sbRoot["dns"]!["final"]?.GetValue<string>());

        string xrayJson = XrayConfigGenerator.GenerateTransportConfig(
            profile,
            new XrayRuntimeOptions(
                TransportMode: doc.GlobalTransportMode,
                BootstrapDnsServer: doc.BootstrapDnsServer,
                EnableLocalDnsProxy: doc.EnableLocalDnsProxy,
                LocalDnsPort: doc.LocalDnsPort,
                EnableDoh: doc.EnableDoh,
                DohEndpoint: doc.DohEndpoint,
                DnsManagementMode: doc.DnsManagementMode),
            doc with { ActiveCore = CoreEngineKind.Xray });
        Assert.Null(JsonNode.Parse(xrayJson)!["dns"]);
    }

    private static void TryDeleteDir(string path)
    {
        if (!Directory.Exists(path)) return;
        try
        {
            Directory.Delete(path, true);
        }
        catch (IOException ex)
        {
            System.Diagnostics.Trace.WriteLine($"[Ticket17cDnsThreeModeTests] Cleanup skipped for '{path}': {ex.Message}");
        }
        catch (UnauthorizedAccessException ex)
        {
            System.Diagnostics.Trace.WriteLine($"[Ticket17cDnsThreeModeTests] Cleanup access denied for '{path}': {ex.Message}");
        }
    }

    private sealed class FakeLifecycleOps : ILifecycleSystemOperations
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
        public Task<ExitWfpPromptResult> ShowWfpExitPromptAsync(CancellationToken cancellationToken = default) => Task.FromResult(new ExitWfpPromptResult(ExitWfpChoice.DisableWfpAndExit));
        public Task<bool> ShowWfpCleanupFailurePromptAsync(string sanitizedError, CancellationToken cancellationToken = default) => Task.FromResult(false);
        public void ShutdownApplication() { }
        public bool RestartAsAdmin() => true;
        public Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default) => Task.FromResult("Running");
    }
}
