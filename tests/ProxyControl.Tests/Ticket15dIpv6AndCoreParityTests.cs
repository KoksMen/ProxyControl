using System.Net;
using System.Net.Sockets;
using System.Text.Json.Nodes;
using ProxyControl.Contracts;
using ProxyControl.Cores;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Migrations;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Policy;
using ProxyControl.Services;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Ticket15dIpv6AndCoreParityTests
{
    [Fact]
    public void Defaults_DisableIpv6Dns_IsTrue_InAppConfig_PolicyDocument_And_LegacyMigration()
    {
        var appConfig = new AppConfig();
        Assert.True(appConfig.DisableIpv6Dns);

        PolicyDocument emptyPolicy = PolicyDocument.CreateEmpty();
        Assert.True(emptyPolicy.DisableIpv6Dns);

        string tempRoot = Path.Combine(Path.GetTempPath(), $"pcn-15d-mig-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        try
        {
            string sourcePath = Path.Combine(tempRoot, "settings.json");
            string backupDir = Path.Combine(tempRoot, "backups");
            File.WriteAllText(sourcePath, """
                {
                  "CurrentMode": 0,
                  "Proxies": [
                    { "Id": "p1", "Name": "Main", "Type": 2, "IpAddress": "127.0.0.1", "Port": 1080, "IsEnabled": true }
                  ]
                }
                """);

            MigrationDryRunReport report = ProxyControlMigrator.DryRun(sourcePath, backupDir);
            Assert.True(report.ProposedPolicy.DisableIpv6Dns);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                foreach (string file in Directory.GetFiles(tempRoot, "*", SearchOption.AllDirectories))
                {
                    File.SetAttributes(file, FileAttributes.Normal);
                }
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Theory]
    [InlineData(FirewallMode.Normal)]
    [InlineData(FirewallMode.AllowOutgoing)]
    [InlineData(FirewallMode.BlockAll)]
    public void WfpFilterPlanCompiler_ActiveModes_BlockExternalOutboundIpv6_AboveAllowAndSystemExceptions(FirewallMode mode)
    {
        var plan = new FirewallPlanDto
        {
            Generation = 1,
            ProtectionMode = mode,
            Rules = new List<FirewallRuleEntryDto>
            {
                new()
                {
                    RuleId = "allow-app",
                    ScopeKind = FirewallRuleScopeKind.App,
                    AppPathOrId = @"C:\Apps\browser.exe",
                    DestinationPattern = "*",
                    Action = FirewallRuleAction.Allow,
                    Direction = TrafficDirection.Outbound
                }
            }
        };

        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);

        Assert.Contains(compiled.Filters, f =>
            f.Layer == WfpLayerKind.AleAuthConnectV6
            && f.Action == FirewallRuleAction.Block
            && f.AppPath == null
            && f.RemoteAddress == "2000::"
            && f.RemotePrefixLength == 3
            && f.Weight > WfpFilterPlanCompiler.WeightAllowRule
            && f.Weight > WfpFilterPlanCompiler.WeightSystemException
            && f.Weight > WfpFilterPlanCompiler.WeightLanOnlyAllowOverride);

        Assert.Contains(compiled.Filters, f =>
            f.Layer == WfpLayerKind.OutboundIcmpErrorV6
            && f.Action == FirewallRuleAction.Block
            && f.RemoteAddress == "2000::"
            && f.RemotePrefixLength == 3
            && f.Weight > WfpFilterPlanCompiler.WeightAllowRule);
    }

    [Fact]
    public void WfpFilterPlanCompiler_DisabledMode_EmitsZeroFilters_IncludingNoExternalIpv6Block()
    {
        var plan = new FirewallPlanDto
        {
            Generation = 1,
            ProtectionMode = FirewallMode.Disabled
        };

        WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);
        Assert.Empty(compiled.Filters);
    }

    [Fact]
    public async Task XrayConfigGenerator_IncludesDnsAndDoh_StrictIpv4Mode_And_PassesCliCheck()
    {
        var profile = new ProxyProfile(
            ProfileId: "p1",
            Name: "TestVless",
            Protocol: ProfileProtocol.VLess,
            Host: "203.0.113.10",
            Port: 443,
            IsEnabled: true,
            Password: Guid.NewGuid().ToString(),
            Encryption: "none",
            UseTls: true);

        // 1. DoH + strict IPv4
        string dohJson = XrayConfigGenerator.GenerateTransportConfig(
            profile,
            new XrayRuntimeOptions(
                TransportMode: TransportMode.Mixed,
                Ipv4OnlyDns: true,
                BootstrapDnsServer: "8.8.8.8",
                EnableDoh: true,
                DohEndpoint: "https://cloudflare-dns.com/dns-query"));

        JsonNode? dohRoot = JsonNode.Parse(dohJson);
        Assert.NotNull(dohRoot?["dns"]);
        Assert.Equal("UseIPv4", dohRoot!["dns"]!["queryStrategy"]?.GetValue<string>());
        JsonArray dohServers = dohRoot["dns"]!["servers"]!.AsArray();
        Assert.Contains(dohServers, s => s?.ToString().Contains("https+local://cloudflare-dns.com/dns-query", StringComparison.OrdinalIgnoreCase) == true);
        Assert.Contains(dohServers, s => s?.ToString().Contains("8.8.8.8", StringComparison.OrdinalIgnoreCase) == true);

        JsonNode? directOutbound = dohRoot["outbounds"]!.AsArray().FirstOrDefault(o => o?["tag"]?.GetValue<string>() == "direct");
        Assert.Equal("UseIPv4", directOutbound?["settings"]?["domainStrategy"]?.GetValue<string>());

        Assert.Contains(dohRoot["routing"]!["rules"]!.AsArray(), r =>
            r?["outboundTag"]?.GetValue<string>() == "block"
            && r["ip"]?.AsArray().Any(ip => ip?.GetValue<string>() == "2000::/3") == true);

        // 2. Local DNS Proxy + prefer IPv4
        string localDnsJson = XrayConfigGenerator.GenerateTransportConfig(
            profile,
            new XrayRuntimeOptions(
                TransportMode: TransportMode.ProxyOnly,
                Ipv4OnlyDns: false,
                BootstrapDnsServer: "1.1.1.1",
                EnableLocalDnsProxy: true,
                LocalDnsPort: 5353));

        JsonNode? localRoot = JsonNode.Parse(localDnsJson);
        Assert.Equal("UseIPv4v6", localRoot?["dns"]?["queryStrategy"]?.GetValue<string>());
        JsonArray localServers = localRoot!["dns"]!["servers"]!.AsArray();
        Assert.Contains(localServers, s =>
            s is JsonObject obj
            && obj["address"]?.GetValue<string>() == "127.0.0.1"
            && obj["port"]?.GetValue<int>() == 5353);

        // 3. Real xray.exe CLI validation
        string? xrayExe = EssentialRuleConventions.FindCoreExecutable("xray.exe");
        Assert.NotNull(xrayExe);
        var mgr = new CoreProcessManager(new InMemoryDiagnosticSink());
        CliConfigValidationResult check1 = await mgr.ValidateConfigViaCliAsync(CoreEngineKind.Xray, xrayExe!, dohJson, "15d-xray-doh");
        Assert.True(check1.IsValid, check1.SanitizedOutput);
        CliConfigValidationResult check2 = await mgr.ValidateConfigViaCliAsync(CoreEngineKind.Xray, xrayExe!, localDnsJson, "15d-xray-localdns");
        Assert.True(check2.IsValid, check2.SanitizedOutput);

        // 4. sing-box strict IPv4 also blocks external IPv6 CIDR
        string sbJson = SingBoxConfigGenerator.GenerateTransportConfig(
            profile,
            new SingBoxRuntimeOptions(TransportMode: TransportMode.Mixed, Ipv4OnlyDns: true));
        JsonNode? sbRoot = JsonNode.Parse(sbJson);
        Assert.Contains(sbRoot!["route"]!["rules"]!.AsArray(), r =>
            r?["outbound"]?.GetValue<string>() == "block"
            && r["ip_cidr"]?.AsArray().Any(ip => ip?.GetValue<string>() == "2000::/3") == true);

        string? sbExe = EssentialRuleConventions.FindCoreExecutable("sing-box.exe");
        Assert.NotNull(sbExe);
        CliConfigValidationResult sbCheck = await mgr.ValidateConfigViaCliAsync(CoreEngineKind.SingBox, sbExe!, sbJson, "15d-sb-ipv4");
        Assert.True(sbCheck.IsValid, sbCheck.SanitizedOutput);
    }

    [Theory]
    [InlineData(CoreEngineKind.SingBox)]
    [InlineData(CoreEngineKind.Xray)]
    public void DualCore_ManualConflictWinners_DropsLoserBlockRule_AcrossSameAndCrossDirection(CoreEngineKind core)
    {
        var profile = new ProxyProfile(
            ProfileId: "p1",
            Name: "TestVless",
            Protocol: ProfileProtocol.VLess,
            Host: "203.0.113.10",
            Port: 443,
            IsEnabled: true,
            Password: Guid.NewGuid().ToString(),
            Encryption: "none",
            UseTls: true);

        // Cross-direction conflict: r-block (Outbound) vs r-proxy (Both), ManualConflictWinners selects r-proxy
        var rBlock = new PolicyRule(
            "r-block",
            RuleScopeKind.Global,
            null,
            DestinationMatchKind.ExactDomain,
            "allowed-by-winner.example",
            new RouteDecision(RouteAction.Block),
            Direction: TrafficDirection.Outbound);

        var rProxy = new PolicyRule(
            "r-proxy",
            RuleScopeKind.Global,
            null,
            DestinationMatchKind.ExactDomain,
            "allowed-by-winner.example",
            new RouteDecision(RouteAction.Proxy, "p1"),
            Direction: TrafficDirection.Both);

        // Unresolved duplicate conflict: r-dup-1 (Direct) vs r-dup-2 (Proxy) with NO manual winner -> must emit block
        var rDup1 = new PolicyRule(
            "r-dup-1",
            RuleScopeKind.Global,
            null,
            DestinationMatchKind.ExactDomain,
            "unresolved-conflict.example",
            new RouteDecision(RouteAction.Direct));
        var rDup2 = new PolicyRule(
            "r-dup-2",
            RuleScopeKind.Global,
            null,
            DestinationMatchKind.ExactDomain,
            "unresolved-conflict.example",
            new RouteDecision(RouteAction.Proxy, "p1"));

        string conflictKey = PolicyEvaluator.BuildConflictKey(RuleScopeKind.Global, null, new[] { "r-block", "r-proxy" });
        PolicyDocument policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Normal,
            ActiveCore = core,
            DefaultProxyProfileId = "p1",
            Profiles = new[] { profile },
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-app", RuleScopeKind.App, @"C:\Apps\app.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[] { rBlock, rProxy, rDup1, rDup2 },
            Rules = new[] { rBlock, rProxy, rDup1, rDup2 },
            ManualConflictWinners = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                [conflictKey] = "r-proxy"
            }
        };

        // PolicyEvaluator must honor ManualConflictWinners even for cross-direction rules
        var evaluator = new PolicyEvaluator(policy);
        PolicyEvaluationResult evalWinner = evaluator.Evaluate(new ConnectionQuery(@"C:\Apps\app.exe", "allowed-by-winner.example"));
        Assert.Equal(RouteAction.Proxy, evalWinner.Action);
        Assert.Equal("r-proxy", evalWinner.WinningRuleId);

        if (core == CoreEngineKind.SingBox)
        {
            string json = SingBoxConfigGenerator.GenerateMultiProfileTransportConfig(
                new[] { profile },
                new SingBoxRuntimeOptions(TransportMode: TransportMode.Mixed),
                policy,
                "p1");
            JsonArray rules = JsonNode.Parse(json)!["route"]!["rules"]!.AsArray();

            Assert.DoesNotContain(rules, r =>
                r?["outbound"]?.GetValue<string>() == "block"
                && r["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "allowed-by-winner.example") == true);
            Assert.Contains(rules, r =>
                r?["outbound"]?.GetValue<string>() == "proxy"
                && r["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "allowed-by-winner.example") == true);
            Assert.Contains(rules, r =>
                r?["outbound"]?.GetValue<string>() == "block"
                && r["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "unresolved-conflict.example") == true);
        }
        else
        {
            string json = XrayConfigGenerator.GenerateMultiProfileTransportConfig(
                new[] { profile },
                new XrayRuntimeOptions(TransportMode: TransportMode.Mixed),
                policy,
                "p1");
            JsonArray rules = JsonNode.Parse(json)!["routing"]!["rules"]!.AsArray();

            Assert.DoesNotContain(rules, r =>
                r?["outboundTag"]?.GetValue<string>() == "block"
                && r["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "full:allowed-by-winner.example") == true);
            Assert.Contains(rules, r =>
                r?["outboundTag"]?.GetValue<string>() == "proxy"
                && r["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "full:allowed-by-winner.example") == true);
            Assert.Contains(rules, r =>
                r?["outboundTag"]?.GetValue<string>() == "block"
                && r["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "full:unresolved-conflict.example") == true);
        }
    }

    [Fact]
    public async Task PolicyCoordinator_EvaluateDomainAction_RespectsProtectionMode_And_ManualConflictWinners()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-15d-coord-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var rBlock = new PolicyRule(
                "r-dns-block",
                RuleScopeKind.Global,
                null,
                DestinationMatchKind.ExactDomain,
                "winner.example",
                new RouteDecision(RouteAction.Block));
            var rDirect = new PolicyRule(
                "r-dns-direct",
                RuleScopeKind.Global,
                null,
                DestinationMatchKind.ExactDomain,
                "winner.example",
                new RouteDecision(RouteAction.Direct));
            var rFwBlock = new PolicyRule(
                "fw-global-block",
                RuleScopeKind.Global,
                null,
                DestinationMatchKind.ExactDomain,
                "fwblocked.example",
                new RouteDecision(RouteAction.Block));

            string conflictKey = PolicyEvaluator.BuildConflictKey(RuleScopeKind.Global, null, new[] { "r-dns-block", "r-dns-direct" });
            var basePolicy = PolicyDocument.CreateEmpty() with
            {
                ProtectionMode = FirewallProtectionMode.Normal,
                Rules = new[] { rBlock, rDirect, rFwBlock },
                ManualConflictWinners = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                {
                    [conflictKey] = "r-dns-direct"
                }
            };

            string pipeName = "pcn-15d-fw-" + Guid.NewGuid().ToString("N");
            using var fwServer = new NamedPipeIpcServer(
                pipeName,
                (req, _) => Task.FromResult(IpcResponse.Ok(req.CorrelationId)));
            fwServer.Start();
            var store = new PolicyStore(tempDir);
            var fwClient = new NamedPipeIpcClient(pipeName, "TestCaller", "1.0");
            using var coord = new PolicyCoordinator(store, fwClient, new InMemoryDiagnosticSink())
            {
                SkipCoreCliValidationForTest = true
            };

            // 1. Normal mode: ManualConflictWinners lets winner.example resolve (Direct), while fwblocked.example is blocked
            await coord.SaveDraftAsync(basePolicy, "15d-normal-draft", CancellationToken.None);
            await coord.ApplyAndRestartAsync("15d-normal", false, CancellationToken.None);
            Assert.Equal(RouteAction.Direct, coord.EvaluateDomainAction("winner.example"));
            Assert.Equal(RouteAction.Block, coord.EvaluateDomainAction("fwblocked.example"));

            // 2. BlockAll mode: all domains blocked at DNS coordinator
            await coord.SaveDraftAsync(basePolicy with { ProtectionMode = FirewallProtectionMode.BlockAll }, "15d-blockall-draft", CancellationToken.None);
            await coord.ApplyAndRestartAsync("15d-blockall", false, CancellationToken.None);
            Assert.Equal(RouteAction.Block, coord.EvaluateDomainAction("winner.example"));
            Assert.Equal(RouteAction.Block, coord.EvaluateDomainAction("any.example"));

            // 3. Disabled mode: FireWall-scoped block is inactive
            await coord.SaveDraftAsync(basePolicy with { ProtectionMode = FirewallProtectionMode.Disabled }, "15d-disabled-draft", CancellationToken.None);
            await coord.ApplyAndRestartAsync("15d-disabled", false, CancellationToken.None);
            Assert.Equal(RouteAction.Direct, coord.EvaluateDomainAction("fwblocked.example"));
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                try
                {
                    Directory.Delete(tempDir, recursive: true);
                }
                catch (IOException)
                {
                    // SQLite traffic.db handle may linger briefly after test teardown
                }
            }
        }
    }

    [Fact]
    public async Task TcpProxyService_Socks5Connect_DoesNotResolveDomainViaSystemDnsBeforePolicy()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-15d-socks-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = "pcn-15d-socks-fw-" + Guid.NewGuid().ToString("N");
        using var fwServer = new NamedPipeIpcServer(
            pipeName,
            (req, _) => Task.FromResult(IpcResponse.Ok(req.CorrelationId)));
        fwServer.Start();
        try
        {
            var store = new PolicyStore(tempDir);
            var fwClient = new NamedPipeIpcClient(pipeName, "TestCaller", "1.0");
            using var coord = new PolicyCoordinator(store, fwClient, new InMemoryDiagnosticSink())
            {
                SkipCoreCliValidationForTest = true
            };

            var policy = PolicyDocument.CreateEmpty() with
            {
                ProtectionMode = FirewallProtectionMode.Normal
            };
            await coord.SaveDraftAsync(policy, "15d-socks-draft", CancellationToken.None);
            await coord.ApplyAndRestartAsync("15d-socks-apply", false, CancellationToken.None);

            int dnsLookupCount = 0;
            var monitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
            var proxy = new TcpProxyService(monitor)
            {
                BindAddress = IPAddress.Loopback,
                LocalPort = 0,
                EnableSystemProxyManagement = false,
                PidLookupOverride = _ => Task.FromResult(0),
                ProcessIdentityOverride = _ => ("Unknown", string.Empty),
                DnsLookupOverride = (_, _) =>
                {
                    Interlocked.Increment(ref dnsLookupCount);
                    return Task.FromResult(Array.Empty<IPAddress>());
                }
            };
            proxy.AttachCoordinator(coord);
            proxy.UpdateConfig(new AppConfig { LocalProxyPort = 0, IsSystemProxyEnabled = false }, new List<ProxyItem>());
            proxy.Start();
            try
            {
                using var socksClient = new TcpClient();
                await socksClient.ConnectAsync(IPAddress.Loopback, proxy.ListeningPort);
                using NetworkStream ss = socksClient.GetStream();

                // SOCKS5 greeting (no auth)
                await ss.WriteAsync(new byte[] { 0x05, 0x01, 0x00 });
                byte[] greeting = new byte[2];
                Assert.Equal(2, await ss.ReadAsync(greeting));
                Assert.Equal(0x00, greeting[1]);

                // SOCKS5 CONNECT to domain target (ATYP=0x03)
                byte[] hostBytes = System.Text.Encoding.ASCII.GetBytes("nonexistent-15d-leak-test.invalid");
                var req = new byte[4 + 1 + hostBytes.Length + 2];
                req[0] = 0x05;
                req[1] = 0x01; // CONNECT
                req[2] = 0x00;
                req[3] = 0x03; // Domain
                req[4] = (byte)hostBytes.Length;
                Buffer.BlockCopy(hostBytes, 0, req, 5, hostBytes.Length);
                req[^2] = 0x01;
                req[^1] = 0xBB; // 443
                await ss.WriteAsync(req);

                byte[] reply = new byte[10];
                int read = await ss.ReadAsync(reply).AsTask().WaitAsync(TimeSpan.FromSeconds(3));
                Assert.Equal(10, read);
                Assert.Equal(0x02, reply[1]); // Blocked by Normal mode (Unknown PID)
                Assert.Equal(0, Volatile.Read(ref dnsLookupCount));
            }
            finally
            {
                proxy.Stop();
            }
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                try
                {
                    Directory.Delete(tempDir, recursive: true);
                }
                catch (IOException)
                {
                    // SQLite traffic.db handle may linger briefly after test teardown
                }
            }
        }
    }
}
