using System.Text.Json;
using ProxyControl.Contracts;
using ProxyControl.Cores;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Network.Service;
using Xunit;

namespace ProxyControl.Tests;

public sealed class UnifiedCoreRoutingTests
{
    [Fact]
    public async Task XrayConfigGenerator_Compiles_PolicyRules_BlockOverlays_PerProfileAuth_And_PassesCliCheck()
    {
        var profiles = new[]
        {
            new ProxyProfile("p-http", "LocalHTTP", ProfileProtocol.Https, "proxy1.example.invalid", 8443, Username: "u1", Password: "pw1", UseTls: true),
            new ProxyProfile("p-vless", "SubVLESS", ProfileProtocol.VLess, "vless.example.invalid", 443,
                Password: "00000000-0000-0000-0000-000000000002",
                Security: new StreamSecuritySettings(StreamSecurityKind.Tls, ServerName: "vless.example.invalid"))
        };

        var policy = new PolicyDocument(
            SchemaVersion: 1,
            Generation: 1,
            PolicyId: "pol-xray-test",
            ProtectionMode: FirewallProtectionMode.AllowOutgoing,
            GlobalTransportMode: TransportMode.Mixed,
            GlobalDefaultRoute: new RouteDecision(RouteAction.Direct),
            Profiles: profiles,
            Groups: Array.Empty<PolicyGroup>(),
            Apps: Array.Empty<AppPolicyEntry>(),
            Rules: new[]
            {
                new PolicyRule("r-proxy", RuleScopeKind.Global, null, DestinationMatchKind.WildcardDomain, "*.blocked-site.example", new RouteDecision(RouteAction.Proxy, "p-vless"), IsEnabled: true),
                new PolicyRule("r-block", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "ads.example", new RouteDecision(RouteAction.Block), IsEnabled: true)
            },
            BlockOverlays: new[]
            {
                new BlockOverlayEntry("ov-1", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "malware.example", DateTimeOffset.UtcNow, "Blocked")
            },
            DefaultProxyProfileId: "p-vless",
            ActiveCore: CoreEngineKind.Xray);

        string xrayJson = XrayConfigGenerator.GenerateMultiProfileTransportConfig(
            profiles,
            new XrayRuntimeOptions(TransportMode: TransportMode.Mixed, LocalSocksPort: 10809, LocalHttpPort: 10810),
            policy,
            defaultProfileId: "p-vless");

        using JsonDocument doc = JsonDocument.Parse(xrayJson);
        JsonElement root = doc.RootElement;

        // Default profile "p-vless" must be outbound tag "proxy"
        JsonElement firstOutbound = root.GetProperty("outbounds")[0];
        Assert.Equal("proxy", firstOutbound.GetProperty("tag").GetString());
        Assert.Equal("vless", firstOutbound.GetProperty("protocol").GetString());

        // Second profile "p-http" must be "proxy-p-http" with TLS streamSettings
        JsonElement secondOutbound = root.GetProperty("outbounds")[1];
        Assert.Equal("proxy-p-http", secondOutbound.GetProperty("tag").GetString());
        Assert.Equal("tls", secondOutbound.GetProperty("streamSettings").GetProperty("security").GetString());

        // Multi-profile socks-in must have password auth and accounts
        JsonElement socksIn = root.GetProperty("inbounds").EnumerateArray().First(i => i.GetProperty("tag").GetString() == "socks-in");
        Assert.Equal("password", socksIn.GetProperty("settings").GetProperty("auth").GetString());
        Assert.Equal(2, socksIn.GetProperty("settings").GetProperty("accounts").GetArrayLength());

        // Routing rules must include BlockOverlay, per-profile user routing, WhiteList proxy rule, and final direct rule
        var rules = root.GetProperty("routing").GetProperty("rules").EnumerateArray().ToList();
        Assert.Contains(rules, r => r.GetProperty("outboundTag").GetString() == "block"
            && r.TryGetProperty("domain", out var d) && d.EnumerateArray().Any(x => x.GetString() == "full:malware.example"));
        Assert.Contains(rules, r => r.GetProperty("outboundTag").GetString() == "proxy-p-http"
            && r.TryGetProperty("user", out var u) && u.EnumerateArray().Any(x => x.GetString() == "p-http"));
        Assert.Contains(rules, r => r.GetProperty("outboundTag").GetString() == "proxy"
            && r.TryGetProperty("domain", out var d) && d.EnumerateArray().Any(x => x.GetString() == "domain:blocked-site.example"));
        Assert.Equal("direct", rules[^1].GetProperty("outboundTag").GetString());

        // Validate against real xray.exe
        string? xrayExe = FindCoreExe("xray.exe");
        Assert.NotNull(xrayExe);
        {
            var mgr = new CoreProcessManager(new InMemoryDiagnosticSink());
            CliConfigValidationResult res = await mgr.ValidateConfigViaCliAsync(CoreEngineKind.Xray, xrayExe!, xrayJson, "test-xray");
            Assert.True(res.IsValid, res.SanitizedOutput);
        }
    }

    [Fact]
    public async Task SingBoxConfigGenerator_MixedMode_Includes_ProxyControlBypass_And_PassesCliCheck()
    {
        var profiles = new[]
        {
            new ProxyProfile("p1", "HTTP-1", ProfileProtocol.Http, "127.0.0.1", 8888),
            new ProxyProfile("p2", "VLESS-1", ProfileProtocol.VLess, "vless.example.invalid", 443,
                Password: "00000000-0000-0000-0000-000000000002",
                Security: new StreamSecuritySettings(StreamSecurityKind.Tls, ServerName: "vless.example.invalid"))
        };

        var policy = new PolicyDocument(
            SchemaVersion: 1,
            Generation: 1,
            PolicyId: "pol-sb-mixed",
            ProtectionMode: FirewallProtectionMode.AllowOutgoing,
            GlobalTransportMode: TransportMode.Mixed,
            GlobalDefaultRoute: new RouteDecision(RouteAction.Proxy, "p1"),
            Profiles: profiles,
            Groups: Array.Empty<PolicyGroup>(),
            Apps: Array.Empty<AppPolicyEntry>(),
            Rules: new[]
            {
                new PolicyRule("r-dir", RuleScopeKind.Global, null, DestinationMatchKind.WildcardDomain, "*.local.example", new RouteDecision(RouteAction.Direct), IsEnabled: true)
            },
            BlockOverlays: Array.Empty<BlockOverlayEntry>(),
            DefaultProxyProfileId: "p1",
            ActiveCore: CoreEngineKind.SingBox);

        string sbJson = SingBoxConfigGenerator.GenerateMultiProfileTransportConfig(
            profiles,
            new SingBoxRuntimeOptions(TransportMode: TransportMode.Mixed, LocalMixedPort: 10809),
            policy,
            defaultProfileId: "p1");

        using JsonDocument doc = JsonDocument.Parse(sbJson);
        var rules = doc.RootElement.GetProperty("route").GetProperty("rules").EnumerateArray().ToList();
        Assert.Contains(rules, r =>
            r.TryGetProperty("outbound", out var ob) && ob.GetString() == "direct"
            && r.TryGetProperty("process_name", out var pn)
            && pn.EnumerateArray().Any(x => string.Equals(x.GetString(), "ProxyControl.exe", StringComparison.OrdinalIgnoreCase)));

        string? sbExe = FindCoreExe("sing-box.exe");
        Assert.NotNull(sbExe);
        {
            var mgr = new CoreProcessManager(new InMemoryDiagnosticSink());
            CliConfigValidationResult res = await mgr.ValidateConfigViaCliAsync(CoreEngineKind.SingBox, sbExe!, sbJson, "test-sb");
            Assert.True(res.IsValid, res.SanitizedOutput);
        }
    }

    [Fact]
    public async Task SingleProfile_NormalDefaultDeny_And_LanOnlyIpv4Ipv6_PassRealCoreCliChecks()
    {
        var singleProfile = new ProxyProfile(
            "p-single",
            "SingleVLESS",
            ProfileProtocol.VLess,
            "203.0.113.10",
            443,
            Password: "00000000-0000-0000-0000-000000000002",
            Security: new StreamSecuritySettings(StreamSecurityKind.Tls, ServerName: "vless.example.invalid"));

        var policy = new PolicyDocument(
            SchemaVersion: 1,
            Generation: 1,
            PolicyId: "pol-single-normal",
            ProtectionMode: FirewallProtectionMode.Normal,
            GlobalTransportMode: TransportMode.Mixed,
            GlobalDefaultRoute: new RouteDecision(RouteAction.Proxy, "p-single"),
            Profiles: new[] { singleProfile },
            Groups: Array.Empty<PolicyGroup>(),
            Apps: Array.Empty<AppPolicyEntry>(),
            Rules: new[]
            {
                new PolicyRule("r-lan-any", RuleScopeKind.Global, null, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct, LanOnly: true), IsEnabled: true),
                new PolicyRule("r-lan-domain", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "nas.local", new RouteDecision(RouteAction.Direct, LanOnly: true), IsEnabled: true)
            },
            BlockOverlays: Array.Empty<BlockOverlayEntry>(),
            DefaultProxyProfileId: "p-single",
            ActiveCore: CoreEngineKind.SingBox);

        string sbJson = SingBoxConfigGenerator.GenerateTransportConfig(
            singleProfile,
            new SingBoxRuntimeOptions(TransportMode: TransportMode.Mixed, LocalMixedPort: 10809, InternalAuthPassword: "test-session-secret"),
            policy);

        string xrayJson = XrayConfigGenerator.GenerateTransportConfig(
            singleProfile,
            new XrayRuntimeOptions(TransportMode: TransportMode.Mixed, LocalSocksPort: 10809, LocalHttpPort: 10810, InternalAuthPassword: "test-session-secret"),
            policy with { ActiveCore = CoreEngineKind.Xray });

        string? sbExe = FindCoreExe("sing-box.exe");
        string? xrayExe = FindCoreExe("xray.exe");
        Assert.NotNull(sbExe);
        Assert.NotNull(xrayExe);

        var mgr = new CoreProcessManager(new InMemoryDiagnosticSink());
        CliConfigValidationResult sbRes = await mgr.ValidateConfigViaCliAsync(CoreEngineKind.SingBox, sbExe!, sbJson, "test-sb-single");
        Assert.True(sbRes.IsValid, sbRes.SanitizedOutput);

        CliConfigValidationResult xrayRes = await mgr.ValidateConfigViaCliAsync(CoreEngineKind.Xray, xrayExe!, xrayJson, "test-xray-single");
        Assert.True(xrayRes.IsValid, xrayRes.SanitizedOutput);
    }

    [Fact]
    public async Task CoreProcessManager_StartAsync_Throws_WhenCoreExitsImmediately()
    {
        string? sbExe = FindCoreExe("sing-box.exe");
        Assert.NotNull(sbExe);

        string badConfigPath = Path.Combine(Path.GetTempPath(), $"pcn-bad-{Guid.NewGuid():N}.json");
        await File.WriteAllTextAsync(badConfigPath, "{ invalid json");
        try
        {
            using var mgr = new CoreProcessManager(new InMemoryDiagnosticSink());
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                mgr.StartAsync(CoreEngineKind.SingBox, sbExe!, badConfigPath, "test-fail"));
            Assert.False(mgr.IsRunning);
        }
        finally
        {
            if (File.Exists(badConfigPath)) File.Delete(badConfigPath);
        }
    }

    [Fact]
    public async Task PolicyCoordinator_DefaultProxyProfileId_Selects_ExactOutbound_And_ApplyAndRestart_StartsCore()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-coord-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = "pcn-coord-fw-" + Guid.NewGuid().ToString("N");
        using var fwServer = new NamedPipeIpcServer(
            pipeName,
            (req, _) => Task.FromResult(IpcResponse.Ok(req.CorrelationId)));
        fwServer.Start();
        try
        {
            var store = new ProxyControl.Network.Service.PolicyStore(tempDir);
            var fwClient = new ProxyControl.Contracts.NamedPipeIpcClient(pipeName, "TestCaller", "1.0");
            var diagnostics = new InMemoryDiagnosticSink();
            using var coordinator = new ProxyControl.Network.Service.PolicyCoordinator(store, fwClient, diagnostics, coreInternalMixedPort: 11809);

            var profiles = new[]
            {
                new ProxyProfile("p-http", "LocalHTTP", ProfileProtocol.Http, "127.0.0.1", 8888),
                new ProxyProfile("sub-vless-2", "SubVLESS-2", ProfileProtocol.VLess, "vless.example.invalid", 443,
                    Password: "00000000-0000-0000-0000-000000000002",
                    Security: new StreamSecuritySettings(StreamSecurityKind.Tls, ServerName: "vless.example.invalid"))
            };

            var draft = new PolicyDocument(
                SchemaVersion: 1,
                Generation: 0,
                PolicyId: "pol-default-test",
                ProtectionMode: FirewallProtectionMode.AllowOutgoing,
                GlobalTransportMode: TransportMode.ProxyOnly,
                GlobalDefaultRoute: new RouteDecision(RouteAction.Proxy, "sub-vless-2"),
                Profiles: profiles,
                Groups: Array.Empty<PolicyGroup>(),
                Apps: Array.Empty<AppPolicyEntry>(),
                Rules: Array.Empty<PolicyRule>(),
                BlockOverlays: Array.Empty<BlockOverlayEntry>(),
                DefaultProxyProfileId: "sub-vless-2",
                ActiveCore: CoreEngineKind.Xray);

            await coordinator.SaveDraftAsync(draft, "test-save", CancellationToken.None);
            var (success, _, error, state) = await coordinator.ApplyAndRestartAsync("test-apply", simulateFirewallFailure: false, CancellationToken.None);

            Assert.True(success, error);
            Assert.False(state.HasPendingRestart);

            string activeConfigPath = Path.Combine(tempDir, "generated", "xray.active.json");
            Assert.True(File.Exists(activeConfigPath));
            using JsonDocument activeDoc = JsonDocument.Parse(await File.ReadAllTextAsync(activeConfigPath));
            JsonElement firstOutbound = activeDoc.RootElement.GetProperty("outbounds")[0];
            Assert.Equal("proxy", firstOutbound.GetProperty("tag").GetString());
            Assert.Equal("vless", firstOutbound.GetProperty("protocol").GetString());
        }
        finally
        {
            await fwServer.StopAsync();
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void SubscriptionImporter_ParseXrayJsonArray_Extracts_Vless_Reality_And_Xhttp_Fields()
    {
        string xraySubJson = """
        [
          {
            "remarks": "🇵🇱 АВТО - Лучший Польша",
            "outbounds": [
              {
                "protocol": "vless",
                "settings": {
                  "address": "example.invalid",
                  "encryption": "none",
                  "flow": "xtls-rprx-vision",
                  "id": "00000000-0000-0000-0000-000000000002",
                  "port": 443
                },
                "streamSettings": {
                  "network": "tcp",
                  "security": "reality",
                  "realitySettings": {
                    "fingerprint": "chrome",
                    "publicKey": "TEST_PUBKEY",
                    "serverName": "sni.example.invalid",
                    "shortId": "aecd76b30e2c",
                    "spiderX": "/"
                  }
                }
              }
            ]
          },
          {
            "remarks": "🇵🇱 Польша VLESS XHTTP TLS",
            "outbounds": [
              {
                "protocol": "vless",
                "settings": {
                  "address": "xhttp.example.invalid",
                  "encryption": "none",
                  "id": "00000000-0000-0000-0000-000000000003",
                  "port": 8443
                },
                "streamSettings": {
                  "network": "xhttp",
                  "security": "tls",
                  "tlsSettings": {
                    "alpn": ["h2", "http/1.1"],
                    "fingerprint": "firefox",
                    "serverName": "xhttp.example.invalid"
                  },
                  "xhttpSettings": {
                    "host": "cdn.example.invalid",
                    "mode": "auto",
                    "path": "/xhttp"
                  }
                }
              }
            ]
          }
        ]
        """;

        SubscriptionImportResult res = SubscriptionImporter.ApplySubscriptionPayload(PolicyDocument.CreateEmpty(), "sub-test", xraySubJson);
        Assert.True(res.Success, res.Error);
        Assert.Equal(2, res.ImportedCount);

        ProxyProfile p1 = res.ResultingPolicy.Profiles[0];
        Assert.Equal("00000000-0000-0000-0000-000000000002", p1.Password);
        Assert.Equal("xtls-rprx-vision", p1.Flow);
        Assert.Equal(StreamSecurityKind.Reality, p1.Security?.Kind);
        Assert.Equal("TEST_PUBKEY", p1.Security?.PublicKey);
        Assert.Equal("aecd76b30e2c", p1.Security?.ShortId);
        Assert.True(ProfileCoreValidator.Validate(p1, CoreEngineKind.SingBox).IsValid);
        Assert.True(ProfileCoreValidator.Validate(p1, CoreEngineKind.Xray).IsValid);

        ProxyProfile p2 = res.ResultingPolicy.Profiles[1];
        Assert.Equal("00000000-0000-0000-0000-000000000003", p2.Password);
        Assert.Equal(StreamTransportKind.XHttp, p2.Transport?.Kind);
        Assert.Equal("/xhttp", p2.Transport?.Path);
        Assert.Equal(StreamSecurityKind.Tls, p2.Security?.Kind);
        Assert.Equal("h2,http/1.1", p2.Security?.Alpn);
        Assert.True(ProfileCoreValidator.Validate(p2, CoreEngineKind.Xray).IsValid);

        // Re-importing the same subscription must preserve IsPinned and ProfileId
        PolicyDocument pinnedPolicy = res.ResultingPolicy with
        {
            Profiles = res.ResultingPolicy.Profiles.Select(p => p with { IsPinned = true }).ToArray()
        };
        SubscriptionImportResult reimport = SubscriptionImporter.ApplySubscriptionPayload(pinnedPolicy, "sub-test", xraySubJson);
        Assert.True(reimport.Success, reimport.Error);
        Assert.Equal(p1.ProfileId, reimport.ResultingPolicy.Profiles[0].ProfileId);
        Assert.True(reimport.ResultingPolicy.Profiles[0].IsPinned);
        Assert.Equal(p2.ProfileId, reimport.ResultingPolicy.Profiles[1].ProfileId);
        Assert.True(reimport.ResultingPolicy.Profiles[1].IsPinned);
    }

    [Fact]
    public async Task PolicyCoordinator_ApplyFirewallOnlyAsync_AppliesPlanWithoutRestartingCore()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-fwonly-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = $"pcn-fw-mock-{Guid.NewGuid():N}";
        using var fwServer = new NamedPipeIpcServer(
            pipeName,
            (req, _) => Task.FromResult(IpcResponse.Ok(req.CorrelationId, JsonSerializer.Serialize(new FirewallApplyResultDto
            {
                Applied = true,
                DryRunMode = true
            }, IpcFraming.JsonOptions))));
        fwServer.Start();
        try
        {
            var store = new PolicyStore(tempDir);
            var diagnostics = new InMemoryDiagnosticSink();
            var fwClient = new NamedPipeIpcClient(pipeName, "test", "1.0");
            using var coordinator = new PolicyCoordinator(store, fwClient, diagnostics, coreInternalMixedPort: 19809);

            var profiles = new[]
            {
                new ProxyProfile("sub-vless-2", "SubVLESS-2", ProfileProtocol.VLess, "vless.example.invalid", 443,
                    Password: "00000000-0000-0000-0000-000000000002",
                    Security: new StreamSecuritySettings(StreamSecurityKind.Tls, ServerName: "vless.example.invalid"))
            };

            var draft = new PolicyDocument(
                SchemaVersion: 1,
                Generation: 0,
                PolicyId: "pol-fwonly-test",
                ProtectionMode: FirewallProtectionMode.AllowOutgoing,
                GlobalTransportMode: TransportMode.ProxyOnly,
                GlobalDefaultRoute: new RouteDecision(RouteAction.Proxy, "sub-vless-2"),
                Profiles: profiles,
                Groups: Array.Empty<PolicyGroup>(),
                Apps: Array.Empty<AppPolicyEntry>(),
                Rules: Array.Empty<PolicyRule>(),
                BlockOverlays: Array.Empty<BlockOverlayEntry>(),
                DefaultProxyProfileId: "sub-vless-2",
                ActiveCore: CoreEngineKind.Xray);

            await coordinator.SaveDraftAsync(draft, "test-save-1", CancellationToken.None);
            var (initOk, _, initErr, _) = await coordinator.ApplyAndRestartAsync("test-init", simulateFirewallFailure: false, CancellationToken.None);
            Assert.True(initOk, initErr);

            // Add a firewall rule and apply via ApplyFirewallOnlyAsync
            var updatedDraft = draft with
            {
                Rules = new[]
                {
                    new PolicyRule("fw-oneclick-1", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Direct))
                }
            };
            await coordinator.SaveDraftAsync(updatedDraft, "test-save-2", CancellationToken.None);

            var (fwOk, _, fwErr, fwState) = await coordinator.ApplyFirewallOnlyAsync("test-fwonly", simulateFirewallFailure: false, CancellationToken.None);
            Assert.True(fwOk, fwErr);
            Assert.Equal(2, fwState.ActiveGeneration);
            Assert.False(fwState.HasPendingRestart);

            var recent = diagnostics.Snapshot();
            Assert.Contains(recent, e => e.CorrelationId == "test-fwonly" && e.Message.Contains("firewall-only", StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(recent, e => e.CorrelationId == "test-fwonly" && e.Message.Contains("core started", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            await fwServer.StopAsync();
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task PolicyCoordinator_ApplyFirewallOnlyAsync_PreservesPendingCoreAndTransportDraft_AndPendingRestart()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-fwonly-preserve-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = $"pcn-fw-mock-{Guid.NewGuid():N}";
        using var fwServer = new NamedPipeIpcServer(
            pipeName,
            (req, _) => Task.FromResult(IpcResponse.Ok(req.CorrelationId, JsonSerializer.Serialize(new FirewallApplyResultDto
            {
                Applied = true,
                DryRunMode = true
            }, IpcFraming.JsonOptions))));
        fwServer.Start();
        try
        {
            var store = new PolicyStore(tempDir);
            var diagnostics = new InMemoryDiagnosticSink();
            var fwClient = new NamedPipeIpcClient(pipeName, "test", "1.0");
            using var coordinator = new PolicyCoordinator(store, fwClient, diagnostics, coreInternalMixedPort: 19819);

            var profiles = new[]
            {
                new ProxyProfile("sub-vless-2", "SubVLESS-2", ProfileProtocol.VLess, "vless.example.invalid", 443,
                    Password: "00000000-0000-0000-0000-000000000002",
                    Security: new StreamSecuritySettings(StreamSecurityKind.Tls, ServerName: "vless.example.invalid"))
            };

            var initial = new PolicyDocument(
                SchemaVersion: 1,
                Generation: 0,
                PolicyId: "pol-fwonly-preserve",
                ProtectionMode: FirewallProtectionMode.AllowOutgoing,
                GlobalTransportMode: TransportMode.ProxyOnly,
                GlobalDefaultRoute: new RouteDecision(RouteAction.Proxy, "sub-vless-2"),
                Profiles: profiles,
                Groups: Array.Empty<PolicyGroup>(),
                Apps: Array.Empty<AppPolicyEntry>(),
                Rules: Array.Empty<PolicyRule>(),
                BlockOverlays: Array.Empty<BlockOverlayEntry>(),
                DefaultProxyProfileId: "sub-vless-2",
                ActiveCore: CoreEngineKind.Xray);

            await coordinator.SaveDraftAsync(initial, "init-save", CancellationToken.None);
            var (initOk, _, initErr, _) = await coordinator.ApplyAndRestartAsync("init-apply", simulateFirewallFailure: false, CancellationToken.None);
            Assert.True(initOk, initErr);

            // Stage BOTH a core/transport change AND a firewall-only rule
            var updatedDraft = initial with
            {
                ActiveCore = CoreEngineKind.SingBox,
                GlobalTransportMode = TransportMode.TunOnly,
                ProtectionMode = FirewallProtectionMode.Normal,
                Rules = new[]
                {
                    new PolicyRule("fw-oneclick-2", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Direct))
                }
            };
            PolicyStateEnvelopeDto draftState = await coordinator.SaveDraftAsync(updatedDraft, "draft-save", CancellationToken.None);
            Assert.True(draftState.HasPendingRestart);

            var (fwOk, _, fwErr, fwState) = await coordinator.ApplyFirewallOnlyAsync("fw-only-delta", simulateFirewallFailure: false, CancellationToken.None);
            Assert.True(fwOk, fwErr);
            Assert.Equal(2, fwState.ActiveGeneration);
            Assert.True(fwState.HasPendingRestart);
            Assert.Contains(fwState.PendingRestartReasons, r => r.Contains("ActiveCore", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(fwState.PendingRestartReasons, r => r.Contains("GlobalTransportMode", StringComparison.OrdinalIgnoreCase));

            PolicyDocument activeDoc = JsonSerializer.Deserialize<PolicyDocument>(fwState.ActivePolicyJson!, PolicyStore.JsonOptions)!;
            PolicyDocument draftDoc = JsonSerializer.Deserialize<PolicyDocument>(fwState.DraftPolicyJson!, PolicyStore.JsonOptions)!;

            Assert.Equal(CoreEngineKind.Xray, activeDoc.ActiveCore);
            Assert.Equal(TransportMode.ProxyOnly, activeDoc.GlobalTransportMode);
            Assert.Equal(FirewallProtectionMode.Normal, activeDoc.ProtectionMode);
            Assert.Contains(activeDoc.FirewallRules!, r => r.RuleId == "fw-oneclick-2");

            Assert.Equal(CoreEngineKind.SingBox, draftDoc.ActiveCore);
            Assert.Equal(TransportMode.TunOnly, draftDoc.GlobalTransportMode);
            Assert.Equal(FirewallProtectionMode.Normal, draftDoc.ProtectionMode);
            Assert.Contains(draftDoc.FirewallRules!, r => r.RuleId == "fw-oneclick-2");

            // Also verify staged non-firewall Block rules (no RequiresTunnelRestart) are NOT erased from _draftPolicy
            var withStagedUiBlock = initial with
            {
                ProtectionMode = FirewallProtectionMode.Normal,
                Rules = new[]
                {
                    new PolicyRule("fw-oneclick-2", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Direct)),
                    new PolicyRule("ui-BlackList-staged-block", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "staged-block.example", new RouteDecision(RouteAction.Block))
                }
            };
            await coordinator.SaveDraftAsync(withStagedUiBlock, "draft-ui-block", CancellationToken.None);
            var (fwOk2, _, fwErr2, fwState2) = await coordinator.ApplyFirewallOnlyAsync("fw-only-preserve-ui-block", simulateFirewallFailure: false, CancellationToken.None);
            Assert.True(fwOk2, fwErr2);
            PolicyDocument draftDoc2 = JsonSerializer.Deserialize<PolicyDocument>(fwState2.DraftPolicyJson!, PolicyStore.JsonOptions)!;
            Assert.Contains(draftDoc2.ProxyRules!, r => r.RuleId == "ui-BlackList-staged-block");
        }
        finally
        {
            await fwServer.StopAsync();
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    private static string? FindCoreExe(string name)
    {
        string? dir = AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar);
        for (int i = 0; i < 8 && !string.IsNullOrEmpty(dir); i++)
        {
            string candidate = Path.Combine(dir, "artifacts", "cores", name);
            if (File.Exists(candidate)) return candidate;
            candidate = Path.Combine(dir, "cores", name);
            if (File.Exists(candidate)) return candidate;
            dir = Directory.GetParent(dir)?.FullName;
        }
        return null;
    }
}
