using System.Diagnostics;
using System.Text.Json;
using ProxyControl.Contracts;
using ProxyControl.Cores;
using ProxyControl.Domain;
using ProxyControl.Network.Service;
using Xunit;

namespace ProxyControl.Tests;

public sealed class EndToEndProductTests
{
    [Fact]
    public async Task EndToEnd_PolicyApply_BlockOverlayRollback_HostsProtection_And_BlockedLog_Over_Real_Ipc()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), $"pcn-e2e-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        string dataDir = Path.Combine(tempRoot, "net-data");
        string fwStateDir = Path.Combine(tempRoot, "fw-state");
        string hostsFile = Path.Combine(tempRoot, "hosts");
        const string originalHosts = "127.0.0.1 localhost\r\n";
        File.WriteAllText(hostsFile, originalHosts);

        string netPipe = $"ProxyControlNext.E2E.Net.{Guid.NewGuid():N}";
        string fwPipe = $"ProxyControlNext.E2E.Fw.{Guid.NewGuid():N}";

        string fwExe = LocateFirewallServiceExe();
        using var fwProcess = Process.Start(new ProcessStartInfo
        {
            FileName = fwExe,
            Arguments = $"--console --pipe {fwPipe} --hosts-path \"{hostsFile}\" --state-dir \"{fwStateDir}\"",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        });
        Assert.NotNull(fwProcess);

        using var netHost = new NetworkServiceHost(
            netPipe,
            fwPipe,
            dataDir,
            coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
        netHost.Start();

        try
        {
            await Task.Delay(500);
            var ui = new NamedPipeIpcClient(netPipe, "ProxyControl.App.E2E", "4.0.0-alpha.2");

            // 1. Import VLESS REALITY share link into unified catalog
            string vlessUri = "vless://00000000-0000-0000-0000-000000000002@example.invalid:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=example.invalid&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=0102&type=tcp#E2EVless";
            IpcResponse importResp = await ui.SendAsync(IpcCommands.ProfileImportUri, new ImportUriRequestDto { Uri = vlessUri });
            Assert.True(importResp.Success, importResp.ErrorMessage);
            var state1 = JsonSerializer.Deserialize<PolicyStateEnvelopeDto>(importResp.PayloadJson!, IpcFraming.JsonOptions)!;
            var draft1 = JsonSerializer.Deserialize<PolicyDocument>(state1.DraftPolicyJson, PolicyStore.JsonOptions)!;
            Assert.Single(draft1.Profiles);
            string profileId = draft1.Profiles[0].ProfileId;

            // 2. Save policy with BOTH a Direct rule (PendingRestart) and a Block rule (Immediate BlockOverlay)
            var updatedDraft = draft1 with
            {
                GlobalTransportMode = TransportMode.ProxyOnly,
                Rules = new[]
                {
                    new PolicyRule("r-allow", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "corp.local", new RouteDecision(RouteAction.Direct)),
                    new PolicyRule("r-block", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "ads.test", new RouteDecision(RouteAction.Block)),
                    new PolicyRule("r-proxy", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "site.test", new RouteDecision(RouteAction.Proxy, profileId))
                }
            };

            IpcResponse saveResp = await ui.SendAsync(IpcCommands.PolicySaveDraft, new PolicySaveRequestDto
            {
                PolicyJson = JsonSerializer.Serialize(updatedDraft, PolicyStore.JsonOptions)
            });
            Assert.True(saveResp.Success, saveResp.ErrorMessage);
            var state2 = JsonSerializer.Deserialize<PolicyStateEnvelopeDto>(saveResp.PayloadJson!, IpcFraming.JsonOptions)!;
            Assert.True(state2.HasPendingRestart);
            Assert.Equal(1, state2.ActiveBlockOverlayCount); // Immediate Block pushed!

            // 3. Verify simulator: BlockOverlay is active immediately, while Direct rule is still PendingRestart
            IpcResponse simBlockResp = await ui.SendAsync(IpcCommands.PolicySimulate, new PolicySimulateRequestDto { AppId = "chrome.exe", Destination = "ads.test" });
            Assert.True(simBlockResp.Success);
            var simBlock = JsonSerializer.Deserialize<PolicyEvaluationResult>(simBlockResp.PayloadJson!, PolicyStore.JsonOptions)!;
            Assert.Equal(RouteAction.Block, simBlock.Action);
            Assert.True(simBlock.AppliedFromBlockOverlay);
            Assert.True(simBlock.HasPendingRestart);

            // 4. Scenario G Fault Injection: firewall apply fails -> routing rolls back, BlockOverlay PRESERVED!
            IpcResponse failApplyResp = await ui.SendAsync(IpcCommands.PolicyApplyRestart, new PolicyApplyRestartRequestDto { SimulateFirewallFailure = true });
            Assert.False(failApplyResp.Success);
            Assert.Equal(IpcErrorCode.ApplyFailedRolledBack, failApplyResp.ErrorCode);
            var rolledBackState = JsonSerializer.Deserialize<PolicyStateEnvelopeDto>(failApplyResp.PayloadJson!, IpcFraming.JsonOptions)!;
            Assert.Equal(0, rolledBackState.ActiveGeneration);
            Assert.Equal(1, rolledBackState.ActiveBlockOverlayCount); // Block overlay preserved!

            // 5. Real Apply & Restart succeeds -> generation becomes 1, PendingRestart clears
            IpcResponse okApplyResp = await ui.SendAsync(IpcCommands.PolicyApplyRestart, new PolicyApplyRestartRequestDto { SimulateFirewallFailure = false });
            Assert.True(okApplyResp.Success, okApplyResp.ErrorMessage);
            var activeState = JsonSerializer.Deserialize<PolicyStateEnvelopeDto>(okApplyResp.PayloadJson!, IpcFraming.JsonOptions)!;
            Assert.Equal(1, activeState.ActiveGeneration);
            Assert.False(activeState.HasPendingRestart);

            // 6. Hosts Protection (PCN-090) over real IPC to net48 Firewall.Service
            IpcResponse approveHosts = await ui.SendAsync(IpcCommands.HostsApproveBaseline);
            Assert.True(approveHosts.Success, approveHosts.ErrorMessage);
            var hosts1 = JsonSerializer.Deserialize<HostsStatusDto>(approveHosts.PayloadJson!, IpcFraming.JsonOptions)!;
            Assert.True(hosts1.HasApprovedBaseline);
            Assert.True(hosts1.MatchesBaseline);

            // External modification under NotifyOnly -> detects drift, does NOT overwrite
            File.WriteAllText(hostsFile, originalHosts + "0.0.0.0 hijacked.test\r\n");
            await Task.Delay(250);
            IpcResponse hostsStatusResp = await ui.SendAsync(IpcCommands.HostsGetStatus);
            var hosts2 = JsonSerializer.Deserialize<HostsStatusDto>(hostsStatusResp.PayloadJson!, IpcFraming.JsonOptions)!;
            Assert.False(hosts2.MatchesBaseline);

            // Switch policy to RestoreBaseline -> atomically restores original hosts content!
            IpcResponse setPolicyResp = await ui.SendAsync(IpcCommands.HostsSetPolicy, new SetHostsPolicyRequestDto { Policy = HostsProtectionPolicy.RestoreBaseline });
            Assert.True(setPolicyResp.Success, setPolicyResp.ErrorMessage);
            var hosts3 = JsonSerializer.Deserialize<HostsStatusDto>(setPolicyResp.PayloadJson!, IpcFraming.JsonOptions)!;
            Assert.True(hosts3.MatchesBaseline);
            Assert.Equal(originalHosts, File.ReadAllText(hostsFile));
            Assert.Contains(hosts3.History, h => h.Action == "Restored");

            // 7. Blocked connection log roundtrip
            await ui.SendAsync(IpcCommands.FirewallRecordBlockedEvent, new BlockedConnectionEventDto
            {
                AppId = "unknown.exe",
                Destination = "tracker.invalid",
                Port = 443,
                Protocol = "TCP",
                ReasonCode = "DefaultDeny"
            });
            IpcResponse logResp = await ui.SendAsync(IpcCommands.FirewallGetBlockedEvents);
            Assert.True(logResp.Success);
            var logs = JsonSerializer.Deserialize<List<BlockedConnectionEventDto>>(logResp.PayloadJson!, IpcFraming.JsonOptions)!;
            Assert.Contains(logs, l => l.AppId == "unknown.exe" && l.Destination == "tracker.invalid");
        }
        finally
        {
            await netHost.StopAsync();
            if (!fwProcess!.HasExited)
            {
                fwProcess.Kill(entireProcessTree: true);
                fwProcess.WaitForExit(3000);
            }
            if (Directory.Exists(tempRoot))
            {
                try { Directory.Delete(tempRoot, recursive: true); } catch { }
            }
        }
    }

    [Fact]
    public void SingBoxConfigGenerator_TunOnly_And_Mixed_Include_CoreBypass_And_DefaultDeny()
    {
        var profile = new ProxyProfile("p1", "VLessNode", ProfileProtocol.VLess, "example.invalid", 443,
            Password: "00000000-0000-0000-0000-000000000002",
            Security: new StreamSecuritySettings(StreamSecurityKind.Tls, ServerName: "example.invalid"));

        var policy = PolicyDocument.CreateEmpty() with
        {
            GlobalTransportMode = TransportMode.Mixed,
            Profiles = new[] { profile },
            Rules = new[] { new PolicyRule("r1", RuleScopeKind.App, "chrome", DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Proxy, "p1")) }
        };

        string mixedJson = SingBoxConfigGenerator.GenerateTransportConfig(profile, new SingBoxRuntimeOptions(TransportMode.Mixed), policy);
        using JsonDocument doc = JsonDocument.Parse(mixedJson);

        JsonElement inbounds = doc.RootElement.GetProperty("inbounds");
        Assert.Equal(2, inbounds.GetArrayLength()); // mixed-in + tun-in
        Assert.Equal("tun", inbounds[1].GetProperty("type").GetString());
        Assert.Equal("ProxyControlNextTUN", inbounds[1].GetProperty("interface_name").GetString());
        Assert.True(inbounds[1].GetProperty("strict_route").GetBoolean());

        // Default deny final outbound (no hidden Direct fallback!)
        Assert.Equal("block", doc.RootElement.GetProperty("route").GetProperty("final").GetString());

        // Explicit self-bypass for own cores to prevent self-proxying loop
        string raw = mixedJson;
        Assert.Contains("ProxyControl.Network.Service.exe", raw);
        Assert.Contains("sing-box.exe", raw);
        Assert.Contains("ipv4_only", raw);
    }

    [Fact]
    public void PolicyStore_CorruptedEffectiveAndBackup_Enters_Degraded_Never_CleanFirstRun()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-store-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            File.WriteAllText(Path.Combine(tempDir, "policy.effective.json"), "{ corrupted");
            File.WriteAllText(Path.Combine(tempDir, "policy.effective.json.bak"), "{ also corrupted");

            var store = new PolicyStore(tempDir);
            var (policy, isFirstRun, isDegraded, error) = store.LoadEffective();

            Assert.False(isFirstRun);
            Assert.True(isDegraded);
            Assert.Equal(FirewallProtectionMode.BlockAll, policy.ProtectionMode);
            Assert.False(string.IsNullOrWhiteSpace(error));
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    private static string LocateFirewallServiceExe()
    {
        string? dir = AppContext.BaseDirectory;
        while (!string.IsNullOrEmpty(dir))
        {
            string releasePath = Path.Combine(dir, "src", "ProxyControl.Firewall.Service", "bin", "Release", "net48", "ProxyControl.Firewall.Service.exe");
            if (File.Exists(releasePath)) return releasePath;

            string debugPath = Path.Combine(dir, "src", "ProxyControl.Firewall.Service", "bin", "Debug", "net48", "ProxyControl.Firewall.Service.exe");
            if (File.Exists(debugPath)) return debugPath;

            dir = Directory.GetParent(dir)?.FullName;
        }

        throw new FileNotFoundException("Could not locate compiled ProxyControl.Firewall.Service.exe (net48).");
    }
}
