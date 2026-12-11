using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Reflection;
using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using ProxyControl.Contracts;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Services;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Ticket13aRegressionTests
{
    private static DirectoryInfo LocateRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !File.Exists(Path.Combine(dir.FullName, "ProxyControl.Next.sln")))
        {
            dir = dir.Parent;
        }
        Assert.NotNull(dir);
        return dir!;
    }

    private static string LocateFirewallServiceExe()
    {
        DirectoryInfo root = LocateRepoRoot();
        string release = Path.Combine(root.FullName, "src", "ProxyControl.Firewall.Service", "bin", "Release", "net48", "ProxyControl.Firewall.Service.exe");
        string debug = Path.Combine(root.FullName, "src", "ProxyControl.Firewall.Service", "bin", "Debug", "net48", "ProxyControl.Firewall.Service.exe");
        // Prefer whichever matches current test configuration or exists most recently
        if (File.Exists(debug) && File.Exists(release))
        {
            return File.GetLastWriteTimeUtc(debug) >= File.GetLastWriteTimeUtc(release) ? debug : release;
        }
        if (File.Exists(debug)) return debug;
        if (File.Exists(release)) return release;
        throw new FileNotFoundException("ProxyControl.Firewall.Service.exe not found.");
    }

    [Fact]
    public async Task FirewallServiceExe_IsNativeX64_AndHealthReportsX64Architecture()
    {
        string exe = LocateFirewallServiceExe();

        using (var fs = File.OpenRead(exe))
        using (var pe = new PEReader(fs))
        {
            Assert.Equal(Machine.Amd64, pe.PEHeaders.CoffHeader.Machine);
            Assert.NotNull(pe.PEHeaders.CorHeader);
            CorFlags flags = pe.PEHeaders.CorHeader!.Flags;
            Assert.Equal(0, (int)(flags & CorFlags.Requires32Bit));
            Assert.Equal(0, (int)(flags & CorFlags.Prefers32Bit));
        }

        string pipe = $"ProxyControlNext.Test.13a.X64.{Guid.NewGuid():N}";
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13a-x64-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string fakeHosts = Path.Combine(tempDir, "hosts");
        File.WriteAllText(fakeHosts, "127.0.0.1 localhost\r\n");

        using var proc = Process.Start(new ProcessStartInfo
        {
            FileName = exe,
            Arguments = $"--console --pipe {pipe} --hosts-path \"{fakeHosts}\" --state-dir \"{Path.Combine(tempDir, "state")}\"",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        });
        Assert.NotNull(proc);

        try
        {
            var client = new NamedPipeIpcClient(pipe, "Test13a", "4.0.0");
            IpcResponse? health = null;
            for (int i = 0; i < 25; i++)
            {
                health = await client.SendAsync(IpcCommands.GetHealth);
                if (health.Success) break;
                await Task.Delay(120);
            }

            Assert.NotNull(health);
            Assert.True(health!.Success, health.ErrorMessage);
            var dto = JsonSerializer.Deserialize<ComponentHealthDto>(health.PayloadJson!, IpcFraming.JsonOptions)!;
            Assert.Contains("X64", dto.RuntimeFramework, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            try { if (!proc!.HasExited) proc.Kill(entireProcessTree: true); } catch { }
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void HostsBaselinePaths_CleanupScript_And_LifecycleOps_PrioritizeCommonApplicationData()
    {
        DirectoryInfo root = LocateRepoRoot();

        string cleanupScript = File.ReadAllText(Path.Combine(root.FullName, "scripts", "Cleanup-All.ps1"));
        int programDataIdx = cleanupScript.IndexOf("$env:ProgramData 'ProxyControlNext\\hosts\\hosts.baseline.bak'", StringComparison.OrdinalIgnoreCase);
        int localAppDataIdx = cleanupScript.IndexOf("$env:LOCALAPPDATA 'ProxyControlNext\\hosts\\hosts.baseline.bak'", StringComparison.OrdinalIgnoreCase);
        Assert.True(programDataIdx > 0, "Cleanup-All.ps1 must check ProgramData hosts.baseline.bak.");
        Assert.True(localAppDataIdx > 0, "Cleanup-All.ps1 must keep LOCALAPPDATA fallback.");
        Assert.True(programDataIdx < localAppDataIdx, "Cleanup-All.ps1 must prioritize ProgramData over LOCALAPPDATA.");

        string hostsEngineCs = File.ReadAllText(Path.Combine(root.FullName, "src", "ProxyControl.Firewall.Service", "HostsProtectionEngine.cs"));
        Assert.Contains("SpecialFolder.CommonApplicationData", hostsEngineCs);

        IReadOnlyList<string> candidates = DefaultLifecycleSystemOperations.GetHostsBaselineCandidates();
        Assert.True(candidates.Count >= 2);
        string expectedPrimary = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "ProxyControlNext",
            "hosts",
            "hosts.baseline.bak");
        Assert.Equal(expectedPrimary, candidates[0]);
    }

    [Fact]
    public void WfpNativeStructs_ToByteArray_DoesNotReverseIpv6Bytes_And_PreservesIpv4Endianness()
    {
        DirectoryInfo root = LocateRepoRoot();
        string wfpDllDebug = Path.Combine(root.FullName, "src", "ProxyControl.Firewall.Wfp", "bin", "Debug", "ProxyControl.Firewall.Wfp.dll");
        string wfpDllRelease = Path.Combine(root.FullName, "src", "ProxyControl.Firewall.Wfp", "bin", "Release", "ProxyControl.Firewall.Wfp.dll");
        string wfpDll = File.Exists(wfpDllDebug) ? wfpDllDebug : wfpDllRelease;
        Assert.True(File.Exists(wfpDll), $"ProxyControl.Firewall.Wfp.dll not found at '{wfpDll}'.");

        Assembly wfpAsm = Assembly.LoadFrom(wfpDll);
        Type? addrType = wfpAsm.GetType("pylorak.Windows.WFP.Interop.InternetworkAddr");
        Assert.NotNull(addrType);
        MethodInfo? toByteArray = addrType!.GetMethod("ToByteArray", BindingFlags.Public | BindingFlags.Instance);
        Assert.NotNull(toByteArray);

        // Allocate 16 bytes for the explicit struct and populate with network-order IPv6 bytes: 2001:db8:85a3::8a2e:370:7334
        byte[] expectedV6 = IPAddress.Parse("2001:db8:85a3::8a2e:370:7334").GetAddressBytes();
        IntPtr ptr = Marshal.AllocHGlobal(16);
        try
        {
            Marshal.Copy(expectedV6, 0, ptr, 16);
            object boxedV6 = Marshal.PtrToStructure(ptr, addrType)!;
            var actualV6Bytes = (byte[])toByteArray!.Invoke(boxedV6, new object[] { true })!;
            Assert.Equal(expectedV6, actualV6Bytes);
            Assert.Equal("2001:db8:85a3::8a2e:370:7334", new IPAddress(actualV6Bytes).ToString());

            // Also verify IPv4 AddrV4 host-order uint 0x5DB8D822 -> 93.184.216.34
            uint hostOrderV4 = 0x5DB8D822u;
            FieldInfo addrV4Field = addrType.GetField("AddrV4", BindingFlags.Public | BindingFlags.Instance)!;
            object boxedV4 = Activator.CreateInstance(addrType)!;
            addrV4Field.SetValue(boxedV4, hostOrderV4);
            var actualV4Bytes = (byte[])toByteArray.Invoke(boxedV4, new object[] { false })!;
            Assert.Equal("93.184.216.34", new IPAddress(actualV4Bytes).ToString());
        }
        finally
        {
            Marshal.FreeHGlobal(ptr);
        }
    }

    [Fact]
    public void WfpBlockedEvent_PreservesFullPath_BracketedIpv6_And_SupportsExitedProcessOneClickRule()
    {
        DirectoryInfo root = LocateRepoRoot();
        string enforcerCs = File.ReadAllText(Path.Combine(root.FullName, "src", "ProxyControl.Firewall.Service", "RealWfpEnforcer.cs"));
        Assert.DoesNotContain("AppId = System.IO.Path.GetFileName(appPath)", enforcerCs);
        Assert.DoesNotContain("System.IO.Path.GetFileName(data.appId)", enforcerCs);

        string mappedDos = WfpPathAndEndpointHelper.NormalizeBlockedAppId(
            @"\Device\HarddiskVolume3\Tools\exited-tool.exe",
            p => p.StartsWith(@"\Device\HarddiskVolume3\", StringComparison.OrdinalIgnoreCase)
                ? "D:" + p.Substring(@"\Device\HarddiskVolume3".Length)
                : null);
        Assert.Equal(@"D:\Tools\exited-tool.exe", mappedDos);
        var (splitName, splitPath) = WfpPathAndEndpointHelper.SplitProcessDisplayAndPath(mappedDos);
        Assert.Equal("exited-tool.exe", splitName);
        Assert.Equal(@"D:\Tools\exited-tool.exe", splitPath);

        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13a-exited-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string exitedExe = Path.Combine(tempDir, "exited-tool.exe");
        File.WriteAllBytes(exitedExe, new byte[] { 0x4D, 0x5A });

        try
        {
            // Verify ConnectionLog -> FirewallMonitorEvent preserves IPv6 + ProcessPath even with brackets
            var log = new ConnectionLog
            {
                ProcessName = "exited-tool.exe",
                ProcessPath = exitedExe,
                Host = "[2001:db8::1]:443",
                Result = "Blocked (WFP)",
                IsWfpBlocked = true
            };

            MethodInfo mapMethod = typeof(MainViewModel).GetMethod("MapConnectionLogToMonitorEvent", BindingFlags.NonPublic | BindingFlags.Static)!;
            Assert.NotNull(mapMethod);
            var mapped = (FirewallMonitorEvent)mapMethod.Invoke(null, new object[] { log })!;

            Assert.Equal("2001:db8::1", mapped.Destination);
            Assert.Equal(443, mapped.Port);
            Assert.Equal("[2001:db8::1]:443", mapped.DestinationDisplay);
            Assert.Equal(exitedExe, mapped.ProcessPath);

            var bareIpv6Log = new ConnectionLog
            {
                ProcessName = "exited-tool.exe",
                ProcessPath = exitedExe,
                Host = "2001:db8::1",
                Result = "Blocked (WFP)",
                IsWfpBlocked = true
            };
            var mappedBareV6 = (FirewallMonitorEvent)mapMethod.Invoke(null, new object[] { bareIpv6Log })!;
            Assert.Equal("2001:db8::1", mappedBareV6.Destination);
            Assert.Equal(0, mappedBareV6.Port);

            // Verify 1-click rule resolution uses ProcessPath even when exited-tool.exe is NOT running
            string? resolved = FirewallMonitorViewModel.ResolveProcessPath(mapped.ProcessName, mapped.ProcessPath);
            Assert.Equal(exitedExe, resolved);

            var plan = new FirewallPlanDto
            {
                ProtectionMode = FirewallMode.Normal,
                Rules = new List<FirewallRuleEntryDto>
                {
                    new()
                    {
                        RuleId = "oneclick-exited-1",
                        ScopeKind = FirewallRuleScopeKind.App,
                        AppPathOrId = resolved,
                        DestinationPattern = "*",
                        Action = FirewallRuleAction.Allow
                    }
                }
            };
            WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: File.Exists);
            Assert.Contains(compiled.Filters, f =>
                string.Equals(f.AppPath, exitedExe, StringComparison.OrdinalIgnoreCase)
                && f.Action == FirewallRuleAction.Allow);
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Essentials_PrioritizeCurrentRunningPathsOverStalePaths_And_InactiveCoreHasNoHiddenDnsAccess()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), $"pcn-13a-ess-{Guid.NewGuid():N}");
        string staleDebugDir = Path.Combine(tempRoot, "bin", "Debug", "net10.0-windows");
        string staleCoresDir = Path.Combine(staleDebugDir, "cores");
        string releaseDir = Path.Combine(tempRoot, "bin", "Release", "net10.0-windows");
        string releaseCoresDir = Path.Combine(releaseDir, "cores");
        Directory.CreateDirectory(staleCoresDir);
        Directory.CreateDirectory(releaseCoresDir);

        string staleProxyControl = Path.Combine(staleDebugDir, "ProxyControl.exe");
        string staleSingBox = Path.Combine(staleCoresDir, "sing-box.exe");
        string staleXray = Path.Combine(staleCoresDir, "xray.exe");
        string releaseProxyControl = Path.Combine(releaseDir, "ProxyControl.exe");
        string releaseSingBox = Path.Combine(releaseCoresDir, "sing-box.exe");
        string releaseXray = Path.Combine(releaseCoresDir, "xray.exe");

        foreach (string exe in new[] { staleProxyControl, staleSingBox, staleXray, releaseProxyControl, releaseSingBox, releaseXray })
        {
            File.WriteAllBytes(exe, new byte[] { 0x4D, 0x5A });
        }

        try
        {
            var policyWithBothEssentials = PolicyDocument.CreateEmpty() with
            {
                PolicyId = "p-ess",
                Generation = 1,
                RuleApplicationMode = RuleApplicationMode.PendingRestart,
                ProtectionMode = FirewallProtectionMode.Normal,
                ActiveCore = CoreEngineKind.SingBox,
                EnabledSystemExceptions = new[] { FirewallSystemException.Dns, FirewallSystemException.Dhcp },
                Rules = new[]
                {
                    new PolicyRule(EssentialRuleConventions.ProxyControlRuleId, RuleScopeKind.App, staleProxyControl, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct)),
                    new PolicyRule(EssentialRuleConventions.SingBoxRuleId, RuleScopeKind.App, staleSingBox, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct)),
                    new PolicyRule(EssentialRuleConventions.XrayRuleId, RuleScopeKind.App, staleXray, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct))
                }
            };

            FirewallPlanDto planBoth = PolicyCoordinator.CompileFirewallPlan(
                policyWithBothEssentials,
                simulateFailure: false,
                activeCoreExePath: releaseSingBox,
                proxyControlExePath: releaseProxyControl);

            Assert.Contains(planBoth.Rules, r => r.RuleId == EssentialRuleConventions.ProxyControlRuleId && string.Equals(r.AppPathOrId, releaseProxyControl, StringComparison.OrdinalIgnoreCase));
            Assert.Contains(planBoth.Rules, r => r.RuleId == EssentialRuleConventions.SingBoxRuleId && string.Equals(r.AppPathOrId, releaseSingBox, StringComparison.OrdinalIgnoreCase));
            Assert.Contains(planBoth.Rules, r => r.RuleId == EssentialRuleConventions.XrayRuleId && string.Equals(r.AppPathOrId, releaseXray, StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(planBoth.DnsAllowedAppPaths, p => p.StartsWith(staleDebugDir, StringComparison.OrdinalIgnoreCase));
            Assert.Contains(planBoth.DnsAllowedAppPaths, p => string.Equals(p, releaseProxyControl, StringComparison.OrdinalIgnoreCase));
            Assert.Contains(planBoth.DnsAllowedAppPaths, p => string.Equals(p, releaseSingBox, StringComparison.OrdinalIgnoreCase));
            Assert.Contains(planBoth.DnsAllowedAppPaths, p => string.Equals(p, releaseXray, StringComparison.OrdinalIgnoreCase));

            // Without Allow Essentials (no explicit xray rule), inactive xray must NOT receive hidden DNS (53/853/443) access
            var policySingBoxOnly = policyWithBothEssentials with { Rules = Array.Empty<PolicyRule>() };
            FirewallPlanDto planSingBoxOnly = PolicyCoordinator.CompileFirewallPlan(
                policySingBoxOnly,
                simulateFailure: false,
                activeCoreExePath: releaseSingBox,
                proxyControlExePath: releaseProxyControl);
            WfpCompiledPlan compiledSingBoxOnly = WfpFilterPlanCompiler.Compile(planSingBoxOnly, fileExists: File.Exists);

            Assert.DoesNotContain(planSingBoxOnly.DnsAllowedAppPaths, p => p.EndsWith("xray.exe", StringComparison.OrdinalIgnoreCase));
            Assert.DoesNotContain(compiledSingBoxOnly.Filters, f =>
                !string.IsNullOrWhiteSpace(f.AppPath)
                && f.AppPath!.EndsWith("xray.exe", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            try { if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public void WfpFilterPlanCompiler_BlockAllAndDisabled_EmitZeroDeadOverlayFilters()
    {
        var overlay = new FirewallRuleEntryDto
        {
            RuleId = "ov-dead-test",
            Action = FirewallRuleAction.Block,
            Direction = TrafficDirection.Both,
            ScopeKind = FirewallRuleScopeKind.Global,
            DestinationPattern = "203.0.113.10",
            IsBlockOverlay = true
        };

        foreach (FirewallMode mode in new[] { FirewallMode.BlockAll, FirewallMode.Disabled })
        {
            var plan = new FirewallPlanDto
            {
                ProtectionMode = mode,
                BlockOverlayRules = new List<FirewallRuleEntryDto> { overlay }
            };
            WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(plan, fileExists: _ => true);
            Assert.DoesNotContain(compiled.Filters, f => f.IsOverlay);
        }

        var normalPlan = new FirewallPlanDto
        {
            ProtectionMode = FirewallMode.Normal,
            BlockOverlayRules = new List<FirewallRuleEntryDto> { overlay }
        };
        WfpCompiledPlan compiledNormal = WfpFilterPlanCompiler.Compile(normalPlan, fileExists: _ => true);
        Assert.Contains(compiledNormal.Filters, f => f.IsOverlay);
    }

    [Fact]
    public async Task OfflineFirewall_And_NonAdminStartup_And_ExitCleanupFailure_AreReportedHonestly()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13a-honest-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            var store = new PolicyStore(tempDir);
            var diagnostics = new InMemoryDiagnosticSink();
            var offlineFwClient = new NamedPipeIpcClient("pcn-offline-13a-" + Guid.NewGuid().ToString("N"), "Test13a", "4.0.0");
            using var coordinator = new PolicyCoordinator(store, offlineFwClient, diagnostics, coreInternalMixedPort: 19911);

            PolicyDocument draft = PolicyDocument.CreateEmpty() with
            {
                ProtectionMode = FirewallProtectionMode.AllowOutgoing,
                GlobalTransportMode = TransportMode.ProxyOnly,
                RuleApplicationMode = RuleApplicationMode.ImmediateV350,
                Rules = new[]
                {
                    new PolicyRule("r-direct-1", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Direct))
                }
            };

            // 1. ImmediateV350 firewall sync failure must be visible via LastError
            var immediateState = await coordinator.SaveDraftAsync(draft, "imm-save", CancellationToken.None);
            Assert.False(string.IsNullOrWhiteSpace(immediateState.LastError));

            // 2. ApplyAndRestartAsync with offline firewall must NOT claim Success = true
            var (applyOk, applyCode, applyErr, applyState) = await coordinator.ApplyAndRestartAsync(
                "apply-offline",
                simulateFirewallFailure: false,
                CancellationToken.None);
            Assert.False(applyOk);
            Assert.True(applyCode is IpcErrorCode.DependencyUnavailable or IpcErrorCode.Timeout, $"Unexpected code: {applyCode}");
            Assert.False(string.IsNullOrWhiteSpace(applyErr));
            Assert.False(string.IsNullOrWhiteSpace(applyState.LastError));

            // 3. StopProtectionAsync(keepWfpPolicy: false) with offline firewall must record cleanup failure in LastError
            var stopState = await coordinator.StopProtectionAsync(keepWfpPolicy: false, fullCleanup: false, "stop-offline", CancellationToken.None);
            Assert.False(string.IsNullOrWhiteSpace(stopState.LastError));

            // 4. MainViewModel: non-admin startup warning, offline apply banners, and exit cleanup confirmation abort
            var lifecycle = new Stub13aLifecycleOps
            {
                IsAdministrator = false,
                ExitPromptResult = MessageBoxResult.No // Do NOT force exit when WFP cleanup fails
            };
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coordinator, settingsSvc, lifecycle, skipStartupSideEffects: true);

            try
            {
                // Non-admin startup must show firewall warning banner right away
                Assert.True(vm.FirewallMonitorVm.ShowFirewallServiceWarning);

                // Reset running status artificially, then verify ApplyFirewallSettingsAsync marks service offline + warning on failure
                vm.FirewallServiceStatusText = "Running";
                Assert.False(vm.FirewallMonitorVm.ShowFirewallServiceWarning);

                var notifications = new List<string>();
                vm.RequestShowNotification += (title, msg, _) => notifications.Add($"{title}: {msg}");

                await vm.ApplyFirewallSettingsAsync();
                Assert.True(vm.FirewallMonitorVm.ShowFirewallServiceWarning);
                Assert.Contains(notifications, n =>
                    n.Contains("Error", StringComparison.OrdinalIgnoreCase)
                    || n.Contains("Ошибка", StringComparison.OrdinalIgnoreCase));

                // Verify DeleteRuleAsync / DeleteAllFirewallRulesAsync propagate failure when Firewall.Service is offline
                var applier = new CoordinatorFirewallMonitorRuleApplier(coordinator);
                await Assert.ThrowsAsync<InvalidOperationException>(() => applier.DeleteRuleAsync("r-direct-1"));
                await Assert.ThrowsAsync<InvalidOperationException>(() => applier.DeleteAllFirewallRulesAsync());

                // Verify ConnectionLog modal preserves ProcessPath + strips IPv6 brackets/port
                var connLog = new ConnectionLog
                {
                    ProcessName = "exited-tool.exe",
                    ProcessPath = @"C:\Temp\exited-tool.exe",
                    Host = "[2001:db8::1]:443"
                };
                MethodInfo openRuleModal = typeof(MainViewModel).GetMethod("OpenRuleModal", BindingFlags.NonPublic | BindingFlags.Instance)!;
                Assert.NotNull(openRuleModal);
                openRuleModal.Invoke(vm, new object?[] { connLog });
                Assert.Equal(@"C:\Temp\exited-tool.exe", vm.ModalProcessName);
                Assert.Equal("2001:db8::1", vm.ModalHost);

                // Exit with KeepWfpOnExit == false: cleanup failure triggers prompt; returning No aborts shutdown without tearing down proxy
                Assert.Equal(0, lifecycle.RestoreProxyCalls);
                vm.KeepWfpOnExit = false;
                vm.AskWfpOnExit = false;
                await vm.ExitApplicationAsync();
                Assert.True(lifecycle.ShowExitPromptCalls >= 1);
                Assert.Equal(0, lifecycle.RestoreProxyCalls);
                Assert.Equal(0, lifecycle.ShutdownCalls);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void RegisterServicesScript_SetsLocalSystemAndEscapesQuotedBinPath()
    {
        DirectoryInfo root = LocateRepoRoot();
        string script = File.ReadAllText(Path.Combine(root.FullName, "scripts", "Register-Services.ps1"));

        Assert.Contains("obj=", script);
        Assert.Contains("LocalSystem", script);
        Assert.DoesNotContain("-BinPath \"`\"$fwExe`\" --enable-wfp\"", script);
        Assert.Contains("'\\\"' + $fwExe + '\\\" --enable-wfp'", script, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task HostsProtectionEngine_RetriesLockAfterExternalFileShareNoneConflictClears()
    {
        string exe = LocateFirewallServiceExe();
        string pipe = $"ProxyControlNext.Test.13a.LockRetry.{Guid.NewGuid():N}";
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13a-lockretry-{Guid.NewGuid():N}");
        string stateDir = Path.Combine(tempDir, "state");
        Directory.CreateDirectory(stateDir);
        string fakeHosts = Path.Combine(tempDir, "hosts");
        File.WriteAllText(fakeHosts, "127.0.0.1 localhost\r\n");

        try
        {
            // Phase 1: approve baseline & RestoreBaseline
            using (var proc1 = StartFirewallServiceProcess(exe, pipe, fakeHosts, stateDir))
            {
                try
                {
                    var client = new NamedPipeIpcClient(pipe, "Test13a", "4.0.0");
                    Assert.True((await WaitForHealthAsync(client)).Success);
                    Assert.True((await client.SendAsync(IpcCommands.HostsApproveBaseline)).Success);
                    Assert.True((await client.SendAsync(IpcCommands.HostsSetPolicy, new SetHostsPolicyRequestDto { Policy = HostsProtectionPolicy.RestoreBaseline })).Success);

                    IpcResponse s1 = await client.SendAsync(IpcCommands.HostsGetStatus);
                    Assert.True(s1.Success);
                    var dto1 = JsonSerializer.Deserialize<HostsStatusDto>(s1.PayloadJson!, IpcFraming.JsonOptions)!;
                    Assert.True(dto1.IsLocked);
                }
                finally
                {
                    try
                    {
                        if (!proc1.HasExited)
                        {
                            proc1.Kill(entireProcessTree: true);
                            proc1.WaitForExit(3000);
                        }
                    }
                    catch { }
                }
            }

            // Phase 2: hold external FileShare.None lock while service starts, then release and verify auto-relock
            string pipe2 = $"ProxyControlNext.Test.13a.LockRetry2.{Guid.NewGuid():N}";
            FileStream? blockingLock = new FileStream(fakeHosts, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            using var proc2 = StartFirewallServiceProcess(exe, pipe2, fakeHosts, stateDir);
            try
            {
                var client2 = new NamedPipeIpcClient(pipe2, "Test13a", "4.0.0");
                Assert.True((await WaitForHealthAsync(client2)).Success);

                IpcResponse blockedStatusResp = await client2.SendAsync(IpcCommands.HostsGetStatus);
                Assert.True(blockedStatusResp.Success, $"{blockedStatusResp.ErrorCode}: {blockedStatusResp.ErrorMessage}");
                var blockedDto = JsonSerializer.Deserialize<HostsStatusDto>(blockedStatusResp.PayloadJson!, IpcFraming.JsonOptions)!;
                Assert.False(blockedDto.IsLocked);

                // Blocking process modifies hosts content while holding exclusive lock before releasing
                FileStream blockingWrite = blockingLock;
                byte[] tampered = System.Text.Encoding.UTF8.GetBytes("127.0.0.1 evil-tampered.invalid\r\n");
                blockingWrite.SetLength(0);
                blockingWrite.Write(tampered, 0, tampered.Length);
                blockingWrite.Flush();

                blockingLock.Dispose();
                blockingLock = null;

                bool reLocked = false;
                for (int i = 0; i < 30; i++)
                {
                    await Task.Delay(200);
                    IpcResponse pollResp = await client2.SendAsync(IpcCommands.HostsGetStatus);
                    if (pollResp.Success && pollResp.PayloadJson != null)
                    {
                        var dto = JsonSerializer.Deserialize<HostsStatusDto>(pollResp.PayloadJson, IpcFraming.JsonOptions)!;
                        if (dto.IsLocked && dto.MatchesBaseline)
                        {
                            reLocked = true;
                            break;
                        }
                    }
                }

                Assert.True(reLocked, "HostsProtectionEngine should restore baseline and re-acquire FileShare.Read lock after external conflict clears.");
            }
            finally
            {
                blockingLock?.Dispose();
                try { if (!proc2.HasExited) proc2.Kill(entireProcessTree: true); } catch { }
            }
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    private static Process StartFirewallServiceProcess(string exe, string pipe, string hostsPath, string stateDir)
    {
        var proc = Process.Start(new ProcessStartInfo
        {
            FileName = exe,
            Arguments = $"--console --pipe {pipe} --hosts-path \"{hostsPath}\" --state-dir \"{stateDir}\"",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        });
        Assert.NotNull(proc);
        return proc!;
    }

    private static async Task<IpcResponse> WaitForHealthAsync(NamedPipeIpcClient client)
    {
        IpcResponse? health = null;
        for (int i = 0; i < 25; i++)
        {
            health = await client.SendAsync(IpcCommands.GetHealth);
            if (health.Success) return health;
            await Task.Delay(120);
        }
        return health!;
    }

    private sealed class Stub13aLifecycleOps : ILifecycleSystemOperations
    {
        public bool IsAdministrator { get; set; } = true;
        public MessageBoxResult ExitPromptResult { get; set; } = MessageBoxResult.Yes;
        public int ShowExitPromptCalls { get; private set; }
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
        public MessageBoxResult ShowExitPrompt(string message, string title)
        {
            ShowExitPromptCalls++;
            return ExitPromptResult;
        }
        public void ShutdownApplication() => ShutdownCalls++;
        public bool RestartAsAdmin() => true;
        public Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default)
            => Task.FromResult(IsAdministrator ? "Running" : FirewallServiceInstaller.AdminRequiredStatus);
    }
}
