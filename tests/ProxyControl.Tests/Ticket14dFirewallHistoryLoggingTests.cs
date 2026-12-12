using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using ProxyControl.Contracts;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Network.Service;
using ProxyControl.Services;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Ticket14dFirewallHistoryLoggingTests
{
    [Fact]
    public void DailyRotatingFileLogger_SanitizesSecrets_RotatesByDate_Cleans30DayOldLogs_AndPersistsAcrossReopen()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-14d-rot-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            // Seed old, recent, and non-rotated export files on disk before logger starts
            string expiredByName = Path.Combine(tempDir, "firewall_2026-11-01.log");
            string boundaryByName = Path.Combine(tempDir, "firewall_2026-11-12.log"); // exactly 30 days before 2026-12-12 -> kept
            string unrelatedAppLog = Path.Combine(tempDir, "app_2026-01-01.log");
            string manualExportFile = Path.Combine(tempDir, "firewall_history_2026-01-01.log");
            File.WriteAllText(expiredByName, "old expired entry\n");
            File.WriteAllText(boundaryByName, "boundary kept entry\n");
            File.WriteAllText(unrelatedAppLog, "unrelated prefix should not be deleted by firewall prefix\n");
            File.WriteAllText(manualExportFile, "manual export should never be deleted or re-ingested\n");

            DateTimeOffset now = new DateTimeOffset(2026, 12, 12, 23, 59, 0, TimeSpan.Zero);
            string secretToken = "super-secret-token-12345";
            string vlessUri = "vless://11111111-2222-3333-4444-555555555555@example.com:443?pbk=abcSecretKey#Node";
            string subUrl = "https://panel.example.com/sub/mySecretPathToken?token=abc";

            using (var logger = new DailyRotatingFileLogger(
                tempDir,
                filePrefix: "firewall",
                retentionDays: 30,
                nowProvider: () => now))
            {
                logger.Log("Info", "WfpBlocked", $"Blocked {vlessUri}\r\nFAKE_INJECTED_LINE");
                logger.Log("Warning", "PolicyAudit", $"token={secretToken} sub={subUrl}");
                logger.Flush();

                // Verify expired (>30 days) was deleted, boundary (=30 days), unrelated, and non-rotated export file were kept
                Assert.False(File.Exists(expiredByName));
                Assert.True(File.Exists(boundaryByName));
                Assert.True(File.Exists(unrelatedAppLog));
                Assert.True(File.Exists(manualExportFile));

                // Advance across midnight to trigger date rotation
                now = new DateTimeOffset(2026, 12, 13, 0, 5, 0, TimeSpan.Zero);
                logger.Log("Info", "FirewallMode", "Mode changed to BlockAll");
                logger.Flush();
            }

            // Reopen logger (simulating app/service restart) and append another event on 2026-12-13
            using (var reopened = new DailyRotatingFileLogger(
                tempDir,
                filePrefix: "firewall",
                retentionDays: 30,
                nowProvider: () => now))
            {
                reopened.Log("Info", "AllowEssentials", "AllowEssentials applied");
                reopened.Flush();

                string exportOut = Path.Combine(tempDir, "out-export.log");
                reopened.ExportSanitizedHistory(exportOut);
                string exportedText = File.ReadAllText(exportOut);
                Assert.DoesNotContain("manual export should never be deleted or re-ingested", exportedText, StringComparison.Ordinal);
            }

            string day1Path = Path.Combine(tempDir, "firewall_2026-12-12.log");
            string day2Path = Path.Combine(tempDir, "firewall_2026-12-13.log");
            Assert.True(File.Exists(day1Path));
            Assert.True(File.Exists(day2Path));

            string day1Content = File.ReadAllText(day1Path);
            Assert.DoesNotContain(secretToken, day1Content, StringComparison.Ordinal);
            Assert.DoesNotContain("11111111-2222-3333-4444-555555555555", day1Content, StringComparison.Ordinal);
            Assert.DoesNotContain("mySecretPathToken", day1Content, StringComparison.Ordinal);
            Assert.Contains("***REDACTED***", day1Content, StringComparison.Ordinal);
            // Newlines must be neutralized so untrusted data cannot inject fake log lines
            Assert.DoesNotContain("\r\nFAKE_INJECTED_LINE", day1Content, StringComparison.Ordinal);
            Assert.Contains("FAKE_INJECTED_LINE", day1Content, StringComparison.Ordinal);

            string day2Content = File.ReadAllText(day2Path);
            Assert.Contains("Mode changed to BlockAll", day2Content, StringComparison.Ordinal);
            Assert.Contains("AllowEssentials applied", day2Content, StringComparison.Ordinal);
        }
        finally
        {
            TryDeleteDirectory(tempDir);
        }
    }

    [Fact]
    public async Task MainViewModel_RefreshWfpBlockedEvents_LogsOnlyNewDeltaWithoutDuplicatesAcrossPollsAndEvictions_AndPersistsAcrossRestart()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-14d-vm-{Guid.NewGuid():N}");
        string logsDir = Path.Combine(tempDir, "Logs");
        Directory.CreateDirectory(logsDir);

        try
        {
            DateTimeOffset clockNow = new DateTimeOffset(2026, 12, 12, 14, 0, 0, TimeSpan.Zero);
            var e1 = new BlockedConnectionEventDto
            {
                TimestampUtc = clockNow.AddSeconds(-10),
                AppId = @"C:\Apps\curl.exe",
                Destination = "198.51.100.10",
                Port = 443,
                Protocol = "TCP",
                Transport = "WFP",
                Direction = "Outbound",
                ReasonCode = "DefaultDeny",
                Explanation = "WFP ClassifyDrop (Outbound) filterId=101"
            };
            var e2 = new BlockedConnectionEventDto
            {
                TimestampUtc = clockNow.AddSeconds(-5),
                AppId = @"C:\Apps\server.exe",
                Destination = "2001:db8::5",
                Port = 8080,
                Protocol = "TCP",
                Transport = "WFP",
                Direction = "Inbound",
                ReasonCode = "BlockOverlay",
                Explanation = "WFP ClassifyDrop (Inbound) filterId=202"
            };
            var e3 = new BlockedConnectionEventDto
            {
                TimestampUtc = clockNow,
                AppId = @"C:\Apps\noisy.exe",
                Destination = "203.0.113.99",
                Port = 80,
                Protocol = "UDP",
                Transport = "WFP",
                Direction = "Outbound",
                ReasonCode = "DefaultDeny",
                Explanation = "WFP ClassifyDrop (Outbound) filterId=101"
            };

            var coord = new Stub14dCoordinator();
            coord.BlockedEvents.AddRange(new[] { e1, e2 });

            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            using (var logger1 = new AppLoggerService(logsDir, emitStartupEntry: false, clock: () => clockNow))
            {
                var vm1 = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps14d(), skipStartupSideEffects: true, appLogger: logger1);
                try
                {
                    // Poll 1: logs e1 and e2
                    await vm1.RefreshWfpBlockedEventsAsync();
                    // Poll 2 (identical snapshot): must NOT duplicate
                    await vm1.RefreshWfpBlockedEventsAsync();
                    // Poll 3: e1 evicted from buffer, e2 stays, e3 arrives -> logs ONLY e3
                    coord.BlockedEvents.Clear();
                    coord.BlockedEvents.AddRange(new[] { e2, e3 });
                    await vm1.RefreshWfpBlockedEventsAsync();
                    // Poll 4 (identical again): must NOT duplicate
                    await vm1.RefreshWfpBlockedEventsAsync();

                    logger1.FlushFirewallHistory();
                }
                finally
                {
                    vm1.Cleanup();
                }
                await logger1.StopAndFlushAsync();
            }

            string logFile = Path.Combine(logsDir, "firewall_2026-12-12.log");
            Assert.True(File.Exists(logFile));
            string[] linesBeforeRestart = File.ReadAllLines(logFile);
            Assert.Equal(3, linesBeforeRestart.Length);
            Assert.Contains("198.51.100.10:443", linesBeforeRestart[0], StringComparison.Ordinal);
            Assert.Contains("dir=Outbound", linesBeforeRestart[0], StringComparison.Ordinal);
            Assert.Contains("[2001:db8::5]:8080", linesBeforeRestart[1], StringComparison.Ordinal);
            Assert.Contains("dir=Inbound", linesBeforeRestart[1], StringComparison.Ordinal);
            Assert.Contains("203.0.113.99:80", linesBeforeRestart[2], StringComparison.Ordinal);

            // Simulate app restart: new logger & VM instance reading same logsDir, plus a new event e4
            var e4 = new BlockedConnectionEventDto
            {
                TimestampUtc = clockNow.AddSeconds(5),
                AppId = @"C:\Apps\newapp.exe",
                Destination = "192.0.2.50",
                Port = 443,
                Protocol = "TCP",
                Transport = "WFP",
                Direction = "Outbound",
                ReasonCode = "DefaultDeny",
                Explanation = "WFP ClassifyDrop (Outbound) filterId=303"
            };
            coord.BlockedEvents.Add(e4);

            using (var logger2 = new AppLoggerService(logsDir, emitStartupEntry: false, clock: () => clockNow))
            {
                var vm2 = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps14d(), skipStartupSideEffects: true, appLogger: logger2);
                try
                {
                    await vm2.RefreshWfpBlockedEventsAsync();
                    logger2.FlushFirewallHistory();
                }
                finally
                {
                    vm2.Cleanup();
                }
                await logger2.StopAndFlushAsync();
            }

            string[] linesAfterRestart = File.ReadAllLines(logFile);
            Assert.Equal(4, linesAfterRestart.Length);
            string afterRestart = string.Join(Environment.NewLine, linesAfterRestart);
            Assert.Contains("198.51.100.10:443", afterRestart, StringComparison.Ordinal);
            Assert.Contains("[2001:db8::5]:8080", afterRestart, StringComparison.Ordinal);
            Assert.Contains("203.0.113.99:80", afterRestart, StringComparison.Ordinal);
            Assert.Contains("192.0.2.50:443", afterRestart, StringComparison.Ordinal);
        }
        finally
        {
            TryDeleteDirectory(tempDir);
        }
    }

    [Fact]
    public async Task FirewallAuditEvents_ModeChanges_AllowEssentials_PolicyCoordinator_And_Hosts_AreLogged_WithoutDuplicatingProxyBlocks()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-14d-audit-{Guid.NewGuid():N}");
        string logsDir = Path.Combine(tempDir, "Logs");
        string dataDir = Path.Combine(tempDir, "data");
        Directory.CreateDirectory(logsDir);
        Directory.CreateDirectory(dataDir);

        string pipeName = $"ProxyControlNext.Test.14d.Audit.{Guid.NewGuid():N}";
        using var fwServer = CreateTestFirewallServer(pipeName, out List<BlockedConnectionEventDto> serverEvents);
        fwServer.Start();

        DateTimeOffset clockNow = new DateTimeOffset(2026, 12, 12, 16, 0, 0, TimeSpan.Zero);
        try
        {
            using var appLogger = new AppLoggerService(logsDir, emitStartupEntry: false, clock: () => clockNow);
            var store = new PolicyStore(dataDir);
            var diagnostics = new InMemoryDiagnosticSink();
            var fwClient = new NamedPipeIpcClient(pipeName, "Test14d", "4.0.0");
            using var coordinator = new PolicyCoordinator(
                store,
                fwClient,
                diagnostics,
                firewallAuditLogger: appLogger.FirewallFileLogger,
                onBlockedEventRecorded: appLogger.RecordFirewallBlockedEvent);

            INetworkCoordinator ifaceCoord = coordinator;
            await ifaceCoord.InitializeAsync();

            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coordinator, settingsSvc, new FakeLifecycleOps14d(), skipStartupSideEffects: true, appLogger: appLogger)
            {
                EssentialExecutableResolverForTest = exeName =>
                {
                    string p = Path.Combine(tempDir, exeName);
                    File.WriteAllText(p, "stub");
                    return p;
                }
            };

            try
            {
                // 1. BlockOverlay via SaveDraftAsync + ApplyPlan via ApplyAndRestartAsync + ApplyFirewallOnlyAsync
                var blockDoc = PolicyDocument.CreateEmpty() with
                {
                    Rules = new[]
                    {
                        new PolicyRule("fw-blk-1", RuleScopeKind.App, @"C:\Apps\bad.exe", DestinationMatchKind.ExactIp, "198.51.100.77", new RouteDecision(RouteAction.Block))
                    }
                };
                await ifaceCoord.SaveDraftAsync(new PolicySaveRequestDto
                {
                    PolicyJson = JsonSerializer.Serialize(blockDoc, new JsonSerializerOptions
                    {
                        PropertyNameCaseInsensitive = true,
                        Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() }
                    })
                });
                await ifaceCoord.ApplyAndRestartAsync();

                // 2. Mode switching: Normal -> AllowOutgoing -> BlockAll -> Disabled
                vm.SelectedFirewallMode = FirewallMode.AllowOutgoing;
                if (vm.LastFirewallSettingsApplyTask != null) await vm.LastFirewallSettingsApplyTask;
                vm.SelectedFirewallMode = FirewallMode.BlockAll;
                if (vm.LastFirewallSettingsApplyTask != null) await vm.LastFirewallSettingsApplyTask;
                vm.SelectedFirewallMode = FirewallMode.Disabled;
                if (vm.LastFirewallSettingsApplyTask != null) await vm.LastFirewallSettingsApplyTask;

                // 3. AllowEssentials
                vm.SelectedFirewallMode = FirewallMode.Normal;
                if (vm.LastFirewallSettingsApplyTask != null) await vm.LastFirewallSettingsApplyTask;
                await vm.AllowFirewallEssentialsAsync();

                // 4. TcpProxy/PolicyCoordinator blocked event followed by MainViewModel poll -> must appear ONCE
                var proxyBlock = new BlockedConnectionEventDto
                {
                    TimestampUtc = clockNow.AddSeconds(1),
                    AppId = @"C:\Apps\browser.exe",
                    Destination = "example.org",
                    Port = 443,
                    Protocol = "TCP",
                    Transport = "Proxy",
                    Direction = "Outbound",
                    ReasonCode = "DefaultDeny",
                    Explanation = "Blocked by Default Deny"
                };
                await ((INetworkCoordinator)coordinator).RecordBlockedEventAsync(proxyBlock);
                await vm.RefreshWfpBlockedEventsAsync();
                await vm.RefreshWfpBlockedEventsAsync();

                // 5. Hosts status history event
                await vm.ApproveHostsBaselineAsync();

                appLogger.FlushFirewallHistory();
            }
            finally
            {
                vm.Cleanup();
            }
            await appLogger.StopAndFlushAsync();

            string logFile = Path.Combine(logsDir, "firewall_2026-12-12.log");
            Assert.True(File.Exists(logFile));
            string content = File.ReadAllText(logFile);

            Assert.Contains("ApplyBlockOverlay", content, StringComparison.Ordinal);
            Assert.Contains("ApplyPlan", content, StringComparison.Ordinal);
            Assert.Contains("AllowOutgoing", content, StringComparison.Ordinal);
            Assert.Contains("BlockAll", content, StringComparison.Ordinal);
            Assert.Contains("Disabled", content, StringComparison.Ordinal);
            Assert.Contains("AllowEssentials", content, StringComparison.Ordinal);
            Assert.Contains("Hosts", content, StringComparison.Ordinal);

            // Proxy block must be logged exactly once despite both RecordBlockedEventAsync and 2x RefreshWfpBlockedEventsAsync polls
            int proxyBlockOccurrences = File.ReadAllLines(logFile).Count(l => l.Contains("example.org:443", StringComparison.Ordinal));
            Assert.Equal(1, proxyBlockOccurrences);
        }
        finally
        {
            TryDeleteDirectory(tempDir);
        }
    }

    [Fact]
    public async Task FirewallServiceExe_PersistsWfpBlocks_ApplyPlan_BlockOverlay_And_HostsEvents_AcrossRestarts_WithSanitizationAnd30DayRetention()
    {
        string exe = LocateFirewallServiceExe();
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-14d-svc-{Guid.NewGuid():N}");
        string logsDir = Path.Combine(tempDir, "service-logs");
        string stateDir = Path.Combine(tempDir, "state");
        string fakeHosts = Path.Combine(tempDir, "hosts");
        Directory.CreateDirectory(logsDir);
        Directory.CreateDirectory(stateDir);
        File.WriteAllText(fakeHosts, "127.0.0.1 localhost\r\n");

        string expiredServiceLog = Path.Combine(logsDir, "firewall_2025-01-01.log");
        File.WriteAllText(expiredServiceLog, "expired service log\r\n");

        string pipe1 = $"ProxyControlNext.Test.14d.Svc1.{Guid.NewGuid():N}";
        string pipe2 = $"ProxyControlNext.Test.14d.Svc2.{Guid.NewGuid():N}";

        try
        {
            using (var proc1 = await StartFirewallServiceForTestAsync(exe, pipe1, fakeHosts, stateDir, logsDir))
            {
                try
                {
                    var client = new NamedPipeIpcClient(pipe1, "Test14dSvc", "4.0.0");

                    // 1. ApplyPlan
                    var plan = new FirewallPlanDto
                    {
                        Generation = 7,
                        PolicyId = "pol-14d",
                        ProtectionMode = FirewallMode.Normal,
                        Rules = new List<FirewallRuleEntryDto>
                        {
                            new()
                            {
                                RuleId = "fw-allow-1",
                                Action = FirewallRuleAction.Allow,
                                Direction = TrafficDirection.Outbound,
                                ScopeKind = FirewallRuleScopeKind.App,
                                AppPathOrId = @"C:\Apps\good.exe",
                                DestinationPattern = "*",
                                Reason = "Allowed app"
                            }
                        }
                    };
                    IpcResponse applyResp = await client.SendAsync(IpcCommands.FirewallApplyPlan, plan);
                    Assert.True(applyResp.Success, applyResp.ErrorMessage);

                    // 2. ApplyBlockOverlay (with embedded secret token to verify SecretSanitizer)
                    var overlays = new List<FirewallRuleEntryDto>
                    {
                        new()
                        {
                            RuleId = "ov-secret-test",
                            Action = FirewallRuleAction.Block,
                            Direction = TrafficDirection.Inbound,
                            ScopeKind = FirewallRuleScopeKind.Global,
                            DestinationPattern = "198.51.100.88",
                            IsBlockOverlay = true,
                            Reason = "https://panel.example.com/sub/secretToken999?token=abc"
                        }
                    };
                    IpcResponse ovResp = await client.SendAsync(IpcCommands.FirewallApplyBlockOverlay, overlays);
                    Assert.True(ovResp.Success, ovResp.ErrorMessage);

                    // 3. RecordBlockedEvent (both Inbound and Outbound)
                    var blockedEvt = new BlockedConnectionEventDto
                    {
                        TimestampUtc = DateTimeOffset.UtcNow,
                        AppId = @"C:\Apps\blocked.exe",
                        Destination = "203.0.113.55",
                        Port = 443,
                        Protocol = "TCP",
                        Transport = "WFP",
                        Direction = "Inbound",
                        ReasonCode = "DefaultDeny",
                        Explanation = "WFP ClassifyDrop (Inbound) filterId=99 token=secretBlockToken"
                    };
                    IpcResponse blkResp = await client.SendAsync(IpcCommands.FirewallRecordBlockedEvent, blockedEvt);
                    Assert.True(blkResp.Success, blkResp.ErrorMessage);

                    // 4. Hosts action
                    IpcResponse hostsResp = await client.SendAsync(IpcCommands.HostsApproveBaseline);
                    Assert.True(hostsResp.Success, hostsResp.ErrorMessage);
                }
                finally
                {
                    KillProcessBestEffort(proc1);
                }
            }

            // Expired >30-day log must be cleaned up by service startup
            Assert.False(File.Exists(expiredServiceLog));

            string todayFile = Path.Combine(logsDir, $"firewall_{DateTimeOffset.Now:yyyy-MM-dd}.log");
            Assert.True(File.Exists(todayFile));
            string afterRun1 = File.ReadAllText(todayFile);
            Assert.Contains("ApplyPlan", afterRun1, StringComparison.Ordinal);
            Assert.Contains("ApplyBlockOverlay", afterRun1, StringComparison.Ordinal);
            Assert.Contains("203.0.113.55:443", afterRun1, StringComparison.Ordinal);
            Assert.Contains("dir=Inbound", afterRun1, StringComparison.Ordinal);
            Assert.Contains("BaselineApproved", afterRun1, StringComparison.Ordinal);
            Assert.DoesNotContain("secretToken999", afterRun1, StringComparison.Ordinal);
            Assert.DoesNotContain("secretBlockToken", afterRun1, StringComparison.Ordinal);
            Assert.Contains("***REDACTED***", afterRun1, StringComparison.Ordinal);

            // Restart Firewall.Service on a new pipe pointing to the same logsDir -> history must be preserved and appended
            using (var proc2 = await StartFirewallServiceForTestAsync(exe, pipe2, fakeHosts, stateDir, logsDir))
            {
                try
                {
                    var client2 = new NamedPipeIpcClient(pipe2, "Test14dSvc2", "4.0.0");
                    IpcResponse cleanupResp = await client2.SendAsync(IpcCommands.FirewallCleanup);
                    Assert.True(cleanupResp.Success, cleanupResp.ErrorMessage);
                }
                finally
                {
                    KillProcessBestEffort(proc2);
                }
            }

            string afterRestart = File.ReadAllText(todayFile);
            Assert.Contains("203.0.113.55:443", afterRestart, StringComparison.Ordinal);
            Assert.Contains("ApplyBlockOverlay", afterRestart, StringComparison.Ordinal);
            Assert.Contains("FirewallCleanup", afterRestart, StringComparison.Ordinal);
        }
        finally
        {
            TryDeleteDirectory(tempDir);
        }
    }

    [Fact]
    public async Task FirewallMonitorViewModel_OpenLogsFolderAndExportHistory_InvokeCallbacks_UpdateStatus_AndHandleErrorsSafely()
    {
        bool opened = false;
        string? exportedPath = Path.Combine(Path.GetTempPath(), "firewall_export_test.log");

        using var vm = new FirewallMonitorViewModel(
            new StubMonitorRuleApplier14d(),
            openLogsFolderCallback: _ =>
            {
                opened = true;
                return Task.CompletedTask;
            },
            exportHistoryCallback: _ => Task.FromResult<string?>(exportedPath));

        await vm.ExecuteOpenLogsFolderAsync();
        Assert.True(opened);
        Assert.False(string.IsNullOrWhiteSpace(vm.LastActionStatus));

        await vm.ExecuteExportHistoryAsync();
        Assert.Contains("firewall_export_test.log", vm.LastActionStatus, StringComparison.Ordinal);

        using var failingVm = new FirewallMonitorViewModel(
            new StubMonitorRuleApplier14d(),
            openLogsFolderCallback: _ => throw new InvalidOperationException("token=secretOpenErr"),
            exportHistoryCallback: _ => throw new InvalidOperationException("vless://11111111-2222-3333-4444-555555555555@bad.host:443#x"));

        await failingVm.ExecuteOpenLogsFolderAsync();
        Assert.DoesNotContain("secretOpenErr", failingVm.LastActionStatus, StringComparison.Ordinal);
        Assert.Contains("***REDACTED***", failingVm.LastActionStatus, StringComparison.Ordinal);

        await failingVm.ExecuteExportHistoryAsync();
        Assert.DoesNotContain("11111111-2222-3333-4444-555555555555", failingVm.LastActionStatus, StringComparison.Ordinal);
        Assert.Contains("***REDACTED***", failingVm.LastActionStatus, StringComparison.Ordinal);
    }

    [Fact]
    public async Task MainViewModel_ExportFirewallHistoryToFile_WritesSanitizedHistoryChronologically()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-14d-exp-{Guid.NewGuid():N}");
        string logsDir = Path.Combine(tempDir, "Logs");
        string exportPath = Path.Combine(tempDir, "exported", "fw-history.log");
        Directory.CreateDirectory(logsDir);

        try
        {
            DateTimeOffset day1 = new DateTimeOffset(2026, 12, 11, 10, 0, 0, TimeSpan.Zero);
            DateTimeOffset day2 = new DateTimeOffset(2026, 12, 12, 11, 0, 0, TimeSpan.Zero);
            DateTimeOffset current = day1;

            using var appLogger = new AppLoggerService(logsDir, emitStartupEntry: false, clock: () => current);
            var coord = new Stub14dCoordinator();
            var settingsSvc = new SettingsService(Path.Combine(tempDir, "settings.json"));
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps14d(), skipStartupSideEffects: true, appLogger: appLogger);

            try
            {
                appLogger.RecordFirewallBlockedEvent(new BlockedConnectionEventDto
                {
                    TimestampUtc = day1,
                    AppId = @"C:\Apps\first.exe",
                    Destination = "198.51.100.1",
                    Port = 443,
                    Protocol = "TCP",
                    Transport = "WFP",
                    Direction = "Outbound",
                    ReasonCode = "DefaultDeny",
                    Explanation = "First day drop token=topSecret1"
                });

                current = day2;
                appLogger.LogFirewallAudit("FirewallMode", "Mode switched to AllowOutgoing");

                int lineCount = vm.ExportFirewallHistoryToFile(exportPath);
                Assert.True(lineCount >= 2);
                Assert.True(File.Exists(exportPath));

                string exported = File.ReadAllText(exportPath);
                Assert.Contains("198.51.100.1:443", exported, StringComparison.Ordinal);
                Assert.Contains("AllowOutgoing", exported, StringComparison.Ordinal);
                Assert.DoesNotContain("topSecret1", exported, StringComparison.Ordinal);
                Assert.Contains("***REDACTED***", exported, StringComparison.Ordinal);
                Assert.True(
                    exported.IndexOf("198.51.100.1:443", StringComparison.Ordinal) <
                    exported.IndexOf("AllowOutgoing", StringComparison.Ordinal));
            }
            finally
            {
                vm.Cleanup();
            }
            await appLogger.StopAndFlushAsync();
        }
        finally
        {
            TryDeleteDirectory(tempDir);
        }
    }

    [Fact]
    public void FirewallUiLocalization_HasOpenLogsFolderAndExportHistoryKeysInEnAndRu()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !File.Exists(Path.Combine(dir.FullName, "ProxyControl.Next.sln")))
        {
            dir = dir.Parent;
        }
        Assert.NotNull(dir);

        string enResx = File.ReadAllText(Path.Combine(dir!.FullName, "ProxyControl", "Resources", "Strings.resx"));
        string ruResx = File.ReadAllText(Path.Combine(dir.FullName, "ProxyControl", "Resources", "Strings.ru.resx"));

        string[] keys =
        {
            "Fw_OpenLogsFolderButton",
            "Fw_OpenLogsFolderTooltip",
            "Fw_ExportHistoryButton",
            "Fw_ExportHistoryTooltip",
            "Fw_LogsFolderOpenedFormat",
            "Fw_OpenLogsFolderErrorFormat",
            "Fw_HistoryExportedFormat",
            "Fw_ExportHistoryErrorFormat",
            "Fw_ExportHistoryDialogTitle",
            "Fw_ExportHistoryFilter"
        };

        foreach (string key in keys)
        {
            Assert.Contains($"name=\"{key}\"", enResx, StringComparison.Ordinal);
            Assert.Contains($"name=\"{key}\"", ruResx, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task TcpProxyService_FirewallModeBlock_WritesSanitizedRecordToFirewallLog()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-14d-tcp-{Guid.NewGuid():N}");
        string logsDir = Path.Combine(tempDir, "Logs");
        Directory.CreateDirectory(logsDir);

        DateTimeOffset now = new DateTimeOffset(2026, 12, 12, 18, 0, 0, TimeSpan.Zero);
        try
        {
            using var appLogger = new AppLoggerService(logsDir, emitStartupEntry: false, clock: () => now);
            var store = new PolicyStore(Path.Combine(tempDir, "policy"));
            store.SaveEffective(PolicyDocument.CreateEmpty() with
            {
                Generation = 1,
                ProtectionMode = FirewallProtectionMode.Normal,
                Rules = new[]
                {
                    new PolicyRule("r-blk", RuleScopeKind.App, @"C:\Apps\blockedapp.exe", DestinationMatchKind.ExactDomain, "blocked-by-fw.test", new RouteDecision(RouteAction.Block))
                }
            });

            using var coord = new PolicyCoordinator(
                store,
                new NamedPipeIpcClient($"unused-fw-{Guid.NewGuid():N}", "Test14dTcp", "4.0.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort(),
                firewallAuditLogger: appLogger.FirewallFileLogger,
                onBlockedEventRecorded: appLogger.RecordFirewallBlockedEvent);
            await ((INetworkCoordinator)coord).InitializeAsync();

            var monitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
            var proxy = new TcpProxyService(monitor, appLogger)
            {
                BindAddress = IPAddress.Loopback,
                LocalPort = 0,
                EnableSystemProxyManagement = false,
                PidLookupOverride = _ => Task.FromResult(4242),
                ProcessIdentityOverride = _ => ("blockedapp.exe", @"C:\Apps\blockedapp.exe")
            };
            proxy.AttachCoordinator(coord);
            proxy.Start();

            try
            {
                using var client = new TcpClient();
                await client.ConnectAsync(IPAddress.Loopback, proxy.ListeningPort);
                using NetworkStream stream = client.GetStream();
                byte[] req = Encoding.ASCII.GetBytes("CONNECT blocked-by-fw.test:443 HTTP/1.1\r\nHost: blocked-by-fw.test:443\r\n\r\n");
                await stream.WriteAsync(req, 0, req.Length);
                byte[] buf = new byte[512];
                int read = await stream.ReadAsync(buf, 0, buf.Length);
                string responseText = Encoding.ASCII.GetString(buf, 0, read);
                Assert.Contains("403", responseText, StringComparison.Ordinal);
            }
            finally
            {
                proxy.Stop();
            }

            appLogger.FlushFirewallHistory();
            await appLogger.StopAndFlushAsync();

            string logFile = Path.Combine(logsDir, "firewall_2026-12-12.log");
            Assert.True(File.Exists(logFile));
            string content = File.ReadAllText(logFile);
            Assert.Contains("blockedapp.exe", content, StringComparison.Ordinal);
            Assert.Contains("blocked-by-fw.test:443", content, StringComparison.Ordinal);
        }
        finally
        {
            TryDeleteDirectory(tempDir);
        }
    }

    private sealed class StubMonitorRuleApplier14d : IFirewallMonitorRuleApplier
    {
        public Task ApplyRuleAsync(FirewallMonitorRuleRequest request, CancellationToken cancellationToken = default)
            => Task.CompletedTask;
    }

    private static string LocateFirewallServiceExe()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !File.Exists(Path.Combine(dir.FullName, "ProxyControl.Next.sln")))
        {
            dir = dir.Parent;
        }
        Assert.NotNull(dir);

        string debug = Path.Combine(dir!.FullName, "src", "ProxyControl.Firewall.Service", "bin", "Debug", "net48", "ProxyControl.Firewall.Service.exe");
        string release = Path.Combine(dir.FullName, "src", "ProxyControl.Firewall.Service", "bin", "Release", "net48", "ProxyControl.Firewall.Service.exe");
        if (File.Exists(debug) && File.Exists(release))
        {
            return File.GetLastWriteTimeUtc(debug) >= File.GetLastWriteTimeUtc(release) ? debug : release;
        }
        if (File.Exists(debug)) return debug;
        if (File.Exists(release)) return release;
        throw new FileNotFoundException("ProxyControl.Firewall.Service.exe not found.");
    }

    private static async Task<Process> StartFirewallServiceForTestAsync(string exe, string pipe, string hostsPath, string stateDir, string logsDir)
    {
        var process = Process.Start(new ProcessStartInfo
        {
            FileName = exe,
            Arguments = $"--console --pipe {pipe} --hosts-path \"{hostsPath}\" --state-dir \"{stateDir}\" --logs-dir \"{logsDir}\"",
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        });
        Assert.NotNull(process);

        var stdoutTask = process!.StandardOutput.ReadToEndAsync();
        var stderrTask = process.StandardError.ReadToEndAsync();

        var probe = new NamedPipeIpcClient(pipe, "Test14dProbe", "4.0.0");
        string lastError = string.Empty;
        for (int i = 0; i < 40; i++)
        {
            if (process.HasExited)
            {
                string stdout = await stdoutTask;
                string stderr = await stderrTask;
                throw new InvalidOperationException($"Firewall.Service exited prematurely (code {process.ExitCode}). stdout={stdout} stderr={stderr}");
            }

            try
            {
                IpcResponse health = await probe.SendAsync(IpcCommands.GetHealth, connectTimeout: TimeSpan.FromMilliseconds(500), requestTimeout: TimeSpan.FromSeconds(2));
                if (health.Success)
                {
                    return process;
                }
                lastError = $"{health.ErrorCode}: {health.ErrorMessage}";
            }
            catch (Exception ex) when (ex is IOException or TimeoutException)
            {
                lastError = ex.Message;
            }
            await Task.Delay(150);
        }

        KillProcessBestEffort(process);
        string outText = stdoutTask.IsCompleted ? await stdoutTask : string.Empty;
        string errText = stderrTask.IsCompleted ? await stderrTask : string.Empty;
        process.Dispose();
        throw new TimeoutException($"Firewall.Service did not become healthy in time. lastError={lastError}; stdout={outText}; stderr={errText}");
    }

    private static void KillProcessBestEffort(Process? proc)
    {
        if (proc == null) return;
        try
        {
            if (!proc.HasExited) proc.Kill(entireProcessTree: true);
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or NotSupportedException)
        {
            Trace.WriteLine($"[Ticket14dTest] Process cleanup skipped: {ex.Message}");
        }
    }

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Trace.WriteLine($"[Ticket14dTest] Temp directory cleanup skipped '{path}': {ex.Message}");
        }
    }

    private static NamedPipeIpcServer CreateTestFirewallServer(string pipeName, out List<BlockedConnectionEventDto> storedEvents)
    {
        var events = new List<BlockedConnectionEventDto>();
        storedEvents = events;
        return new NamedPipeIpcServer(pipeName, (req, _) =>
        {
            switch (req.Command)
            {
                case IpcCommands.FirewallApplyPlan:
                    FirewallPlanDto? p = string.IsNullOrWhiteSpace(req.PayloadJson)
                        ? null
                        : JsonSerializer.Deserialize<FirewallPlanDto>(req.PayloadJson!, IpcFraming.JsonOptions);
                    return Task.FromResult(IpcResponse.Ok(req.CorrelationId, JsonSerializer.Serialize(new FirewallApplyResultDto
                    {
                        Applied = true,
                        ActiveGeneration = p?.Generation ?? 0,
                        AppliedRuleCount = p?.Rules.Count ?? 0,
                        ActiveBlockOverlayCount = p?.BlockOverlayRules.Count ?? 0,
                        ActiveProtectionMode = p?.ProtectionMode ?? FirewallMode.Normal,
                        DryRunMode = true
                    }, IpcFraming.JsonOptions)));
                case IpcCommands.FirewallApplyBlockOverlay:
                    var ovs = string.IsNullOrWhiteSpace(req.PayloadJson)
                        ? new List<FirewallRuleEntryDto>()
                        : JsonSerializer.Deserialize<List<FirewallRuleEntryDto>>(req.PayloadJson!, IpcFraming.JsonOptions) ?? new List<FirewallRuleEntryDto>();
                    return Task.FromResult(IpcResponse.Ok(req.CorrelationId, JsonSerializer.Serialize(new FirewallApplyResultDto
                    {
                        Applied = true,
                        ActiveBlockOverlayCount = ovs.Count,
                        DryRunMode = true
                    }, IpcFraming.JsonOptions)));
                case IpcCommands.FirewallRecordBlockedEvent:
                    if (!string.IsNullOrWhiteSpace(req.PayloadJson))
                    {
                        var ev = JsonSerializer.Deserialize<BlockedConnectionEventDto>(req.PayloadJson!, IpcFraming.JsonOptions);
                        if (ev != null) lock (events) events.Add(ev);
                    }
                    return Task.FromResult(IpcResponse.Ok(req.CorrelationId));
                case IpcCommands.FirewallGetBlockedEvents:
                    lock (events)
                    {
                        return Task.FromResult(IpcResponse.Ok(req.CorrelationId, JsonSerializer.Serialize(events.ToList(), IpcFraming.JsonOptions)));
                    }
                case IpcCommands.HostsApproveBaseline:
                    return Task.FromResult(IpcResponse.Ok(req.CorrelationId, JsonSerializer.Serialize(new HostsStatusDto
                    {
                        HasApprovedBaseline = true,
                        MatchesBaseline = true,
                        IsLocked = true,
                        Policy = HostsProtectionPolicy.RestoreBaseline,
                        History = new List<HostsChangeRecordDto>
                        {
                            new() { TimestampUtc = DateTimeOffset.UtcNow, Action = "BaselineApproved", Details = "Approved hosts baseline." }
                        }
                    }, IpcFraming.JsonOptions)));
                default:
                    return Task.FromResult(IpcResponse.Ok(req.CorrelationId));
            }
        });
    }

    private sealed class Stub14dCoordinator : INetworkCoordinator
    {
        public List<BlockedConnectionEventDto> BlockedEvents { get; } = new();
        public event Action? PolicyChanged { add { } remove { } }
        public int LocalProxyPort { get; set; } = 8000;
        public int LocalDnsPort => 53;
        public RuleApplicationMode RuleApplicationMode { get; set; } = RuleApplicationMode.PendingRestart;
        public bool HasActivePolicy => true;
        public FirewallMode ActiveProtectionMode => FirewallMode.Normal;
        public int? GetActiveCoreSocksPort() => null;
        public string? GetActiveCoreAuthPassword() => null;
        public void Dispose() { }
        public Task<PolicyStateEnvelopeDto> InitializeAsync(CancellationToken cancellationToken = default) => Task.FromResult(new PolicyStateEnvelopeDto());
        public Task<PolicyStateEnvelopeDto> GetPolicyStateAsync(CancellationToken cancellationToken = default) => Task.FromResult(new PolicyStateEnvelopeDto());
        public Task<PolicyStateEnvelopeDto> SaveDraftAsync(PolicySaveRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new PolicyStateEnvelopeDto());
        public Task<PolicyApplyResponseDto> ApplyAndRestartAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new PolicyApplyResponseDto { Success = true });
        public Task<PolicyApplyResponseDto> ApplyFirewallOnlyAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new PolicyApplyResponseDto { Success = true });
        public CoordinatorSimulationResultDto EvaluateConnection(PolicySimulateRequestDto request) => new();
        public string EvaluateDomainAction(string domain) => "Direct";
        public Task<CoordinatorActionResultDto> ImportShareUriAsync(ImportUriRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto());
        public Task<CoordinatorActionResultDto> ImportSubscriptionAsync(ImportSubscriptionRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto());
        public Task<CoordinatorActionResultDto> AddAndFetchSubscriptionUrlAsync(AddSubscriptionUrlRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto());
        public Task<CoordinatorActionResultDto> RefreshAllSubscriptionsAsync(string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new CoordinatorActionResultDto());
        public Task<PolicyStateEnvelopeDto> StopProtectionAsync(ProtectionStopRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new PolicyStateEnvelopeDto());
        public Task<NetworkServiceStatusDto> GetStatusAsync(string? correlationId = null, CancellationToken cancellationToken = default) => Task.FromResult(new NetworkServiceStatusDto());
        public Task<IReadOnlyList<BlockedConnectionEventDto>> GetBlockedEventsAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<BlockedConnectionEventDto>>(BlockedEvents.ToList());
        public Task RecordBlockedEventAsync(BlockedConnectionEventDto blockedEvent, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task<HostsStatusDto?> GetHostsStatusAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> ApproveHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> SetHostsPolicyAsync(SetHostsPolicyRequestDto request, CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RestoreHostsBaselineAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> TemporaryUnlockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
        public Task<HostsStatusDto?> RelockHostsAsync(CancellationToken cancellationToken = default) => Task.FromResult<HostsStatusDto?>(null);
    }

    private sealed class FakeLifecycleOps14d : ILifecycleSystemOperations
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
        public System.Windows.MessageBoxResult ShowExitPrompt(string message, string title) => System.Windows.MessageBoxResult.No;
        public void ShutdownApplication() { }
        public bool RestartAsAdmin() => false;
        public Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default)
            => Task.FromResult("Running");
        public Task<int> UnregisterFirewallServiceAsync(CancellationToken cancellationToken = default) => Task.FromResult(0);
    }
}
