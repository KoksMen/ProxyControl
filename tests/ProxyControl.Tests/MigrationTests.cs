using ProxyControl.Contracts;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Migrations;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Services;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

public sealed class MigrationTests
{
    [Fact]
    public void DryRun_And_Commit_PreserveSource_DetectOrderConflicts_AndWriteAtomically()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), $"pcn-mig-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        try
        {
            string sourcePath = Path.Combine(tempRoot, "settings.json");
            string backupDir = Path.Combine(tempRoot, "backups");
            string targetPolicyPath = Path.Combine(tempRoot, "policy.v1.json");

            string legacyJson = """
                {
                  "CurrentMode": 0,
                  "BlackListSelectedProxyId": "p1",
                  "IsTunMode": true,
                  "IsSystemProxyEnabled": true,
                  "DisableIpv6Dns": true,
                  "EnableDoh": true,
                  "Proxies": [
                    { "Id": "p1", "Name": "Main", "Type": 2, "IpAddress": "127.0.0.1", "Port": 1080, "IsEnabled": true, "SpeedMbps": 80 },
                    { "Id": "p2", "Name": "OldSocks4", "Type": 1, "IpAddress": "127.0.0.1", "Port": 1081, "IsEnabled": true }
                  ],
                  "BlackListRules": [
                    { "Id": "rule-a", "IsEnabled": true, "Action": 1, "TargetApps": ["chrome"], "TargetHosts": ["example.com"] },
                    { "Id": "rule-b", "IsEnabled": true, "Action": 0, "ProxyId": "p1", "TargetApps": ["chrome"], "TargetHosts": ["example.com"] },
                    { "Id": "rule-temp", "IsEnabled": true, "IsTemporary": true, "Action": 2, "TargetApps": ["*"], "TargetHosts": ["temp.test"] }
                  ]
                }
                """;
            File.WriteAllText(sourcePath, legacyJson);

            MigrationDryRunReport report = ProxyControlMigrator.DryRun(sourcePath, backupDir);

            // Source file untouched
            Assert.Equal(legacyJson, File.ReadAllText(sourcePath));
            Assert.False(report.UsedBackupFallback);
            Assert.NotNull(report.ImmutableBackupPath);
            Assert.True(File.Exists(report.ImmutableBackupPath));
            Assert.True((File.GetAttributes(report.ImmutableBackupPath!) & FileAttributes.ReadOnly) != 0);

            // Counts & legacy notices
            Assert.Equal(2, report.ProfileCount);
            Assert.Equal(2, report.RuleCount); // temporary rule excluded
            Assert.Equal(TransportMode.Mixed, report.ProposedPolicy.GlobalTransportMode);
            Assert.Contains(report.NoticesAndUnsupportedFields, n => n.Contains("Socks4", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(report.NoticesAndUnsupportedFields, n => n.Contains("SpeedMbps", StringComparison.OrdinalIgnoreCase));

            // Order conflict detected with legacy winner preview
            OrderConflictPreview conflict = Assert.Single(report.OrderConflicts);
            Assert.Equal("rule-a-1", conflict.LegacyWinnerRuleId);
            Assert.Equal(RouteAction.Direct, conflict.LegacyWinnerDecision.Action);

            // Commit with user approving legacy winner
            var approved = new Dictionary<string, string> { [conflict.ConflictKey] = conflict.LegacyWinnerRuleId };
            PolicyDocument committed = ProxyControlMigrator.CommitPolicyAtomically(report, targetPolicyPath, approved);

            Assert.True(File.Exists(targetPolicyPath));
            Assert.Equal(conflict.LegacyWinnerRuleId, committed.ManualConflictWinners![conflict.ConflictKey]);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                foreach (string f in Directory.GetFiles(tempRoot, "*", SearchOption.AllDirectories))
                {
                    File.SetAttributes(f, FileAttributes.Normal);
                }
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public void DryRun_FallsBack_To_Bak_When_Primary_Is_Corrupted()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), $"pcn-bak-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        try
        {
            string sourcePath = Path.Combine(tempRoot, "settings.json");
            string bakPath = sourcePath + ".bak";
            string backupDir = Path.Combine(tempRoot, "backups");

            File.WriteAllText(sourcePath, "{ corrupted json !!!");
            File.WriteAllText(bakPath, """{"CurrentMode":1,"Proxies":[],"WhiteListRules":[]}""");

            MigrationDryRunReport report = ProxyControlMigrator.DryRun(sourcePath, backupDir);
            Assert.True(report.UsedBackupFallback);
            Assert.Equal(bakPath, report.SourceFileUsed);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                foreach (string f in Directory.GetFiles(tempRoot, "*", SearchOption.AllDirectories))
                {
                    File.SetAttributes(f, FileAttributes.Normal);
                }
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public void DryRun_And_Commit_Migrate_Nested_AppSettings_Config_Preserving_Proxies_Rules_And_DirectionBoth()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), $"pcn-mig-real-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        try
        {
            string sourcePath = Path.Combine(tempRoot, "settings.json");
            string backupDir = Path.Combine(tempRoot, "backups");
            string targetPolicyPath = Path.Combine(tempRoot, "policy.v1.json");

            string realLegacySettingsJson = """
                {
                  "IsAutoStart": true,
                  "Proxies": [
                    { "Id": "p-main", "Name": "Frankfurt-VLESS", "Type": 2, "IpAddress": "127.0.0.1", "Port": 10808, "IsEnabled": true, "IsPinned": true, "SubscriptionId": "sub-1" },
                    { "Id": "p-http", "Name": "Local-HTTP", "Type": 0, "IpAddress": "127.0.0.1", "Port": 8080, "IsEnabled": true }
                  ],
                  "Config": {
                    "CurrentMode": 0,
                    "BlackListSelectedProxyId": "p-main",
                    "IsTunMode": false,
                    "IsSystemProxyEnabled": true,
                    "DisableIpv6Dns": true,
                    "EnableDoh": true,
                    "BlackListRules": [
                      { "Id": "r-app-proxy", "IsEnabled": true, "Action": 0, "TargetApps": ["C:\\Apps\\browser.exe"], "TargetHosts": ["*"] },
                      { "Id": "r-host-direct", "IsEnabled": true, "Action": 1, "TargetApps": ["*"], "TargetHosts": ["corp.local"] }
                    ],
                    "WhiteListRules": [
                      { "Id": "r-wl-1", "IsEnabled": true, "Action": 1, "TargetApps": ["C:\\Apps\\curl.exe"], "TargetHosts": ["*"] }
                    ],
                    "FirewallRules": [
                      {
                        "RuleId": "fw-legacy-lan",
                        "ScopeKind": "App",
                        "ScopeId": "C:\\Apps\\nas-sync.exe",
                        "MatchKind": "Any",
                        "DestinationPattern": "*",
                        "Action": "Direct",
                        "LanOnly": true,
                        "IsEnabled": true,
                        "Notes": "Legacy LAN rule without Direction"
                      }
                    ]
                  }
                }
                """;
            File.WriteAllText(sourcePath, realLegacySettingsJson);

            MigrationDryRunReport report = ProxyControlMigrator.DryRun(sourcePath, backupDir);

            Assert.Equal(2, report.ProfileCount);
            Assert.Equal(3, report.RuleCount);
            Assert.Equal(TransportMode.ProxyOnly, report.ProposedPolicy.GlobalTransportMode);
            Assert.Equal(PolicyListMode.BlackList, report.ProposedPolicy.ListMode);
            Assert.Equal("p-main", report.ProposedPolicy.DefaultProxyProfileId);
            Assert.Contains(report.ProposedPolicy.Profiles, p => p.ProfileId == "p-main" && p.IsPinned && p.SubscriptionId == "sub-1");
            Assert.Contains(report.ProposedPolicy.Profiles, p => p.ProfileId == "p-http" && p.Protocol == ProfileProtocol.Http);
            Assert.All(report.ProposedPolicy.Rules, r => Assert.Equal(TrafficDirection.Both, r.Direction));

            PolicyRule fwRule = Assert.Single(report.ProposedPolicy.Rules, r => r.RuleId == "fw-legacy-lan");
            Assert.True(fwRule.Decision.LanOnly);
            Assert.Equal(TrafficDirection.Both, fwRule.Direction);

            PolicyDocument committed = ProxyControlMigrator.CommitPolicyAtomically(report, targetPolicyPath);
            Assert.Equal(3, committed.Rules.Count);
            Assert.All(committed.Rules, r => Assert.Equal(TrafficDirection.Both, r.Direction));
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                foreach (string f in Directory.GetFiles(tempRoot, "*", SearchOption.AllDirectories))
                {
                    File.SetAttributes(f, FileAttributes.Normal);
                }
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public void LegacySettings_And_Pre12Policy_Load_PreservingProfiles_Proxies_RulesDirectionBoth_And_HideDuplicatesTrue()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), $"pcn-mig-vm-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        try
        {
            string settingsPath = Path.Combine(tempRoot, "settings.json");
            string policyDir = Path.Combine(tempRoot, "policy");
            Directory.CreateDirectory(policyDir);

            // Realistic old settings.json without HideDuplicates, without Direction/BlockDirection,
            // with Profiles, Proxies (one missing Name), BlackListRules, WhiteListRules, and FirewallRules.
            string oldSettingsJson = """
                {
                  "IsAutoStart": false,
                  "Proxies": [
                    { "Id": "proxy-1", "Name": "Primary SOCKS5", "Type": 2, "IpAddress": "127.0.0.1", "Port": 10808, "IsEnabled": true },
                    { "Id": "proxy-noname", "Type": 0, "IpAddress": "127.0.0.1", "Port": 8080, "IsEnabled": true }
                  ],
                  "ActiveProfileId": "prof-work",
                  "Profiles": [
                    {
                      "Id": "prof-work",
                      "Name": "Work",
                      "CurrentMode": 0,
                      "Proxies": [
                        { "Id": "proxy-1", "Name": "Primary SOCKS5", "Type": 2, "IpAddress": "127.0.0.1", "Port": 10808, "IsEnabled": true }
                      ],
                      "BlackListRules": [
                        { "Id": "prof-r1", "IsEnabled": true, "Action": 1, "TargetApps": ["git.exe"], "TargetHosts": ["*"] }
                      ],
                      "WhiteListRules": []
                    },
                    {
                      "Id": "prof-home",
                      "Name": "Home",
                      "CurrentMode": 1,
                      "Proxies": [],
                      "BlackListRules": [],
                      "WhiteListRules": null
                    }
                  ],
                  "Config": {
                    "CurrentMode": 0,
                    "BlackListSelectedProxyId": null,
                    "DefaultProxyProfileId": "proxy-1",
                    "BlackListRules": [
                      { "Id": "bl-1", "IsEnabled": true, "Action": 0, "TargetApps": ["C:\\Apps\\app.exe"], "TargetHosts": ["example.com"] }
                    ],
                    "WhiteListRules": null,
                    "FirewallRules": [
                      {
                        "RuleId": "fw-old-1",
                        "ScopeKind": "App",
                        "ScopeId": "C:\\Apps\\svc.exe",
                        "MatchKind": "Any",
                        "DestinationPattern": "*",
                        "Action": "Direct",
                        "LanOnly": true,
                        "IsEnabled": true
                      }
                    ]
                  }
                }
                """;
            File.WriteAllText(settingsPath, oldSettingsJson);

            string pre12PolicyJson = """
                {
                  "SchemaVersion": 1,
                  "Generation": 4,
                  "PolicyId": "pre12-policy",
                  "ProtectionMode": "Normal",
                  "GlobalTransportMode": "ProxyOnly",
                  "Profiles": [
                    { "ProfileId": "proxy-1", "Name": "Primary SOCKS5", "Protocol": "Socks5", "Host": "127.0.0.1", "Port": 10808, "IsEnabled": true }
                  ],
                  "Groups": [],
                  "Apps": [],
                  "Rules": [
                    {
                      "RuleId": "fw-old-1",
                      "ScopeKind": "App",
                      "ScopeId": "C:\\Apps\\svc.exe",
                      "MatchKind": "Any",
                      "DestinationPattern": "*",
                      "Decision": { "Action": "Direct", "LanOnly": true },
                      "IsEnabled": true
                    }
                  ],
                  "BlockOverlays": []
                }
                """;
            File.WriteAllText(Path.Combine(policyDir, "policy.effective.json"), pre12PolicyJson);

            var store = new PolicyStore(policyDir);
            var (loadedPolicy, isFirstRun, isDegraded, err) = store.LoadEffective();
            Assert.False(isFirstRun);
            Assert.False(isDegraded, err);
            Assert.Equal(TrafficDirection.Both, Assert.Single(loadedPolicy.Rules).Direction);
            Assert.Equal(CoreEngineKind.SingBox, loadedPolicy.ActiveCore);

            using var coord = new PolicyCoordinator(
                store,
                new NamedPipeIpcClient($"pcn-unused-mig-{Guid.NewGuid():N}", "Test", "4.0.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
            var settingsSvc = new SettingsService(settingsPath);
            var vm = new MainViewModel(coord, settingsSvc, new FakeLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                Assert.True(vm.HideDuplicates);
                Assert.True(vm.FirewallMonitorVm.HideDuplicates);
                Assert.Equal(2, vm.Proxies.Count);
                Assert.Contains(vm.Proxies, p => p.Id == "proxy-noname" && p.Name == "proxy-noname");
                Assert.Equal(2, vm.Profiles.Count);
                Assert.Equal("Work", vm.ActiveProfileName);
                Assert.All(vm.RulesList, r => Assert.Equal(BlockDirection.Both, r.BlockDirection));

                Assert.True(vm.SaveSettingsCore());

                PolicyDocument rebuilt = vm.BuildPolicyDocumentFromUi(loadedPolicy, settingsSvc.Load().Config, vm.Proxies.ToList());
                Assert.Equal(2, rebuilt.Profiles.Count);
                Assert.Equal(TrafficDirection.Both, Assert.Single(rebuilt.Rules, r => r.RuleId == "ui-BlackList-bl-1").Direction);
                PolicyRule rebuiltFw = Assert.Single(rebuilt.Rules, r => r.RuleId == "fw-old-1");
                Assert.Equal(TrafficDirection.Both, rebuiltFw.Direction);
                Assert.True(rebuiltFw.Decision.LanOnly);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                foreach (string f in Directory.GetFiles(tempRoot, "*", SearchOption.AllDirectories))
                {
                    File.SetAttributes(f, FileAttributes.Normal);
                }
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    private sealed class FakeLifecycleOps : ILifecycleSystemOperations
    {
        public bool IsAdministrator => false;
        public void DisableSafetyNet() { }
        public void RestoreSystemProxy() { }
        public void RestoreSystemDnsIfManagedByProxyControl() { }
        public void FlushSystemDnsCache() { }
        public void StopOrphanedManagedProcesses() { }
        public Task CleanupFirewallServiceAndWfpAsync() => Task.CompletedTask;
        public Task RemoveTunAdaptersAsync() => Task.CompletedTask;
        public bool RestoreHostsBaselineFallback() => false;
        public System.Windows.MessageBoxResult ShowExitPrompt(string message, string title) => System.Windows.MessageBoxResult.No;
        public void ShutdownApplication() { }
        public bool RestartAsAdmin() => false;
        public Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default)
            => Task.FromResult("Running");
    }
}
