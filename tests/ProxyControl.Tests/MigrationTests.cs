using ProxyControl.Domain;
using ProxyControl.Migrations;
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
}
