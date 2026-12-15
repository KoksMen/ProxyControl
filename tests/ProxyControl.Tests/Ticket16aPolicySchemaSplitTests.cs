using ProxyControl.Contracts;
using ProxyControl.Domain;
using ProxyControl.Migrations;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Services;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Ticket16aPolicySchemaSplitTests
{
    [Fact]
    public void LoadEffective_SplitsLegacyMixedRules_IntoFirewallRulesAndProxyRules_AndNormalizesLegacyMonitorProxyToAllow()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-16a-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string legacyPolicyJson = """
                {
                  "SchemaVersion": 1,
                  "Generation": 4,
                  "PolicyId": "legacy-policy-1",
                  "ProtectionMode": "Normal",
                  "GlobalTransportMode": "ProxyOnly",
                  "Profiles": [
                    { "ProfileId": "p1", "Name": "Main", "Protocol": "Socks5", "Host": "127.0.0.1", "Port": 1080, "IsEnabled": true }
                  ],
                  "Groups": [],
                  "Apps": [],
                  "Rules": [
                    {
                      "RuleId": "fw-allow-chrome",
                      "ScopeKind": "App",
                      "ScopeId": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
                      "MatchKind": "Any",
                      "DestinationPattern": "*",
                      "Decision": { "Action": "Direct", "LanOnly": false },
                      "IsEnabled": true,
                      "Direction": "Outbound",
                      "Origin": "Unspecified"
                    },
                    {
                      "RuleId": "essential-proxycontrol",
                      "ScopeKind": "App",
                      "ScopeId": "D:\\ProxyControl\\ProxyControl.exe",
                      "MatchKind": "Any",
                      "DestinationPattern": "*",
                      "Decision": { "Action": "Direct", "LanOnly": false },
                      "IsEnabled": true,
                      "Direction": "Both",
                      "Origin": "Firewall"
                    },
                    {
                      "RuleId": "monitor-legacy-proxy",
                      "ScopeKind": "App",
                      "ScopeId": "C:\\Tools\\curl.exe",
                      "MatchKind": "ExactDomain",
                      "DestinationPattern": "example.com",
                      "Decision": { "Action": "Proxy", "ProfileId": "p1", "LanOnly": false },
                      "IsEnabled": true,
                      "Direction": "Outbound",
                      "Origin": "Firewall"
                    },
                    {
                      "RuleId": "ui-BlackList-1",
                      "ScopeKind": "Global",
                      "ScopeId": null,
                      "MatchKind": "ExactDomain",
                      "DestinationPattern": "google.com",
                      "Decision": { "Action": "Proxy", "ProfileId": "p1", "LanOnly": false },
                      "IsEnabled": true,
                      "Direction": "Both",
                      "Origin": "Proxy"
                    },
                    {
                      "RuleId": "custom-proxy-rule",
                      "ScopeKind": "Global",
                      "ScopeId": null,
                      "MatchKind": "ExactDomain",
                      "DestinationPattern": "github.com",
                      "Decision": { "Action": "Direct", "LanOnly": false },
                      "IsEnabled": true,
                      "Direction": "Both",
                      "Origin": "Proxy"
                    }
                  ],
                  "BlockOverlays": []
                }
                """;

            File.WriteAllText(Path.Combine(tempDir, "policy.effective.json"), legacyPolicyJson);
            var store = new PolicyStore(tempDir);

            var (policy, isFirstRun, isDegraded, error) = store.LoadEffective();

            Assert.False(isFirstRun);
            Assert.False(isDegraded);
            Assert.Null(error);

            Assert.NotNull(policy.FirewallRules);
            Assert.NotNull(policy.ProxyRules);

            Assert.Equal(3, policy.FirewallRules.Count);
            Assert.Contains(policy.FirewallRules, r => r.RuleId == "fw-allow-chrome" && r.Origin == PolicyRuleOrigin.Firewall);
            Assert.Contains(policy.FirewallRules, r => r.RuleId == "essential-proxycontrol" && r.Origin == PolicyRuleOrigin.Firewall);

            PolicyRule? monitorRule = policy.FirewallRules.FirstOrDefault(r => r.RuleId == "monitor-legacy-proxy");
            Assert.NotNull(monitorRule);
            Assert.Equal(PolicyRuleOrigin.Firewall, monitorRule!.Origin);
            Assert.Equal(RouteAction.Direct, monitorRule.Decision.Action);
            Assert.Null(monitorRule.Decision.ProfileId);

            Assert.Equal(2, policy.ProxyRules.Count);
            Assert.Contains(policy.ProxyRules, r => r.RuleId == "ui-BlackList-1" && r.Origin == PolicyRuleOrigin.Proxy);
            Assert.Contains(policy.ProxyRules, r => r.RuleId == "custom-proxy-rule" && r.Origin == PolicyRuleOrigin.Proxy);
            Assert.DoesNotContain(policy.ProxyRules, r => r.RuleId == "monitor-legacy-proxy");

            // Roundtrip with explicit split lists must preserve FirewallRules and ProxyRules
            store.SaveEffective(policy);
            var (reloaded, _, _, reloadError) = store.LoadEffective();
            Assert.Null(reloadError);
            Assert.Equal(3, reloaded.FirewallRules!.Count);
            Assert.Equal(2, reloaded.ProxyRules!.Count);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void MigratorDryRun_SplitsLegacyTrafficAndFirewallRules_AndConvertsMonitorProxyToFirewallAllow()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), $"pcn-16a-mig-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        try
        {
            string sourcePath = Path.Combine(tempRoot, "settings.json");
            string backupDir = Path.Combine(tempRoot, "backups");

            string legacyJson = """
                {
                  "CurrentMode": 0,
                  "BlackListSelectedProxyId": "p1",
                  "Proxies": [
                    { "Id": "p1", "Name": "Main", "Type": 2, "IpAddress": "127.0.0.1", "Port": 1080, "IsEnabled": true }
                  ],
                  "BlackListRules": [
                    { "Id": "r-proxy", "IsEnabled": true, "Action": 0, "TargetApps": ["chrome.exe"], "TargetHosts": ["google.com"] }
                  ],
                  "FirewallRules": [
                    { "RuleId": "fw-1", "ScopeKind": "App", "ScopeId": "chrome.exe", "MatchKind": "Any", "DestinationPattern": "*", "Action": "Direct", "IsEnabled": true },
                    { "RuleId": "monitor-1", "ScopeKind": "App", "ScopeId": "curl.exe", "MatchKind": "ExactDomain", "DestinationPattern": "example.com", "Action": "Proxy", "ProxyId": "p1", "IsEnabled": true }
                  ]
                }
                """;
            File.WriteAllText(sourcePath, legacyJson);

            MigrationDryRunReport report = ProxyControlMigrator.DryRun(sourcePath, backupDir);
            PolicyDocument doc = report.ProposedPolicy;

            Assert.NotNull(doc.FirewallRules);
            Assert.NotNull(doc.ProxyRules);

            Assert.Equal(2, doc.FirewallRules!.Count);
            Assert.Contains(doc.FirewallRules, r => r.RuleId == "fw-1" && r.Origin == PolicyRuleOrigin.Firewall);

            PolicyRule? monitorRule = doc.FirewallRules.FirstOrDefault(r => r.RuleId == "monitor-1");
            Assert.NotNull(monitorRule);
            Assert.Equal(PolicyRuleOrigin.Firewall, monitorRule!.Origin);
            Assert.Equal(RouteAction.Direct, monitorRule.Decision.Action);
            Assert.Null(monitorRule.Decision.ProfileId);

            Assert.Single(doc.ProxyRules!);
            Assert.Equal("r-proxy-1", doc.ProxyRules[0].RuleId);
            Assert.Equal(PolicyRuleOrigin.Proxy, doc.ProxyRules[0].Origin);
            Assert.Equal(RouteAction.Proxy, doc.ProxyRules[0].Decision.Action);
        }
        finally
        {
            if (Directory.Exists(tempRoot))
            {
                foreach (string file in Directory.EnumerateFiles(tempRoot, "*", SearchOption.AllDirectories))
                {
                    File.SetAttributes(file, FileAttributes.Normal);
                }
                Directory.Delete(tempRoot, recursive: true);
            }
        }
    }

    [Fact]
    public void UiPolicySynchronizer_BuildPolicyDocumentFromUi_PopulatesSplitFirewallAndProxyRules_AndPreservesRulesCompatibility()
    {
        var sync = new UiPolicySynchronizer();
        var baseDoc = PolicyDocument.CreateEmpty() with
        {
            FirewallRules = new[]
            {
                new PolicyRule(
                    RuleId: EssentialRuleConventions.ProxyControlRuleId,
                    ScopeKind: RuleScopeKind.App,
                    ScopeId: @"D:\ProxyControl\ProxyControl.exe",
                    MatchKind: DestinationMatchKind.Any,
                    DestinationPattern: "*",
                    Decision: new RouteDecision(RouteAction.Direct),
                    Origin: PolicyRuleOrigin.Firewall)
            }
        };

        var config = new AppConfig
        {
            CurrentMode = RuleMode.BlackList,
            BlackListRules = new List<TrafficRule>
            {
                new TrafficRule
                {
                    Id = "rule-1",
                    IsEnabled = true,
                    Action = RuleAction.Proxy,
                    ProxyId = "p1",
                    TargetApps = new List<string> { "*" },
                    TargetHosts = new List<string> { "google.com" }
                }
            },
            FirewallRules = new List<SavedFirewallRule>
            {
                new SavedFirewallRule
                {
                    RuleId = "fw-chrome",
                    ScopeKind = "App",
                    ScopeId = @"C:\Program Files\Google\Chrome\Application\chrome.exe",
                    MatchKind = "Any",
                    DestinationPattern = "*",
                    Action = "Direct",
                    Direction = "Outbound",
                    IsEnabled = true
                }
            }
        };

        var proxies = new List<ProxyItem>
        {
            new ProxyItem
            {
                Id = "p1",
                Name = "Main",
                Type = ProxyType.Socks5,
                IpAddress = "127.0.0.1",
                Port = 1080,
                IsEnabled = true
            }
        };

        var input = new UiPolicySyncInput(
            SelectedFirewallMode: FirewallMode.Normal,
            RoutingMode: ProxyRoutingMode.SystemProxy,
            LocalProxyPort: 8000,
            UseImmediateRuleReapplyV350: false,
            ActiveCoreEngine: CoreEngineKind.SingBox,
            LocalDnsPort: 53,
            SelectedBlackListProfileId: "p1");

        PolicyDocument built = sync.BuildPolicyDocumentFromUi(baseDoc, config, proxies, input);

        Assert.NotNull(built.FirewallRules);
        Assert.NotNull(built.ProxyRules);
        Assert.Equal(2, built.FirewallRules!.Count);
        Assert.Contains(built.FirewallRules, r => r.RuleId == "fw-chrome" && r.Origin == PolicyRuleOrigin.Firewall);
        Assert.Contains(built.FirewallRules, r => r.RuleId == EssentialRuleConventions.ProxyControlRuleId && r.Origin == PolicyRuleOrigin.Firewall);

        Assert.Single(built.ProxyRules!);
        Assert.Equal("ui-BlackList-rule-1", built.ProxyRules[0].RuleId);
        Assert.Equal(PolicyRuleOrigin.Proxy, built.ProxyRules[0].Origin);

        // Backward-compatibility Rules list still contains all rules
        Assert.Equal(3, built.Rules.Count);
    }

    [Fact]
    public void UiPolicySynchronizer_DeserializePolicyDocument_NormalizesLegacyJson()
    {
        string legacyJson = """
            {
              "SchemaVersion": 1,
              "Generation": 2,
              "PolicyId": "p-legacy",
              "ProtectionMode": "Normal",
              "GlobalTransportMode": "ProxyOnly",
              "Profiles": [],
              "Groups": [],
              "Apps": [],
              "Rules": [
                {
                  "RuleId": "monitor-1",
                  "ScopeKind": "App",
                  "ScopeId": "curl.exe",
                  "MatchKind": "ExactDomain",
                  "DestinationPattern": "example.com",
                  "Decision": { "Action": "Proxy", "ProfileId": "p1", "LanOnly": false },
                  "IsEnabled": true,
                  "Direction": "Outbound",
                  "Origin": "Firewall"
                },
                {
                  "RuleId": "ui-BlackList-1",
                  "ScopeKind": "Global",
                  "ScopeId": null,
                  "MatchKind": "ExactDomain",
                  "DestinationPattern": "google.com",
                  "Decision": { "Action": "Proxy", "ProfileId": "p1", "LanOnly": false },
                  "IsEnabled": true,
                  "Direction": "Both",
                  "Origin": "Proxy"
                }
              ],
              "BlockOverlays": []
            }
            """;

        PolicyDocument doc = UiPolicySynchronizer.DeserializePolicyDocument(legacyJson);

        Assert.NotNull(doc.FirewallRules);
        Assert.NotNull(doc.ProxyRules);
        Assert.Single(doc.FirewallRules!);
        Assert.Equal(RouteAction.Direct, doc.FirewallRules[0].Decision.Action);
        Assert.Null(doc.FirewallRules[0].Decision.ProfileId);
        Assert.Single(doc.ProxyRules!);
        Assert.Equal("ui-BlackList-1", doc.ProxyRules[0].RuleId);
    }
}
