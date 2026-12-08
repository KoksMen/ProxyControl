using System.Text;
using ProxyControl.Cores;
using ProxyControl.Domain;
using ProxyControl.Policy;
using Xunit;

namespace ProxyControl.Tests;

public sealed class SubscriptionImporterTests
{
    [Fact]
    public void SubscriptionImporter_Preserves_ExistingProfiles_On_HtmlOrMalformed_Payload()
    {
        var existing = new ProxyProfile("stable-1", "Existing", ProfileProtocol.Trojan, "example.invalid", 443, Password: "pw", SubscriptionId: "sub-1");
        var policy = PolicyDocument.CreateEmpty() with { Profiles = new[] { existing } };

        SubscriptionImportResult htmlRes = SubscriptionImporter.ApplySubscriptionPayload(policy, "sub-1", "<!DOCTYPE html><html><body>502 Bad Gateway</body></html>");
        Assert.False(htmlRes.Success);
        Assert.Single(htmlRes.ResultingPolicy.Profiles);
        Assert.Equal("stable-1", htmlRes.ResultingPolicy.Profiles[0].ProfileId);

        SubscriptionImportResult badRes = SubscriptionImporter.ApplySubscriptionPayload(policy, "sub-1", "not-a-valid-subscription");
        Assert.False(badRes.Success);
        Assert.Single(badRes.ResultingPolicy.Profiles);
    }

    [Fact]
    public void SubscriptionImporter_Preserves_StableProfileId_Across_Updates_And_Renames()
    {
        string raw1 = """
            vless://00000000-0000-0000-0000-000000000001@node1.example.invalid:443?security=tls#Node1
            trojan://secretpass@node2.example.invalid:443?security=tls#Node2
            """;
        string b64Payload1 = Convert.ToBase64String(Encoding.UTF8.GetBytes(raw1));

        SubscriptionImportResult first = SubscriptionImporter.ApplySubscriptionPayload(PolicyDocument.CreateEmpty(), "sub-main", b64Payload1);
        Assert.True(first.Success, first.Error);
        Assert.Equal(2, first.ImportedCount);

        string node1Id = first.ResultingPolicy.Profiles.Single(p => p.Host == "node1.example.invalid").ProfileId;
        string node2Id = first.ResultingPolicy.Profiles.Single(p => p.Host == "node2.example.invalid").ProfileId;

        // Second update renames Node1 -> Node1-Renamed and keeps Node2
        string raw2 = """
            vless://00000000-0000-0000-0000-000000000001@node1.example.invalid:443?security=tls#Node1-Renamed
            trojan://secretpass@node2.example.invalid:443?security=tls#Node2
            """;
        SubscriptionImportResult second = SubscriptionImporter.ApplySubscriptionPayload(first.ResultingPolicy, "sub-main", raw2);
        Assert.True(second.Success, second.Error);
        Assert.Equal(2, second.PreservedIdCount);
        Assert.Equal(node1Id, second.ResultingPolicy.Profiles.Single(p => p.Host == "node1.example.invalid").ProfileId);
        Assert.Equal("Node1-Renamed", second.ResultingPolicy.Profiles.Single(p => p.ProfileId == node1Id).Name);
        Assert.Equal(node2Id, second.ResultingPolicy.Profiles.Single(p => p.Host == "node2.example.invalid").ProfileId);
    }

    [Fact]
    public void SubscriptionImporter_Removing_Referenced_Profile_Creates_Conflict_And_Blocks_Only_Affected_Rule()
    {
        string raw1 = """
            vless://00000000-0000-0000-0000-000000000001@node1.example.invalid:443?security=tls#Node1
            trojan://secretpass@node2.example.invalid:443?security=tls#Node2
            """;
        SubscriptionImportResult first = SubscriptionImporter.ApplySubscriptionPayload(PolicyDocument.CreateEmpty(), "sub-main", raw1);
        string node1Id = first.ResultingPolicy.Profiles.Single(p => p.Host == "node1.example.invalid").ProfileId;
        string node2Id = first.ResultingPolicy.Profiles.Single(p => p.Host == "node2.example.invalid").ProfileId;

        var policyWithRules = first.ResultingPolicy with
        {
            Profiles = first.ResultingPolicy.Profiles.Select(p => p with { IsPinned = true }).ToArray(),
            Rules = new[]
            {
                new PolicyRule("r-node1", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "site1.test", new RouteDecision(RouteAction.Proxy, node1Id)),
                new PolicyRule("r-node2", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "site2.test", new RouteDecision(RouteAction.Proxy, node2Id))
            }
        };

        // Subscription refresh removes Node1, keeps Node2
        string raw2 = "trojan://secretpass@node2.example.invalid:443?security=tls#Node2";
        SubscriptionImportResult second = SubscriptionImporter.ApplySubscriptionPayload(policyWithRules, "sub-main", raw2);

        Assert.True(second.Success);
        Assert.Equal(1, second.RemovedCount);
        Assert.Contains(second.NewConflicts, c => c.Code == "MissingProxyProfile" && c.ConflictingRuleIds.Contains("r-node1"));

        var eval = new PolicyEvaluator(second.ResultingPolicy);
        // Affected rule is blocked (never Direct fallback!)
        PolicyEvaluationResult affected = eval.Evaluate(new ConnectionQuery("chrome.exe", "site1.test"));
        Assert.Equal(RouteAction.Block, affected.Action);
        Assert.Equal(PriorityLevel.ConflictBlock, affected.WinningLevel);

        // Independent rule continues working
        PolicyEvaluationResult unaffected = eval.Evaluate(new ConnectionQuery("chrome.exe", "site2.test"));
        Assert.Equal(RouteAction.Proxy, unaffected.Action);
        Assert.Equal(node2Id, unaffected.ProfileId);
    }
}
