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
            FirewallRules = new[]
            {
                new PolicyRule("fw-allow-chrome", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("r-node1", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "site1.test", new RouteDecision(RouteAction.Proxy, node1Id), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r-node2", RuleScopeKind.App, "chrome.exe", DestinationMatchKind.ExactDomain, "site2.test", new RouteDecision(RouteAction.Proxy, node2Id), Origin: PolicyRuleOrigin.Proxy)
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

    [Fact]
    public void SubscriptionImporter_Parses_SingleXrayObject_And_NestedVnextAndServers_IncludingHttpAndSocks()
    {
        string singleObjectXray = """
            {
              "remarks": "Xray-Single-VLESS",
              "outbounds": [
                {
                  "tag": "proxy",
                  "protocol": "vless",
                  "settings": {
                    "vnext": [
                      {
                        "address": "vless.example.invalid",
                        "port": 443,
                        "users": [
                          {
                            "id": "11111111-1111-4111-8111-111111111111",
                            "encryption": "none",
                            "flow": "xtls-rprx-vision"
                          }
                        ]
                      }
                    ]
                  },
                  "streamSettings": {
                    "network": "xhttp",
                    "security": "reality",
                    "xhttpSettings": { "path": "/xh", "host": "cdn.example.invalid", "mode": "auto" },
                    "realitySettings": {
                      "serverNames": ["sni.example.invalid"],
                      "fingerprint": "chrome",
                      "publicKey": "PBK_TEST",
                      "shortIds": ["0102"],
                      "spiderX": "/spx"
                    }
                  }
                },
                { "tag": "direct", "protocol": "freedom" }
              ]
            }
            """;

        SubscriptionImportResult singleRes = SubscriptionImporter.ApplySubscriptionPayload(PolicyDocument.CreateEmpty(), "sub-obj", singleObjectXray);
        Assert.True(singleRes.Success, singleRes.Error);
        ProxyProfile vless = Assert.Single(singleRes.ResultingPolicy.Profiles);
        Assert.Equal("Xray-Single-VLESS", vless.Name);
        Assert.Equal(ProfileProtocol.VLess, vless.Protocol);
        Assert.Equal("vless.example.invalid", vless.Host);
        Assert.Equal(443, vless.Port);
        Assert.Equal("11111111-1111-4111-8111-111111111111", vless.Password);
        Assert.Equal("xtls-rprx-vision", vless.Flow);
        Assert.Equal(StreamTransportKind.XHttp, vless.Transport!.Kind);
        Assert.Equal("/xh", vless.Transport.Path);
        Assert.Equal(StreamSecurityKind.Reality, vless.Security!.Kind);
        Assert.Equal("sni.example.invalid", vless.Security.ServerName);
        Assert.Equal("0102", vless.Security.ShortId);

        string arrayXray = """
            [
              {
                "remarks": "VMess-Vnext",
                "outbounds": [{
                  "protocol": "vmess",
                  "settings": { "vnext": [{ "address": "vm.example.invalid", "port": 8443, "users": [{ "id": "22222222-2222-4222-8222-222222222222", "alterId": 0, "security": "aes-128-gcm" }] }] },
                  "streamSettings": { "network": "ws", "security": "tls", "wsSettings": { "path": "/ws" }, "tlsSettings": { "serverName": "vm.example.invalid" } }
                }]
              },
              {
                "remarks": "Trojan-Servers",
                "outbounds": [{
                  "protocol": "trojan",
                  "settings": { "servers": [{ "address": "tr.example.invalid", "port": 443, "password": "tr-pw" }] },
                  "streamSettings": { "network": "raw", "security": "tls" }
                }]
              },
              {
                "remarks": "SS-Servers",
                "outbounds": [{
                  "protocol": "shadowsocks",
                  "settings": { "servers": [{ "address": "ss.example.invalid", "port": 8388, "password": "ss-pw", "method": "aes-256-gcm" }] }
                }]
              },
              {
                "remarks": "HTTP-TLS",
                "outbounds": [{
                  "protocol": "http",
                  "settings": { "servers": [{ "address": "hp.example.invalid", "port": 8443, "users": [{ "user": "hu", "pass": "hp" }] }] },
                  "streamSettings": { "security": "tls" }
                }]
              },
              {
                "remarks": "SOCKS-Servers",
                "outbounds": [{
                  "protocol": "socks",
                  "settings": { "servers": [{ "address": "sk.example.invalid", "port": 1080, "users": [{ "user": "su", "pass": "sp" }] }] }
                }]
              }
            ]
            """;

        SubscriptionImportResult arrRes = SubscriptionImporter.ApplySubscriptionPayload(PolicyDocument.CreateEmpty(), "sub-arr", arrayXray);
        Assert.True(arrRes.Success, arrRes.Error);
        Assert.Equal(5, arrRes.ImportedCount);
        Assert.Contains(arrRes.ResultingPolicy.Profiles, p => p.Name == "VMess-Vnext" && p.Protocol == ProfileProtocol.VMess && p.Encryption == "aes-128-gcm");
        Assert.Contains(arrRes.ResultingPolicy.Profiles, p => p.Name == "Trojan-Servers" && p.Protocol == ProfileProtocol.Trojan && p.Password == "tr-pw");
        Assert.Contains(arrRes.ResultingPolicy.Profiles, p => p.Name == "SS-Servers" && p.Protocol == ProfileProtocol.Shadowsocks && p.Encryption == "aes-256-gcm");
        Assert.Contains(arrRes.ResultingPolicy.Profiles, p => p.Name == "HTTP-TLS" && p.Protocol == ProfileProtocol.Https && p.Username == "hu" && p.Password == "hp" && p.UseTls);
        Assert.Contains(arrRes.ResultingPolicy.Profiles, p => p.Name == "SOCKS-Servers" && p.Protocol == ProfileProtocol.Socks5 && p.Username == "su" && p.Password == "sp");
    }

    [Fact]
    public void SubscriptionImporter_Parses_Http_Https_And_Socks_ShareLinks()
    {
        string payload = """
            http://u1:p1@h1.example.invalid:8080#H1
            https://h2.example.invalid:8443#H2
            socks5://u3:p3@s1.example.invalid:1080#S1
            socks://s2.example.invalid:1081#S2
            """;

        SubscriptionImportResult res = SubscriptionImporter.ApplySubscriptionPayload(PolicyDocument.CreateEmpty(), "sub-links", payload);
        Assert.True(res.Success, res.Error);
        Assert.Equal(4, res.ImportedCount);
        Assert.Contains(res.ResultingPolicy.Profiles, p => p.Protocol == ProfileProtocol.Http && p.Host == "h1.example.invalid");
        Assert.Contains(res.ResultingPolicy.Profiles, p => p.Protocol == ProfileProtocol.Https && p.Host == "h2.example.invalid" && p.UseTls);
        Assert.Equal(2, res.ResultingPolicy.Profiles.Count(p => p.Protocol == ProfileProtocol.Socks5));
    }
}
