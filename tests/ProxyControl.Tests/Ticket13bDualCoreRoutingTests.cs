using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Nodes;
using ProxyControl.Contracts;
using ProxyControl.Cores;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Services;
using ProxyControl.ViewModels;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Ticket13bDualCoreRoutingTests
{
    private static ProxyProfile CreateTestProfile(string id = "p1") => new(
        ProfileId: id,
        Name: "TestVless",
        Protocol: ProfileProtocol.VLess,
        Host: "proxy.example.invalid",
        Port: 443,
        Password: "11111111-1111-1111-1111-111111111111",
        Encryption: "none");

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

    [Fact]
    public async Task SingBox_BootstrapDnsDirect_LocalDnsProxy_Doh_AaaaDrop_And_SelfBypassBeforeHijack_PassCliCheck()
    {
        ProxyProfile profile = CreateTestProfile();
        PolicyDocument policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = TransportMode.Mixed,
            Profiles = new[] { profile },
            Rules = new[]
            {
                new PolicyRule(
                    EssentialRuleConventions.ProxyControlRuleId,
                    RuleScopeKind.App,
                    @"C:\Program Files\ProxyControl\ProxyControl.exe",
                    DestinationMatchKind.Any,
                    "*",
                    new RouteDecision(RouteAction.Direct))
            }
        };

        // 1. Local DNS proxy active + IPv4-only -> dns.final = local-dns-proxy, bootstrap-dns detour = direct, AAAA drop rule, self-bypass precedes hijack-dns
        string localDnsJson = SingBoxConfigGenerator.GenerateTransportConfig(
            profile,
            new SingBoxRuntimeOptions(
                TransportMode: TransportMode.Mixed,
                LocalMixedPort: 10809,
                Ipv4OnlyDns: true,
                BootstrapDnsServer: "8.8.8.8",
                EnableLocalDnsProxy: true,
                LocalDnsPort: 53,
                EnableDoh: true,
                DohEndpoint: "https://cloudflare-dns.com/dns-query"),
            policy);

        JsonNode localRoot = JsonNode.Parse(localDnsJson)!;
        JsonArray servers = localRoot["dns"]!["servers"]!.AsArray();
        JsonNode? bootstrap = servers.FirstOrDefault(s => s?["tag"]?.GetValue<string>() == "bootstrap-dns");
        Assert.NotNull(bootstrap);
        Assert.Equal("direct", bootstrap!["detour"]?.GetValue<string>());
        Assert.Equal("8.8.8.8", bootstrap["server"]?.GetValue<string>());

        JsonNode? localDnsServer = servers.FirstOrDefault(s => s?["tag"]?.GetValue<string>() == "local-dns-proxy");
        Assert.NotNull(localDnsServer);
        Assert.Equal("127.0.0.1", localDnsServer!["server"]?.GetValue<string>());
        Assert.Equal(53, localDnsServer["server_port"]?.GetValue<int>());
        Assert.Equal("direct", localDnsServer["detour"]?.GetValue<string>());
        Assert.Equal("local-dns-proxy", localRoot["dns"]!["final"]?.GetValue<string>());
        Assert.Equal("ipv4_only", localRoot["dns"]!["strategy"]?.GetValue<string>());

        JsonArray? dnsRules = localRoot["dns"]!["rules"]?.AsArray();
        Assert.NotNull(dnsRules);
        Assert.Contains(dnsRules!, r =>
            r?["action"]?.GetValue<string>() == "predefined"
            && r["rcode"]?.GetValue<string>() == "NOERROR"
            && r["query_type"]?.AsArray().Any(q => q?.GetValue<string>() == "AAAA") == true);

        JsonArray routeRules = localRoot["route"]!["rules"]!.AsArray();
        int selfBypassIdx = -1;
        int hijackIdx = -1;
        for (int i = 0; i < routeRules.Count; i++)
        {
            JsonObject r = routeRules[i]!.AsObject();
            if (selfBypassIdx < 0
                && r["inbound"]?.AsArray().Any(x => x?.GetValue<string>() == "tun-in") == true
                && r["process_name"]?.AsArray().Any(x => x?.GetValue<string>() == "ProxyControl.exe") == true
                && r["outbound"]?.GetValue<string>() == "direct")
            {
                selfBypassIdx = i;
            }
            if (hijackIdx < 0 && r["action"]?.GetValue<string>() == "hijack-dns")
            {
                hijackIdx = i;
            }
        }
        Assert.True(selfBypassIdx >= 0, "Expected tun-in self-bypass rule");
        Assert.True(hijackIdx >= 0, "Expected hijack-dns rule");
        Assert.True(selfBypassIdx < hijackIdx, "Self-bypass for ProxyControl.exe on tun-in must precede hijack-dns to avoid DNS loop.");

        // Essential ProxyControl rule must NOT short-circuit mixed-in auth_user forwarding to direct
        int authUserIdx = -1;
        for (int i = 0; i < routeRules.Count; i++)
        {
            if (routeRules[i]!["auth_user"] != null)
            {
                authUserIdx = i;
                break;
            }
        }
        Assert.True(authUserIdx >= 0);
        Assert.DoesNotContain(routeRules.Take(authUserIdx), r =>
            r?["process_path"]?.AsArray().Any(p => p?.GetValue<string>()?.EndsWith("ProxyControl.exe", StringComparison.OrdinalIgnoreCase) == true) == true
            && r["inbound"] == null);

        // 2. DoH enabled without local DNS proxy + IPv6 allowed -> doh-dns server used as final, prefer_ipv4, no AAAA drop
        string dohDirectJson = SingBoxConfigGenerator.GenerateTransportConfig(
            profile,
            new SingBoxRuntimeOptions(
                TransportMode: TransportMode.TunOnly,
                Ipv4OnlyDns: false,
                BootstrapDnsServer: "1.1.1.1",
                EnableLocalDnsProxy: false,
                EnableDoh: true,
                DohEndpoint: "https://dns.google/dns-query"),
            policy);

        JsonNode dohRoot = JsonNode.Parse(dohDirectJson)!;
        Assert.Equal("prefer_ipv4", dohRoot["dns"]!["strategy"]?.GetValue<string>());
        Assert.Equal("doh-dns", dohRoot["dns"]!["final"]?.GetValue<string>());
        Assert.Contains(dohRoot["dns"]!["servers"]!.AsArray(), s =>
            s?["tag"]?.GetValue<string>() == "doh-dns"
            && s["type"]?.GetValue<string>() == "https"
            && s["server"]?.GetValue<string>() == "dns.google"
            && s["detour"]?.GetValue<string>() == "direct");

        string? sbExe = FindCoreExe("sing-box.exe");
        Assert.NotNull(sbExe);
        var mgr = new CoreProcessManager(new InMemoryDiagnosticSink());
        CliConfigValidationResult res1 = await mgr.ValidateConfigViaCliAsync(CoreEngineKind.SingBox, sbExe!, localDnsJson, "13b-sb-localdns");
        Assert.True(res1.IsValid, res1.SanitizedOutput);
        CliConfigValidationResult res2 = await mgr.ValidateConfigViaCliAsync(CoreEngineKind.SingBox, sbExe!, dohDirectJson, "13b-sb-doh");
        Assert.True(res2.IsValid, res2.SanitizedOutput);
    }

    [Fact]
    public async Task SingBox_PreservesNonLanDefaults_GroupDestBeforeGroupDefault_Schedules_FullPath_And_LanOnlyMulticast()
    {
        ProxyProfile profile = CreateTestProfile();
        DateTimeOffset now = new(2026, 12, 11, 14, 0, 0, TimeSpan.Zero); // Friday 14:00

        var policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = TransportMode.TunOnly,
            ListMode = PolicyListMode.WhiteList,
            DefaultProxyProfileId = "p1",
            Profiles = new[] { profile },
            Groups = new[]
            {
                new PolicyGroup("grp-parent", "Parent", DefaultRoute: new RouteDecision(RouteAction.Direct)),
                new PolicyGroup("grp-child", "Child", ParentGroupId: "grp-parent", DefaultRoute: new RouteDecision(RouteAction.Direct))
            },
            Apps = new[]
            {
                new AppPolicyEntry(@"C:\Apps\DirectApp\app.exe", "DirectApp", Array.Empty<string>(), DefaultRoute: new RouteDecision(RouteAction.Direct)),
                new AppPolicyEntry(@"C:\Apps\ProxyApp\app.exe", "ProxyApp", Array.Empty<string>(), DefaultRoute: new RouteDecision(RouteAction.Proxy, "p1")),
                new AppPolicyEntry(@"C:\Apps\GroupMember\member.exe", "GroupMember", new[] { "grp-child" }, DefaultRoute: new RouteDecision(RouteAction.Direct)),
                new AppPolicyEntry(@"C:\Apps\ModeDefault\mode.exe", "ModeDefault", Array.Empty<string>(), DefaultRoute: null)
            },
            FirewallRules = new[]
            {
                new PolicyRule("fw-direct-app", RuleScopeKind.App, @"C:\Apps\DirectApp\app.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-proxy-app", RuleScopeKind.App, @"C:\Apps\ProxyApp\app.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-member-app", RuleScopeKind.App, @"C:\Apps\GroupMember\member.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-mode-app", RuleScopeKind.App, @"C:\Apps\ModeDefault\mode.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("r-lan-global", RuleScopeKind.Global, null, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct, LanOnly: true), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                // Level 2 App destination rule: must beat App DefaultRoute (Level 5)!
                new PolicyRule("r-app-dest", RuleScopeKind.App, @"C:\Apps\GroupMember\member.exe", DestinationMatchKind.ExactDomain, "proxied-group.example", new RouteDecision(RouteAction.Proxy, "p1"), Origin: PolicyRuleOrigin.Proxy),
                // Expired rule must NOT be emitted
                new PolicyRule("r-expired", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "expired.example", new RouteDecision(RouteAction.Direct), ExpiresAtUtc: now.AddMinutes(-5), Origin: PolicyRuleOrigin.Proxy),
                // Out-of-schedule rule must NOT be emitted
                new PolicyRule("r-night-only", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "night.example", new RouteDecision(RouteAction.Direct),
                    IsScheduleEnabled: true, ScheduleStart: TimeSpan.FromHours(22), ScheduleEnd: TimeSpan.FromHours(23), Origin: PolicyRuleOrigin.Proxy),
                // Active scheduled rule MUST be emitted
                new PolicyRule("r-day-active", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "day.example", new RouteDecision(RouteAction.Direct),
                    IsScheduleEnabled: true, ScheduleStart: TimeSpan.FromHours(13), ScheduleEnd: TimeSpan.FromHours(15), ScheduleDays: new[] { DayOfWeek.Friday }, Origin: PolicyRuleOrigin.Proxy)
            }
        };

        string sbJson = SingBoxConfigGenerator.GenerateTransportConfig(
            profile,
            new SingBoxRuntimeOptions(TransportMode: TransportMode.TunOnly, EvaluationTime: now),
            policy);

        JsonArray rules = JsonNode.Parse(sbJson)!["route"]!["rules"]!.AsArray();

        // 1. Non-LanOnly App defaults preserved with strict normalized full path (process_path, not process_name)
        Assert.Contains(rules, r =>
            r?["outbound"]?.GetValue<string>() == "direct"
            && r["process_path"]?.AsArray().Any(p => p?.GetValue<string>() == @"C:\Apps\DirectApp\app.exe") == true);
        Assert.Contains(rules, r =>
            r?["outbound"]?.GetValue<string>() == "proxy"
            && r["process_path"]?.AsArray().Any(p => p?.GetValue<string>() == @"C:\Apps\ProxyApp\app.exe") == true);

        // 2. WhiteList mode default (Direct) preserved for ModeDefault app with null DefaultRoute
        Assert.Contains(rules, r =>
            r?["outbound"]?.GetValue<string>() == "direct"
            && r["process_path"]?.AsArray().Any(p => p?.GetValue<string>() == @"C:\Apps\ModeDefault\mode.exe") == true);

        // 3. Group destination (Level 6, on parent group) precedes Group default (Level 7, inherited from child group)
        int grpDestIdx = -1;
        int grpDefIdx = -1;
        for (int i = 0; i < rules.Count; i++)
        {
            JsonObject r = rules[i]!.AsObject();
            bool hasMember = r["process_path"]?.AsArray().Any(p => p?.GetValue<string>() == @"C:\Apps\GroupMember\member.exe") == true;
            if (!hasMember) continue;
            if (grpDestIdx < 0 && r["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "proxied-group.example") == true && r["outbound"]?.GetValue<string>() == "proxy")
                grpDestIdx = i;
            if (grpDefIdx < 0 && r["domain"] == null && r["outbound"]?.GetValue<string>() == "direct")
                grpDefIdx = i;
        }
        Assert.True(grpDestIdx >= 0, "Expected inherited parent Group destination rule for member.exe");
        Assert.True(grpDefIdx >= 0, "Expected Group default route for member.exe");
        Assert.True(grpDestIdx < grpDefIdx, "Group destination rule (Level 6) must precede Group default route (Level 7).");

        // 4. Schedules and expiration respected
        Assert.DoesNotContain(rules, r => r?["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "expired.example") == true);
        Assert.DoesNotContain(rules, r => r?["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "night.example") == true);
        Assert.Contains(rules, r => r?["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "day.example") == true);

        // 5. LanOnly allows multicast/broadcast BEFORE non-private block
        int lanPrivateIdx = -1;
        int lanMulticastIdx = -1;
        int lanNonPrivateBlockIdx = -1;
        for (int i = 0; i < rules.Count; i++)
        {
            JsonObject r = rules[i]!.AsObject();
            if (lanPrivateIdx < 0 && r["ip_is_private"]?.GetValue<bool>() == true && r["invert"] == null && r["outbound"]?.GetValue<string>() == "direct")
                lanPrivateIdx = i;
            if (lanMulticastIdx < 0 && r["ip_cidr"]?.AsArray().Any(c => c?.GetValue<string>() == "224.0.0.0/4") == true && r["outbound"]?.GetValue<string>() == "direct")
                lanMulticastIdx = i;
            if (lanNonPrivateBlockIdx < 0 && r["ip_is_private"]?.GetValue<bool>() == true && r["invert"]?.GetValue<bool>() == true && r["outbound"]?.GetValue<string>() == "block")
                lanNonPrivateBlockIdx = i;
        }
        Assert.True(lanPrivateIdx >= 0);
        Assert.True(lanMulticastIdx >= 0, "LanOnly must permit multicast/broadcast ranges.");
        Assert.True(lanNonPrivateBlockIdx >= 0);
        Assert.True(lanMulticastIdx < lanNonPrivateBlockIdx, "LanOnly multicast/broadcast allow must precede non-private block.");

        string? sbExe = FindCoreExe("sing-box.exe");
        Assert.NotNull(sbExe);
        var mgr = new CoreProcessManager(new InMemoryDiagnosticSink());
        CliConfigValidationResult cliRes = await mgr.ValidateConfigViaCliAsync(CoreEngineKind.SingBox, sbExe!, sbJson, "13b-sb-rules");
        Assert.True(cliRes.IsValid, cliRes.SanitizedOutput);
    }

    [Fact]
    public async Task Xray_TunConfig_HasInterfaceParams_Sniffing_SelfBypass_And_PortCollisionLoopbackProtection()
    {
        ProxyProfile profile = CreateTestProfile();
        PolicyDocument policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = TransportMode.Mixed,
            LocalProxyPort = 10810,
            Profiles = new[] { profile },
            ActiveCore = CoreEngineKind.Xray
        };

        // Deliberate collision: LocalSocksPort=10809, LocalHttpPort=10810 == LocalProxyPort=10810!
        string xrayJson = XrayConfigGenerator.GenerateTransportConfig(
            profile,
            new XrayRuntimeOptions(
                TransportMode: TransportMode.Mixed,
                LocalSocksPort: 10809,
                LocalHttpPort: 10810,
                LocalProxyPort: 10810,
                TunInterfaceName: "ProxyControlNextTUN",
                TunAddressCidr: "172.19.0.1/30",
                TunMtu: 1400,
                Ipv4OnlyDns: false),
            policy);

        JsonNode root = JsonNode.Parse(xrayJson)!;
        JsonArray inbounds = root["inbounds"]!.AsArray();
        JsonNode socksIn = inbounds.First(i => i?["tag"]?.GetValue<string>() == "socks-in")!;
        JsonNode httpIn = inbounds.First(i => i?["tag"]?.GetValue<string>() == "http-in")!;
        JsonNode tunIn = inbounds.First(i => i?["tag"]?.GetValue<string>() == "tun-in")!;

        int socksPort = socksIn["port"]!.GetValue<int>();
        int httpPort = httpIn["port"]!.GetValue<int>();
        Assert.NotEqual(10810, socksPort);
        Assert.NotEqual(10810, httpPort);
        Assert.NotEqual(socksPort, httpPort);

        // TUN interface settings + sniffing
        JsonObject tunSettings = tunIn["settings"]!.AsObject();
        Assert.Equal("ProxyControlNextTUN", tunSettings["name"]?.GetValue<string>());
        Assert.Equal(1400, tunSettings["MTU"]?.GetValue<int>());
        Assert.Equal("auto", tunSettings["autoOutboundsInterface"]?.GetValue<string>());
        Assert.Contains("172.19.0.1/30", tunSettings["gateway"]!.AsArray().Select(g => g!.GetValue<string>()));
        Assert.Contains("0.0.0.0/0", tunSettings["autoSystemRoutingTable"]!.AsArray().Select(r => r!.GetValue<string>()));
        Assert.Contains("::/0", tunSettings["autoSystemRoutingTable"]!.AsArray().Select(r => r!.GetValue<string>()));

        JsonObject sniffing = tunIn["sniffing"]!.AsObject();
        Assert.True(sniffing["enabled"]?.GetValue<bool>());
        Assert.Contains("tls", sniffing["destOverride"]!.AsArray().Select(x => x!.GetValue<string>()));

        JsonArray rules = root["routing"]!["rules"]!.AsArray();
        // Self-bypass rule on tun-in for ProxyControl.exe & xray.exe
        Assert.Contains(rules, r =>
            r?["outboundTag"]?.GetValue<string>() == "direct"
            && r["inboundTag"]?.AsArray().Any(t => t?.GetValue<string>() == "tun-in") == true
            && r["process"]?.AsArray().Any(p => p?.GetValue<string>() == "ProxyControl.exe") == true
            && r["process"]?.AsArray().Any(p => p?.GetValue<string>() == "xray.exe") == true);

        // Loopback self-proxying block rule protects socks-in, http-in, and LocalProxyPort
        Assert.Contains(rules, r =>
            r?["outboundTag"]?.GetValue<string>() == "block"
            && r["ip"]?.AsArray().Any(ip => ip?.GetValue<string>() == "127.0.0.0/8") == true
            && (r["port"]?.GetValue<string>()?.Contains(httpPort.ToString()) ?? false)
            && (r["port"]?.GetValue<string>()?.Contains("10810") ?? false));

        string? xrayExe = FindCoreExe("xray.exe");
        Assert.NotNull(xrayExe);
        var mgr = new CoreProcessManager(new InMemoryDiagnosticSink());
        CliConfigValidationResult res = await mgr.ValidateConfigViaCliAsync(CoreEngineKind.Xray, xrayExe!, xrayJson, "13b-xray-tun");
        Assert.True(res.IsValid, res.SanitizedOutput);
    }

    [Fact]
    public async Task Xray_PolicyRulesPrecedenceOverInboundUser_AppGroupRules_Schedules_And_LanOnlyMulticastPairedBlock()
    {
        ProxyProfile profile = CreateTestProfile();
        DateTimeOffset now = new(2026, 12, 11, 14, 0, 0, TimeSpan.Zero);

        var policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.AllowOutgoing,
            GlobalTransportMode = TransportMode.Mixed,
            ListMode = PolicyListMode.WhiteList,
            DefaultProxyProfileId = "p1",
            Profiles = new[] { profile },
            Groups = new[]
            {
                new PolicyGroup("grp-parent", "Parent", DefaultRoute: new RouteDecision(RouteAction.Direct)),
                new PolicyGroup("grp-child", "Child", ParentGroupId: "grp-parent", DefaultRoute: new RouteDecision(RouteAction.Direct))
            },
            Apps = new[]
            {
                new AppPolicyEntry(@"C:\Apps\Tool\tool.exe", "Tool", Array.Empty<string>(), DefaultRoute: new RouteDecision(RouteAction.Direct)),
                new AppPolicyEntry(@"C:\Apps\Member\member.exe", "Member", new[] { "grp-child" }, DefaultRoute: new RouteDecision(RouteAction.Direct))
            },
            Rules = new[]
            {
                new PolicyRule("r-global-block", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "blocked-by-policy.example", new RouteDecision(RouteAction.Block)),
                new PolicyRule("r-app-dest", RuleScopeKind.App, @"C:\Apps\Member\member.exe", DestinationMatchKind.ExactDomain, "grp-site.example", new RouteDecision(RouteAction.Proxy, "p1")),
                new PolicyRule("r-expired", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "expired.example", new RouteDecision(RouteAction.Block), ExpiresAtUtc: now.AddMinutes(-1)),
                new PolicyRule("r-lan-domain", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "nas.local", new RouteDecision(RouteAction.Proxy, "p1", LanOnly: true)),
                new PolicyRule("r-lan-mdns", RuleScopeKind.Global, null, DestinationMatchKind.ExactIp, "224.0.0.251", new RouteDecision(RouteAction.Direct, LanOnly: true))
            },
            ActiveCore = CoreEngineKind.Xray
        };

        string xrayJson = XrayConfigGenerator.GenerateTransportConfig(
            profile,
            new XrayRuntimeOptions(TransportMode: TransportMode.Mixed, LocalSocksPort: 10809, LocalHttpPort: 10810, EvaluationTime: now),
            policy);

        JsonArray rules = JsonNode.Parse(xrayJson)!["routing"]!["rules"]!.AsArray();

        // 1. PolicyRules (Global Block, App/Group, Global LanOnly) MUST precede socks-in/http-in user rules!
        int globalBlockIdx = -1;
        int lanAllowIdx = -1;
        int lanPairedBlockIdx = -1;
        int userRuleIdx = -1;
        int grpDestIdx = -1;
        int grpDefIdx = -1;
        int toolDirectIdx = -1;
        for (int i = 0; i < rules.Count; i++)
        {
            JsonObject r = rules[i]!.AsObject();
            if (globalBlockIdx < 0 && r["outboundTag"]?.GetValue<string>() == "block"
                && r["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "full:blocked-by-policy.example") == true)
                globalBlockIdx = i;
            if (lanAllowIdx < 0 && r["outboundTag"]?.GetValue<string>() == "direct"
                && r["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "full:nas.local") == true
                && r["ip"] != null)
                lanAllowIdx = i;
            if (lanPairedBlockIdx < 0 && r["outboundTag"]?.GetValue<string>() == "block"
                && r["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "full:nas.local") == true
                && r["ip"] == null)
                lanPairedBlockIdx = i;
            if (userRuleIdx < 0 && r["user"] != null && r["inboundTag"]?.AsArray().Any(t => t?.GetValue<string>() == "socks-in") == true)
                userRuleIdx = i;
            if (toolDirectIdx < 0 && r["outboundTag"]?.GetValue<string>() == "direct"
                && r["process"]?.AsArray().Any(p => p?.GetValue<string>() == "C:/Apps/Tool/tool.exe") == true)
                toolDirectIdx = i;
            bool hasMember = r["process"]?.AsArray().Any(p => p?.GetValue<string>() == "C:/Apps/Member/member.exe") == true;
            if (hasMember && grpDestIdx < 0 && r["outboundTag"]?.GetValue<string>() == "proxy"
                && r["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "full:grp-site.example") == true)
                grpDestIdx = i;
            if (hasMember && grpDefIdx < 0 && r["outboundTag"]?.GetValue<string>() == "direct" && r["domain"] == null)
                grpDefIdx = i;
        }

        Assert.True(globalBlockIdx >= 0);
        Assert.True(lanAllowIdx >= 0);
        Assert.True(lanPairedBlockIdx > lanAllowIdx, "LanOnly domain rule must emit a paired block rule for non-LAN IPs after the LAN allow rule.");
        Assert.True(userRuleIdx >= 0);
        Assert.True(globalBlockIdx < userRuleIdx, "Global Block must precede inbound user forwarding rules.");
        Assert.True(lanPairedBlockIdx < userRuleIdx, "LanOnly allow + paired block must precede inbound user forwarding rules.");
        Assert.True(toolDirectIdx >= 0 && toolDirectIdx < userRuleIdx, "App default route must be emitted using forward-slash full path before user rules.");
        Assert.True(grpDestIdx >= 0 && grpDefIdx > grpDestIdx, "Group destination must precede Group default in Xray.");

        // 2. Multicast/broadcast present in LanOnly IP list and explicit 224.0.0.251 allowed
        List<string> lanIps = rules[lanAllowIdx]!["ip"]!.AsArray().Select(x => x!.GetValue<string>()).ToList();
        Assert.Contains("224.0.0.0/4", lanIps);
        Assert.Contains("255.255.255.255/32", lanIps);
        Assert.Contains("ff02::/16", lanIps);
        Assert.Contains(rules, r =>
            r?["outboundTag"]?.GetValue<string>() == "direct"
            && r["ip"]?.AsArray().Any(ip => ip?.GetValue<string>() == "224.0.0.251/32") == true);

        // 3. Expired rule excluded
        Assert.DoesNotContain(rules, r => r?["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "full:expired.example") == true);

        string? xrayExe = FindCoreExe("xray.exe");
        Assert.NotNull(xrayExe);
        var mgr = new CoreProcessManager(new InMemoryDiagnosticSink());
        CliConfigValidationResult res = await mgr.ValidateConfigViaCliAsync(CoreEngineKind.Xray, xrayExe!, xrayJson, "13b-xray-rules");
        Assert.True(res.IsValid, res.SanitizedOutput);
    }

    [Theory]
    [InlineData(CoreEngineKind.SingBox, TransportMode.ProxyOnly, FirewallProtectionMode.Normal)]
    [InlineData(CoreEngineKind.SingBox, TransportMode.TunOnly, FirewallProtectionMode.Normal)]
    [InlineData(CoreEngineKind.SingBox, TransportMode.Mixed, FirewallProtectionMode.Normal)]
    [InlineData(CoreEngineKind.SingBox, TransportMode.ProxyOnly, FirewallProtectionMode.AllowOutgoing)]
    [InlineData(CoreEngineKind.SingBox, TransportMode.TunOnly, FirewallProtectionMode.AllowOutgoing)]
    [InlineData(CoreEngineKind.SingBox, TransportMode.Mixed, FirewallProtectionMode.AllowOutgoing)]
    [InlineData(CoreEngineKind.SingBox, TransportMode.ProxyOnly, FirewallProtectionMode.BlockAll)]
    [InlineData(CoreEngineKind.SingBox, TransportMode.TunOnly, FirewallProtectionMode.BlockAll)]
    [InlineData(CoreEngineKind.SingBox, TransportMode.Mixed, FirewallProtectionMode.BlockAll)]
    [InlineData(CoreEngineKind.Xray, TransportMode.ProxyOnly, FirewallProtectionMode.Normal)]
    [InlineData(CoreEngineKind.Xray, TransportMode.TunOnly, FirewallProtectionMode.Normal)]
    [InlineData(CoreEngineKind.Xray, TransportMode.Mixed, FirewallProtectionMode.Normal)]
    [InlineData(CoreEngineKind.Xray, TransportMode.ProxyOnly, FirewallProtectionMode.AllowOutgoing)]
    [InlineData(CoreEngineKind.Xray, TransportMode.TunOnly, FirewallProtectionMode.AllowOutgoing)]
    [InlineData(CoreEngineKind.Xray, TransportMode.Mixed, FirewallProtectionMode.AllowOutgoing)]
    [InlineData(CoreEngineKind.Xray, TransportMode.ProxyOnly, FirewallProtectionMode.BlockAll)]
    [InlineData(CoreEngineKind.Xray, TransportMode.TunOnly, FirewallProtectionMode.BlockAll)]
    [InlineData(CoreEngineKind.Xray, TransportMode.Mixed, FirewallProtectionMode.BlockAll)]
    public async Task DualCore_AllTransportAndFirewallModeCombinations_PassRealCliValidation(
        CoreEngineKind core,
        TransportMode transport,
        FirewallProtectionMode firewallMode)
    {
        ProxyProfile profile = CreateTestProfile();
        PolicyDocument policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = firewallMode,
            GlobalTransportMode = transport,
            GlobalDefaultRoute = firewallMode == FirewallProtectionMode.AllowOutgoing ? new RouteDecision(RouteAction.Direct) : null,
            Profiles = new[] { profile },
            Apps = new[]
            {
                new AppPolicyEntry(@"C:\Apps\Browser\browser.exe", "Browser", Array.Empty<string>(), DefaultRoute: new RouteDecision(RouteAction.Proxy, "p1"))
            },
            Rules = new[]
            {
                new PolicyRule("r-lan", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "local.lan", new RouteDecision(RouteAction.Direct, LanOnly: true)),
                new PolicyRule("r-block", RuleScopeKind.Global, null, DestinationMatchKind.ExactDomain, "ads.example", new RouteDecision(RouteAction.Block))
            },
            ActiveCore = core
        };

        string configJson = core == CoreEngineKind.Xray
            ? XrayConfigGenerator.GenerateTransportConfig(profile, new XrayRuntimeOptions(TransportMode: transport, LocalSocksPort: 10809, LocalHttpPort: 10810), policy)
            : SingBoxConfigGenerator.GenerateTransportConfig(profile, new SingBoxRuntimeOptions(TransportMode: transport, LocalMixedPort: 10809), policy);

        string exeName = core == CoreEngineKind.Xray ? "xray.exe" : "sing-box.exe";
        string? exePath = FindCoreExe(exeName);
        Assert.NotNull(exePath);

        var mgr = new CoreProcessManager(new InMemoryDiagnosticSink());
        CliConfigValidationResult res = await mgr.ValidateConfigViaCliAsync(core, exePath!, configJson, $"13b-matrix-{core}-{transport}-{firewallMode}");
        Assert.True(res.IsValid, res.SanitizedOutput);
    }

    [Fact]
    public async Task PolicyCoordinator_PropagatesDnsIpv6DohSettings_AndAvoidsLocalProxyPortCollision()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13b-coord-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string pipeName = "pcn-13b-fw-" + Guid.NewGuid().ToString("N");
        FirewallPlanDto? capturedPlan = null;
        using var fwServer = new NamedPipeIpcServer(
            pipeName,
            (req, _) =>
            {
                if (req.Command == IpcCommands.FirewallApplyPlan && !string.IsNullOrWhiteSpace(req.PayloadJson))
                {
                    capturedPlan = JsonSerializer.Deserialize<FirewallPlanDto>(req.PayloadJson!, IpcFraming.JsonOptions);
                }
                return Task.FromResult(IpcResponse.Ok(req.CorrelationId));
            });
        fwServer.Start();

        try
        {
            const int baseCorePort = 18809;
            const int collidingUserPort = 18810; // Collides with baseCorePort + 1 (Xray http-in default!)
            var store = new PolicyStore(tempDir);
            var fwClient = new NamedPipeIpcClient(pipeName, "Test", "4.0.0");
            using var coordinator = new PolicyCoordinator(store, fwClient, new InMemoryDiagnosticSink(), coreInternalMixedPort: baseCorePort);

            ProxyProfile profile = CreateTestProfile();
            var xrayPolicy = PolicyDocument.CreateEmpty() with
            {
                ProtectionMode = FirewallProtectionMode.AllowOutgoing,
                GlobalTransportMode = TransportMode.ProxyOnly,
                GlobalDefaultRoute = new RouteDecision(RouteAction.Direct),
                LocalProxyPort = collidingUserPort,
                Profiles = new[] { profile },
                ActiveCore = CoreEngineKind.Xray,
                DisableIpv6Dns = false,
                BootstrapDnsServer = "8.8.8.8",
                EnableDoh = true,
                DohEndpoint = "https://dns.google/dns-query",
                EnableLocalDnsProxy = true,
                LocalDnsPort = 53
            };

            await coordinator.SaveDraftAsync(xrayPolicy, "save-xray", CancellationToken.None);
            var (xrayOk, _, xrayErr, _) = await coordinator.ApplyAndRestartAsync("apply-xray", simulateFirewallFailure: false, CancellationToken.None);
            Assert.True(xrayOk, xrayErr);

            string xrayConfigPath = Path.Combine(tempDir, "generated", "xray.active.json");
            JsonNode xrayRoot = JsonNode.Parse(await File.ReadAllTextAsync(xrayConfigPath))!;
            int httpInPort = xrayRoot["inbounds"]!.AsArray().First(i => i?["tag"]?.GetValue<string>() == "http-in")!["port"]!.GetValue<int>();
            Assert.NotEqual(collidingUserPort, httpInPort);
            Assert.NotNull(capturedPlan);
            Assert.Contains(capturedPlan!.Rules, r => r.RuleId == "loopback-local-proxy" && r.DestinationPattern == $"127.0.0.1:{collidingUserPort}");
            Assert.DoesNotContain(capturedPlan.Rules, r => r.RuleId.StartsWith("loopback-core-block", StringComparison.Ordinal) && r.DestinationPattern == $"127.0.0.1:{collidingUserPort}");
            Assert.Contains(capturedPlan.Rules, r => r.RuleId.StartsWith("loopback-core-block-v4", StringComparison.Ordinal) && r.DestinationPattern == $"127.0.0.1:{httpInPort}");

            // Switch to SingBox and verify DNS/IPv6/DoH options propagate into sing-box.active.json
            var sbPolicy = xrayPolicy with
            {
                ActiveCore = CoreEngineKind.SingBox,
                LocalProxyPort = 8000,
                GlobalTransportMode = TransportMode.ProxyOnly
            };
            PolicyStateEnvelopeDto draftState = await coordinator.SaveDraftAsync(sbPolicy, "save-sb", CancellationToken.None);
            Assert.True(draftState.HasPendingRestart);

            var (sbOk, _, sbErr, _) = await coordinator.ApplyAndRestartAsync("apply-sb", simulateFirewallFailure: false, CancellationToken.None);
            Assert.True(sbOk, sbErr);

            string sbConfigPath = Path.Combine(tempDir, "generated", "sing-box.active.json");
            JsonNode sbRoot = JsonNode.Parse(await File.ReadAllTextAsync(sbConfigPath))!;
            Assert.Equal("prefer_ipv4", sbRoot["dns"]!["strategy"]?.GetValue<string>());
            Assert.Equal("local-dns-proxy", sbRoot["dns"]!["final"]?.GetValue<string>());
            Assert.Contains(sbRoot["dns"]!["servers"]!.AsArray(), s =>
                s?["tag"]?.GetValue<string>() == "bootstrap-dns"
                && s["server"]?.GetValue<string>() == "8.8.8.8"
                && s["detour"]?.GetValue<string>() == "direct");
        }
        finally
        {
            await fwServer.StopAsync();
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void MainViewModel_BuildPolicyDocumentFromUi_ExportsDnsIpv6AndDohOptions()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13b-vm-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var store = new PolicyStore(tempDir);
            using var coord = new PolicyCoordinator(
                store,
                new NamedPipeIpcClient($"unused-{Guid.NewGuid():N}", "Test", "4.0.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
            var vm = new MainViewModel(coord, new SettingsService(Path.Combine(tempDir, "settings.json")), new StubLifecycleOps(), skipStartupSideEffects: true);
            try
            {
                var config = new AppConfig
                {
                    DisableIpv6Dns = true,
                    DnsHost = "208.67.222.222",
                    EnableDnsProtection = true,
                    EnableDoh = true,
                    AutoDetectDohEndpoint = false,
                    DohEndpoint = "https://doh.opendns.com/dns-query"
                };

                PolicyDocument doc = vm.BuildPolicyDocumentFromUi(PolicyDocument.CreateEmpty(), config, new List<ProxyItem>());
                Assert.True(doc.DisableIpv6Dns);
                Assert.Equal("208.67.222.222", doc.BootstrapDnsServer);
                Assert.True(doc.EnableLocalDnsProxy);
                Assert.True(doc.EnableDoh);
                Assert.Equal("https://doh.opendns.com/dns-query", doc.DohEndpoint);
            }
            finally
            {
                vm.Cleanup();
            }
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    private sealed class StubLifecycleOps : ILifecycleSystemOperations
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
        public Task<ExitWfpPromptResult> ShowWfpExitPromptAsync(CancellationToken cancellationToken = default) => Task.FromResult(new ExitWfpPromptResult(ExitWfpChoice.DisableWfpAndExit));
        public Task<bool> ShowWfpCleanupFailurePromptAsync(string sanitizedError, CancellationToken cancellationToken = default) => Task.FromResult(false);
        public void ShutdownApplication() { }
        public bool RestartAsAdmin() => true;
        public Task<string> EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken = default) => Task.FromResult("Running");
    }

    private sealed class SpyCoreLifecycleCleanup : ICoreLifecycleCleanup
    {
        public int StopOrphanCalls { get; private set; }
        public int CleanupTunCalls { get; private set; }
        public List<string> LastManagedPaths { get; } = new();
        public List<string> LastAdapterNames { get; } = new();

        public int StopOrphanedManagedProcesses(IEnumerable<string> managedExecutablePaths, int? excludePid = null)
        {
            StopOrphanCalls++;
            LastManagedPaths.Clear();
            LastManagedPaths.AddRange(managedExecutablePaths);
            return 1;
        }

        public int CleanupResidualTunAdapters(IEnumerable<string> adapterNames)
        {
            CleanupTunCalls++;
            LastAdapterNames.Clear();
            LastAdapterNames.AddRange(adapterNames);
            return 1;
        }
    }

    [Fact]
    public async Task CoreProcessManager_SwitchAndStop_InvokesOrphanCoreAndResidualTunCleanup()
    {
        string? sbExe = FindCoreExe("sing-box.exe");
        string? xrayExe = FindCoreExe("xray.exe");
        Assert.NotNull(sbExe);
        Assert.NotNull(xrayExe);

        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13b-cleanup-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            ProxyProfile profile = CreateTestProfile();
            int port1 = TestPortAllocator.AllocateConsecutiveCoreBasePort();
            int port2 = TestPortAllocator.AllocateConsecutiveCoreBasePort();

            string sbJson = SingBoxConfigGenerator.GenerateTransportConfig(
                profile,
                new SingBoxRuntimeOptions(TransportMode: TransportMode.ProxyOnly, LocalMixedPort: port1));
            string xrayJson = XrayConfigGenerator.GenerateTransportConfig(
                profile,
                new XrayRuntimeOptions(TransportMode: TransportMode.ProxyOnly, LocalSocksPort: port2, LocalHttpPort: port2 + 1));

            string sbCfgPath = Path.Combine(tempDir, "sb.json");
            string xrayCfgPath = Path.Combine(tempDir, "xray.json");
            await File.WriteAllTextAsync(sbCfgPath, sbJson);
            await File.WriteAllTextAsync(xrayCfgPath, xrayJson);

            var spyCleanup = new SpyCoreLifecycleCleanup();
            using var mgr = new CoreProcessManager(new InMemoryDiagnosticSink(), spyCleanup);

            await mgr.StartAsync(CoreEngineKind.SingBox, sbExe!, sbCfgPath, "start-sb", tunInterfaceName: "ProxyControlNextTUN");
            Assert.True(mgr.IsRunning);
            Assert.Equal(1, spyCleanup.StopOrphanCalls);
            Assert.Equal(1, spyCleanup.CleanupTunCalls);
            Assert.Contains("ProxyControlNextTUN", spyCleanup.LastAdapterNames);

            // Switch to Xray: must stop sing-box and run orphan + TUN cleanup
            await mgr.StartAsync(CoreEngineKind.Xray, xrayExe!, xrayCfgPath, "switch-xray", tunInterfaceName: "ProxyControlNextTUN");
            Assert.True(mgr.IsRunning);
            Assert.Equal(2, spyCleanup.StopOrphanCalls);
            Assert.Equal(2, spyCleanup.CleanupTunCalls);

            // Stop: must terminate Xray and run orphan + TUN cleanup
            mgr.Stop();
            Assert.False(mgr.IsRunning);
            Assert.Equal(3, spyCleanup.StopOrphanCalls);
            Assert.Equal(3, spyCleanup.CleanupTunCalls);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task CoreProcessManager_DefaultCleanup_TerminatesOrphanedManagedCoreProcess()
    {
        string? sbExe = FindCoreExe("sing-box.exe");
        Assert.NotNull(sbExe);

        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13b-orphan-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        int port = TestPortAllocator.AllocateConsecutiveCoreBasePort();
        Process? orphan = null;
        try
        {
            // Isolate binary path in tempDir so concurrent test runs targeting artifacts\cores\sing-box.exe never race with this orphan process
            string isolatedSbExe = Path.Combine(tempDir, "sing-box.exe");
            File.Copy(sbExe!, isolatedSbExe, overwrite: true);

            string sbJson = SingBoxConfigGenerator.GenerateTransportConfig(
                CreateTestProfile(),
                new SingBoxRuntimeOptions(TransportMode: TransportMode.ProxyOnly, LocalMixedPort: port));
            string sbCfgPath = Path.Combine(tempDir, "orphan-sb.json");
            await File.WriteAllTextAsync(sbCfgPath, sbJson);

            orphan = Process.Start(new ProcessStartInfo
            {
                FileName = isolatedSbExe,
                Arguments = $"run -c \"{sbCfgPath}\" --disable-color",
                UseShellExecute = false,
                CreateNoWindow = true
            });
            Assert.NotNull(orphan);
            await Task.Delay(300);
            Assert.False(orphan!.HasExited);

            int stopped = CoreProcessManager.StopOrphanedManagedProcesses(new[] { isolatedSbExe });
            Assert.True(stopped >= 1);
            Assert.True(orphan.WaitForExit(3000));
        }
        finally
        {
            try { if (orphan is { HasExited: false }) orphan.Kill(entireProcessTree: true); } catch { }
            orphan?.Dispose();
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Theory]
    [InlineData(CoreEngineKind.SingBox)]
    [InlineData(CoreEngineKind.Xray)]
    public async Task DualCore_BlackListModeOverDefaultDeny_PreservesModeDefaultProxy_AfterGlobalDirectException(CoreEngineKind core)
    {
        ProxyProfile profile = CreateTestProfile();
        var policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = TransportMode.TunOnly,
            ListMode = PolicyListMode.BlackList,
            DefaultProxyProfileId = "p1",
            Profiles = new[] { profile },
            Apps = new[]
            {
                new AppPolicyEntry(@"C:\Apps\Chrome\chrome.exe", "Chrome", Array.Empty<string>(), DefaultRoute: null)
            },
            FirewallRules = new[]
            {
                new PolicyRule("fw-chrome", RuleScopeKind.App, @"C:\Apps\Chrome\chrome.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("r-app-dir", RuleScopeKind.App, @"C:\Apps\Chrome\chrome.exe", DestinationMatchKind.ExactDomain, "corp.local", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy)
            },
            ActiveCore = core
        };

        string json = core == CoreEngineKind.Xray
            ? XrayConfigGenerator.GenerateTransportConfig(profile, new XrayRuntimeOptions(TransportMode: TransportMode.TunOnly), policy)
            : SingBoxConfigGenerator.GenerateTransportConfig(profile, new SingBoxRuntimeOptions(TransportMode: TransportMode.TunOnly), policy);

        if (core == CoreEngineKind.SingBox)
        {
            JsonArray rules = JsonNode.Parse(json)!["route"]!["rules"]!.AsArray();
            int globalDirIdx = -1;
            int modeProxyIdx = -1;
            for (int i = 0; i < rules.Count; i++)
            {
                JsonObject r = rules[i]!.AsObject();
                if (globalDirIdx < 0 && r["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "corp.local") == true && r["outbound"]?.GetValue<string>() == "direct")
                    globalDirIdx = i;
                if (modeProxyIdx < 0 && r["process_path"]?.AsArray().Any(p => p?.GetValue<string>() == @"C:\Apps\Chrome\chrome.exe") == true && r["outbound"]?.GetValue<string>() == "proxy")
                    modeProxyIdx = i;
            }
            Assert.True(globalDirIdx >= 0 && modeProxyIdx > globalDirIdx);
            Assert.Equal("block", JsonNode.Parse(json)!["route"]!["final"]?.GetValue<string>());
        }
        else
        {
            JsonArray rules = JsonNode.Parse(json)!["routing"]!["rules"]!.AsArray();
            int globalDirIdx = -1;
            int modeProxyIdx = -1;
            for (int i = 0; i < rules.Count; i++)
            {
                JsonObject r = rules[i]!.AsObject();
                if (globalDirIdx < 0 && r["domain"]?.AsArray().Any(d => d?.GetValue<string>() == "full:corp.local") == true && r["outboundTag"]?.GetValue<string>() == "direct")
                    globalDirIdx = i;
                if (modeProxyIdx < 0 && r["process"]?.AsArray().Any(p => p?.GetValue<string>() == "C:/Apps/Chrome/chrome.exe") == true && r["outboundTag"]?.GetValue<string>() == "proxy")
                    modeProxyIdx = i;
            }
            Assert.True(globalDirIdx >= 0 && modeProxyIdx > globalDirIdx);
            Assert.Equal("block", rules[^1]!["outboundTag"]?.GetValue<string>());
        }

        string exeName = core == CoreEngineKind.Xray ? "xray.exe" : "sing-box.exe";
        string? exePath = FindCoreExe(exeName);
        Assert.NotNull(exePath);
        var mgr = new CoreProcessManager(new InMemoryDiagnosticSink());
        CliConfigValidationResult res = await mgr.ValidateConfigViaCliAsync(core, exePath!, json, $"13b-blacklist-{core}");
        Assert.True(res.IsValid, res.SanitizedOutput);
    }

    [Fact]
    public async Task SingBox_HostnameBootstrapDns_EmitsDirectResolverAndStartsCleanly()
    {
        string? sbExe = FindCoreExe("sing-box.exe");
        Assert.NotNull(sbExe);

        int port = TestPortAllocator.AllocateConsecutiveCoreBasePort();
        ProxyProfile profile = CreateTestProfile();
        PolicyDocument policy = PolicyDocument.CreateEmpty() with
        {
            ProtectionMode = FirewallProtectionMode.Normal,
            GlobalTransportMode = TransportMode.ProxyOnly,
            Profiles = new[] { profile },
            BootstrapDnsServer = "dns.google"
        };

        string json = SingBoxConfigGenerator.GenerateTransportConfig(
            profile,
            new SingBoxRuntimeOptions(
                TransportMode: TransportMode.ProxyOnly,
                LocalMixedPort: port,
                BootstrapDnsServer: "dns.google"),
            policy);

        JsonNode root = JsonNode.Parse(json)!;
        JsonNode? directOutbound = root["outbounds"]!.AsArray()
            .FirstOrDefault(o => o?["tag"]?.GetValue<string>() == "direct");
        Assert.NotNull(directOutbound);
        Assert.Equal("local-resolver", directOutbound!["domain_resolver"]?.GetValue<string>());

        JsonNode? bootstrapDns = root["dns"]!["servers"]!.AsArray()
            .FirstOrDefault(s => s?["tag"]?.GetValue<string>() == "bootstrap-dns");
        Assert.NotNull(bootstrapDns);
        Assert.Equal("direct", bootstrapDns!["detour"]?.GetValue<string>());
        Assert.Equal("local-resolver", bootstrapDns["domain_resolver"]?.GetValue<string>());

        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13b-hostname-dns-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            string cfgPath = Path.Combine(tempDir, "sb-hostname-dns.json");
            await File.WriteAllTextAsync(cfgPath, json);

            var sink = new InMemoryDiagnosticSink();
            using var mgr = new CoreProcessManager(sink, new SpyCoreLifecycleCleanup());
            CliConfigValidationResult check = await mgr.ValidateConfigViaCliAsync(CoreEngineKind.SingBox, sbExe!, json, "13b-hostname-dns");
            Assert.True(check.IsValid, check.SanitizedOutput);

            await mgr.StartAsync(CoreEngineKind.SingBox, sbExe!, cfgPath, "13b-hostname-dns-start");
            Assert.True(mgr.IsRunning);
            mgr.Stop();
            Assert.False(mgr.IsRunning);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task PolicyCoordinator_StagingAndFirewallPlan_UseStrictCoreBypassPaths_And_CustomLocalDnsPort()
    {
        string? sbExe = FindCoreExe("sing-box.exe");
        string? xrayExe = FindCoreExe("xray.exe");
        Assert.NotNull(sbExe);
        Assert.NotNull(xrayExe);

        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-13b-coord-dns-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var profile = CreateTestProfile();
            PolicyDocument policy = PolicyDocument.CreateEmpty() with
            {
                ActiveCore = CoreEngineKind.SingBox,
                GlobalTransportMode = TransportMode.TunOnly,
                ProtectionMode = FirewallProtectionMode.Normal,
                Profiles = new[] { profile },
                DefaultProxyProfileId = profile.ProfileId,
                EnableLocalDnsProxy = true,
                LocalDnsPort = 5353,
                LocalProxyPort = 8111,
                BootstrapDnsServer = "dns.google"
            };

            FirewallPlanDto fwPlan = PolicyCoordinator.CompileFirewallPlan(
                policy,
                simulateFailure: false,
                activeCoreExePath: sbExe,
                proxyControlExePath: @"C:\Program Files\ProxyControl\ProxyControl.exe");

            FirewallRuleEntryDto? localDnsRule = fwPlan.Rules.FirstOrDefault(r => r.RuleId == "loopback-local-dns");
            Assert.NotNull(localDnsRule);
            Assert.Equal("127.0.0.1:5353", localDnsRule!.DestinationPattern);

            var store = new PolicyStore(tempDir);
            using var coord = new PolicyCoordinator(
                store,
                new NamedPipeIpcClient($"unused-{Guid.NewGuid():N}", "Test", "4.0.0"),
                new InMemoryDiagnosticSink(),
                coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());

            await coord.SaveDraftAsync(policy, "13b-draft", CancellationToken.None);
            await coord.ApplyAndRestartAsync("13b-apply", simulateFirewallFailure: false, CancellationToken.None);

            string stagedPath = Path.Combine(tempDir, "generated", "sing-box.staging.json");
            Assert.True(File.Exists(stagedPath), "Expected PolicyCoordinator to write sing-box.staging.json");
            JsonNode staged = JsonNode.Parse(await File.ReadAllTextAsync(stagedPath))!;

            JsonNode? localDnsServer = staged["dns"]!["servers"]!.AsArray()
                .FirstOrDefault(s => s?["tag"]?.GetValue<string>() == "local-dns-proxy");
            Assert.NotNull(localDnsServer);
            Assert.Equal(5353, localDnsServer!["server_port"]?.GetValue<int>());

            JsonArray routeRules = staged["route"]!["rules"]!.AsArray();
            JsonNode? selfBypassPathRule = routeRules.FirstOrDefault(r =>
                r?["inbound"]?.AsArray().Any(i => i?.GetValue<string>() == "tun-in") == true
                && r["process_path"] != null);
            Assert.NotNull(selfBypassPathRule);
            List<string> bypassPaths = selfBypassPathRule!["process_path"]!.AsArray().Select(n => n!.GetValue<string>()).ToList();
            Assert.Contains(AppPathMatcher.NormalizeFullPath(sbExe!), bypassPaths, StringComparer.OrdinalIgnoreCase);
            Assert.Contains(AppPathMatcher.NormalizeFullPath(xrayExe!), bypassPaths, StringComparer.OrdinalIgnoreCase);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void CoreProcessManager_Stop_RecordsCleanupDiagnostics_And_AdapterCleanupIsSafeWhenAbsent()
    {
        var sink = new InMemoryDiagnosticSink();
        var spyCleanup = new SpyCoreLifecycleCleanup();
        using var mgr = new CoreProcessManager(sink, spyCleanup);

        mgr.Stop();
        IReadOnlyList<DiagnosticLogEntry> events = sink.Snapshot();
        Assert.Contains(events, e =>
            e.Component == "CoreProcessManager"
            && e.CorrelationId == "cleanup"
            && e.Message.Contains("orphaned core process", StringComparison.OrdinalIgnoreCase));

        int nonExistentCleaned = CoreProcessManager.CleanupResidualTunAdapters(
            new[] { $"NonExistentTun-{Guid.NewGuid():N}" },
            sink);
        Assert.True(nonExistentCleaned >= 0);
    }
}
