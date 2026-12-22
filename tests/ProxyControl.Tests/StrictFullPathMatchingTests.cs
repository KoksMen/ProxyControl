using System.Net;
using System.Net.Sockets;
using System.Text;
using ProxyControl.Contracts;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Network.Service;
using ProxyControl.Policy;
using ProxyControl.Services;
using Xunit;

namespace ProxyControl.Tests;

public sealed class StrictFullPathMatchingTests
{
    private static ProxyProfile TestProxy(string id = "server-a") =>
        new(id, $"Server {id}", ProfileProtocol.VLess, "example.invalid", 443, IsEnabled: true);

    [Fact]
    public void PolicyEvaluator_RootedAppRule_RejectsSameExeFromOtherFolder_AndBareName()
    {
        const string allowedPath = @"C:\Program Files\Google\Chrome\Application\chrome.exe";
        const string spoofedPath = @"D:\Temp\Spoofed\chrome.exe";

        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            Profiles = new[] { TestProxy() },
            FirewallRules = new[]
            {
                new PolicyRule("fw-chrome", RuleScopeKind.App, allowedPath, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("r-chrome-direct", RuleScopeKind.App, allowedPath, DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r-chrome-any", RuleScopeKind.App, allowedPath, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Proxy, "server-a"), Origin: PolicyRuleOrigin.Proxy)
            }
        };

        var evaluator = new PolicyEvaluator(policy);

        // Exact normalized match (case-insensitive, forward slashes, dot segments) succeeds
        PolicyEvaluationResult exactMatch = evaluator.Evaluate(new ConnectionQuery(allowedPath, "example.com"));
        Assert.Equal(RouteAction.Direct, exactMatch.Action);
        Assert.Equal("r-chrome-direct", exactMatch.WinningRuleId);

        PolicyEvaluationResult normalizedMatch = evaluator.Evaluate(
            new ConnectionQuery(@"c:/Program Files/Google/Chrome/Application/../Application/chrome.exe", "other.test"));
        Assert.Equal(RouteAction.Proxy, normalizedMatch.Action);
        Assert.Equal("r-chrome-any", normalizedMatch.WinningRuleId);

        // Same binary name in another directory MUST NOT match -> blocked by Default Deny
        PolicyEvaluationResult spoofedExact = evaluator.Evaluate(new ConnectionQuery(spoofedPath, "example.com"));
        Assert.Equal(RouteAction.Block, spoofedExact.Action);
        Assert.Equal(PriorityLevel.DefaultDeny, spoofedExact.WinningLevel);

        PolicyEvaluationResult spoofedAny = evaluator.Evaluate(new ConnectionQuery(spoofedPath, "other.test"));
        Assert.Equal(RouteAction.Block, spoofedAny.Action);
        Assert.Equal(PriorityLevel.DefaultDeny, spoofedAny.WinningLevel);

        // Bare process name without full path MUST NOT match a rooted rule
        PolicyEvaluationResult bareExe = evaluator.Evaluate(new ConnectionQuery("chrome.exe", "example.com"));
        Assert.Equal(RouteAction.Block, bareExe.Action);
        Assert.Equal(PriorityLevel.DefaultDeny, bareExe.WinningLevel);

        PolicyEvaluationResult bareNoExt = evaluator.Evaluate(new ConnectionQuery("chrome", "example.com"));
        Assert.Equal(RouteAction.Block, bareNoExt.Action);
        Assert.Equal(PriorityLevel.DefaultDeny, bareNoExt.WinningLevel);
    }

    [Fact]
    public void PolicyEvaluator_RootedAppEntry_AndBlockOverlay_RequireExactNormalizedFullPath()
    {
        const string trustedPath = @"C:\Apps\Tool\tool.exe";
        const string otherDirPath = @"C:\Users\Public\tool.exe";

        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            Profiles = new[] { TestProxy() },
            FirewallRules = new[]
            {
                new PolicyRule("fw-trusted", RuleScopeKind.App, trustedPath, DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            Apps = new[]
            {
                new AppPolicyEntry(trustedPath, "Trusted Tool", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "server-a"))
            },
            BlockOverlays = new[]
            {
                new BlockOverlayEntry("ov-other", RuleScopeKind.App, otherDirPath, DestinationMatchKind.ExactDomain, "blocked.test", DateTimeOffset.UtcNow, Origin: PolicyRuleOrigin.Firewall)
            }
        };

        var evaluator = new PolicyEvaluator(policy);

        // Trusted path uses AppPolicyEntry.DefaultRoute -> Proxy
        PolicyEvaluationResult trusted = evaluator.Evaluate(new ConnectionQuery(trustedPath, "blocked.test"));
        Assert.Equal(RouteAction.Proxy, trusted.Action);
        Assert.False(trusted.AppliedFromBlockOverlay);

        // Other directory does NOT get trusted AppPolicyEntry, and hits its own BlockOverlay on blocked.test
        PolicyEvaluationResult otherBlocked = evaluator.Evaluate(new ConnectionQuery(otherDirPath, "blocked.test"));
        Assert.Equal(RouteAction.Block, otherBlocked.Action);
        Assert.True(otherBlocked.AppliedFromBlockOverlay);
        Assert.Equal("ov-other", otherBlocked.WinningRuleId);

        // Other directory on another domain does NOT inherit trusted AppPolicyEntry -> DefaultDeny
        PolicyEvaluationResult otherDenied = evaluator.Evaluate(new ConnectionQuery(otherDirPath, "allowed.test"));
        Assert.Equal(RouteAction.Block, otherDenied.Action);
        Assert.Equal(PriorityLevel.DefaultDeny, otherDenied.WinningLevel);

        // Bare name does NOT match trusted AppPolicyEntry -> DefaultDeny
        PolicyEvaluationResult bareDenied = evaluator.Evaluate(new ConnectionQuery("tool.exe", "allowed.test"));
        Assert.Equal(RouteAction.Block, bareDenied.Action);
        Assert.Equal(PriorityLevel.DefaultDeny, bareDenied.WinningLevel);
    }

    [Fact]
    public void PolicyEvaluator_LegacyRuleWithoutPath_MatchesFullPathAndBareName_WhileRootedRuleTakesPrecedence()
    {
        const string specificPath = @"C:\Apps\Custom\curl.exe";
        const string otherPath = @"C:\Windows\System32\curl.exe";

        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            Profiles = new[] { TestProxy() },
            FirewallRules = new[]
            {
                new PolicyRule("fw-curl-legacy", RuleScopeKind.App, "curl.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            Apps = new[]
            {
                new AppPolicyEntry("curl.exe", "Legacy Curl", Array.Empty<string>(), new RouteDecision(RouteAction.Direct)),
                new AppPolicyEntry(specificPath, "Specific Curl", Array.Empty<string>(), new RouteDecision(RouteAction.Proxy, "server-a"))
            },
            ProxyRules = new[]
            {
                new PolicyRule("r-legacy", RuleScopeKind.App, "curl.exe", DestinationMatchKind.ExactDomain, "legacy.test", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy)
            }
        };

        var evaluator = new PolicyEvaluator(policy);

        // Specific rooted AppPolicyEntry wins for specificPath
        PolicyEvaluationResult specific = evaluator.Evaluate(new ConnectionQuery(specificPath, "example.com"));
        Assert.Equal(RouteAction.Proxy, specific.Action);
        Assert.Equal("server-a", specific.ProfileId);

        // Legacy AppPolicyEntry without path still matches otherPath and bare "curl"
        PolicyEvaluationResult legacyFromPath = evaluator.Evaluate(new ConnectionQuery(otherPath, "example.com"));
        Assert.Equal(RouteAction.Direct, legacyFromPath.Action);

        PolicyEvaluationResult legacyFromBare = evaluator.Evaluate(new ConnectionQuery("curl", "legacy.test"));
        Assert.Equal(RouteAction.Direct, legacyFromBare.Action);
        Assert.Equal("r-legacy", legacyFromBare.WinningRuleId);
    }

    [Fact]
    public void PolicyEvaluator_ConflictDetection_AndManualWinner_NormalizeRootedPaths()
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            Profiles = new[] { TestProxy() },
            FirewallRules = new[]
            {
                new PolicyRule("fw-app1", RuleScopeKind.App, @"C:\Apps\app.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall),
                new PolicyRule("fw-app3", RuleScopeKind.App, @"D:\Other\app.exe", DestinationMatchKind.Any, "*", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
            },
            ProxyRules = new[]
            {
                new PolicyRule("r1", RuleScopeKind.App, @"C:\Apps\app.exe", DestinationMatchKind.ExactDomain, "dup.test", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r2", RuleScopeKind.App, @"c:/apps/sub/../app.exe", DestinationMatchKind.ExactDomain, "dup.test", new RouteDecision(RouteAction.Proxy, "server-a"), Origin: PolicyRuleOrigin.Proxy),
                new PolicyRule("r3", RuleScopeKind.App, @"D:\Other\app.exe", DestinationMatchKind.ExactDomain, "dup.test", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy)
            }
        };

        var eval = new PolicyEvaluator(policy);
        PolicyValidationResult validation = eval.Validate();

        // Only r1 and r2 share the normalized path; r3 in D:\Other must NOT conflict
        PolicyConflict conflict = Assert.Single(validation.Conflicts, c => c.Code == "DuplicateRuleDifferentDecision");
        Assert.Equal(2, conflict.ConflictingRuleIds.Count);
        Assert.Contains("r1", conflict.ConflictingRuleIds);
        Assert.Contains("r2", conflict.ConflictingRuleIds);
        Assert.DoesNotContain("r3", conflict.ConflictingRuleIds);

        // D:\Other\app.exe still works without conflict
        Assert.Equal(RouteAction.Direct, eval.Evaluate(new ConnectionQuery(@"D:\Other\app.exe", "dup.test")).Action);
        // C:\Apps\app.exe is blocked due to conflict until resolved
        Assert.Equal(RouteAction.Block, eval.Evaluate(new ConnectionQuery(@"C:\Apps\app.exe", "dup.test")).Action);

        // Resolving with ManualConflictWinners works regardless of path casing/slash format
        string key = PolicyEvaluator.BuildConflictKey(RuleScopeKind.App, @"C:\Apps\app.exe", new[] { "r1", "r2" });
        var resolved = policy with { ManualConflictWinners = new Dictionary<string, string> { [key] = "r2" } };
        PolicyEvaluationResult win = new PolicyEvaluator(resolved).Evaluate(new ConnectionQuery(@"c:/apps/app.exe", "dup.test"));
        Assert.Equal(RouteAction.Proxy, win.Action);
        Assert.Equal("r2", win.WinningRuleId);
    }

    [Theory]
    [InlineData(@"C:chrome.exe")]
    [InlineData(@"\Apps\chrome.exe")]
    public void PolicyEvaluator_NonFullyQualifiedPaths_AreNotTreatedAsFullPaths(string nonQualifiedPath)
    {
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            Rules = new[]
            {
                new PolicyRule("r-full", RuleScopeKind.App, @"C:\Apps\chrome.exe", DestinationMatchKind.ExactDomain, "example.com", new RouteDecision(RouteAction.Direct))
            }
        };

        var evaluator = new PolicyEvaluator(policy);
        PolicyEvaluationResult result = evaluator.Evaluate(new ConnectionQuery(nonQualifiedPath, "example.com"));
        Assert.Equal(RouteAction.Block, result.Action);
        Assert.Equal(PriorityLevel.DefaultDeny, result.WinningLevel);
    }

    [Fact]
    public void ProcessMonitorService_GetProcessPath_ReturnsFullPath_AndEmptyForInvalidPid()
    {
        var monitor = new ProcessMonitorService();

        string currentPath = monitor.GetProcessPath(Environment.ProcessId);
        Assert.False(string.IsNullOrWhiteSpace(currentPath));
        Assert.True(Path.IsPathFullyQualified(currentPath));
        Assert.Equal(
            Path.GetFullPath(Environment.ProcessPath!),
            Path.GetFullPath(currentPath),
            ignoreCase: true);

        Assert.Equal(string.Empty, monitor.GetProcessPath(0));
        Assert.Equal(string.Empty, monitor.GetProcessPath(-1));
    }

    [Fact]
    public async Task TcpProxyService_PassesRealProcessFullPath_ToCoordinator_AndRejectsOtherFolderRule()
    {
        string realExePath = Path.GetFullPath(Environment.ProcessPath!);
        string exeFileName = Path.GetFileName(realExePath);
        string otherFolderPath = Path.Combine(@"D:\DifferentFolder", exeFileName);

        var otherFolderOnlyPolicy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            RuleApplicationMode = RuleApplicationMode.ImmediateV350,
            Rules = new[]
            {
                new PolicyRule("r-other-dir", RuleScopeKind.App, otherFolderPath, DestinationMatchKind.ExactIp, "127.0.0.1", new RouteDecision(RouteAction.Direct))
            }
        };

        await RunTcpProxyHarnessAsync(
            otherFolderOnlyPolicy,
            "OK_FULL_PATH",
            proxy =>
            {
                proxy.AllowHeaderAppOverride = false;
                proxy.PidLookupOverride = _ => Task.FromResult(Environment.ProcessId);
            },
            async (proxy, coordinator, backendPort) =>
            {
                // 1. Rule bound to D:\DifferentFolder\<exe> MUST NOT allow current process running from realExePath
                string deniedResp = await SendRawHttpAsync(
                    proxy.ListeningPort,
                    $"GET http://127.0.0.1:{backendPort}/test HTTP/1.1\r\nHost: 127.0.0.1:{backendPort}\r\nConnection: close\r\n\r\n");
                Assert.Contains("403 Forbidden", deniedResp);

                // 2. Updating policy with rule bound to realExePath allows HTTP and SOCKS5 CONNECT
                var realPathPolicy = otherFolderOnlyPolicy with
                {
                    FirewallRules = new[]
                    {
                        new PolicyRule("fw-real-dir", RuleScopeKind.App, realExePath, DestinationMatchKind.ExactIp, "127.0.0.1", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
                    },
                    ProxyRules = new[]
                    {
                        new PolicyRule("r-real-dir", RuleScopeKind.App, realExePath, DestinationMatchKind.ExactIp, "127.0.0.1", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy)
                    }
                };
                await coordinator.SaveDraftAsync(new PolicySaveRequestDto
                {
                    PolicyJson = System.Text.Json.JsonSerializer.Serialize(realPathPolicy, PolicyStore.JsonOptions)
                });

                string okResp = await SendRawHttpAsync(
                    proxy.ListeningPort,
                    $"GET http://127.0.0.1:{backendPort}/test HTTP/1.1\r\nHost: 127.0.0.1:{backendPort}\r\nConnection: close\r\n\r\n");
                Assert.Contains("200 OK", okResp);
                Assert.Contains("OK_FULL_PATH", okResp);

                // SOCKS5 CONNECT also uses full path
                using var socksClient = new TcpClient();
                await socksClient.ConnectAsync(IPAddress.Loopback, proxy.ListeningPort);
                using NetworkStream ss = socksClient.GetStream();
                await ss.WriteAsync(new byte[] { 0x05, 0x01, 0x00 });
                byte[] greeting = new byte[2];
                Assert.Equal(2, await ss.ReadAsync(greeting));
                Assert.Equal(0x00, greeting[1]);

                byte portHi = (byte)(backendPort >> 8);
                byte portLo = (byte)(backendPort & 0xFF);
                await ss.WriteAsync(new byte[] { 0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, portHi, portLo });
                byte[] reply = new byte[10];
                Assert.Equal(10, await ss.ReadAsync(reply));
                Assert.Equal(0x00, reply[1]);
            });
    }

    [Fact]
    public async Task TcpProxyService_FallsBackToProcessName_OnlyWhenFullPathUnavailable()
    {
        // Policy has a rooted rule for C:\Apps\fallback.exe -> MUST NOT match when full path is unavailable
        var policy = PolicyDocument.CreateEmpty() with
        {
            Generation = 1,
            ProtectionMode = FirewallProtectionMode.Normal,
            RuleApplicationMode = RuleApplicationMode.ImmediateV350,
            Rules = new[]
            {
                new PolicyRule("r-rooted", RuleScopeKind.App, @"C:\Apps\fallback.exe", DestinationMatchKind.ExactIp, "127.0.0.1", new RouteDecision(RouteAction.Direct))
            }
        };

        await RunTcpProxyHarnessAsync(
            policy,
            "OK_LEGACY_FALLBACK",
            proxy =>
            {
                proxy.PidLookupOverride = _ => Task.FromResult(4242);
                proxy.ProcessIdentityOverride = _ => ("fallback.exe", string.Empty);
            },
            async (proxy, coordinator, backendPort) =>
            {
                // Full path unavailable -> falls back to "fallback.exe", which MUST NOT match rooted C:\Apps\fallback.exe rule
                string blockedResp = await SendRawHttpAsync(
                    proxy.ListeningPort,
                    $"GET http://127.0.0.1:{backendPort}/test HTTP/1.1\r\nHost: 127.0.0.1:{backendPort}\r\nConnection: close\r\n\r\n");
                Assert.Contains("403 Forbidden", blockedResp);

                // Adding a legacy rule without path allows the fallback process name
                var legacyPolicy = policy with
                {
                    FirewallRules = new[]
                    {
                        new PolicyRule("fw-legacy", RuleScopeKind.App, "fallback.exe", DestinationMatchKind.ExactIp, "127.0.0.1", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Firewall)
                    },
                    ProxyRules = new[]
                    {
                        new PolicyRule("r-legacy", RuleScopeKind.App, "fallback.exe", DestinationMatchKind.ExactIp, "127.0.0.1", new RouteDecision(RouteAction.Direct), Origin: PolicyRuleOrigin.Proxy)
                    }
                };
                await coordinator.SaveDraftAsync(new PolicySaveRequestDto
                {
                    PolicyJson = System.Text.Json.JsonSerializer.Serialize(legacyPolicy, PolicyStore.JsonOptions)
                });

                string allowedResp = await SendRawHttpAsync(
                    proxy.ListeningPort,
                    $"GET http://127.0.0.1:{backendPort}/test HTTP/1.1\r\nHost: 127.0.0.1:{backendPort}\r\nConnection: close\r\n\r\n");
                Assert.Contains("200 OK", allowedResp);
                Assert.Contains("OK_LEGACY_FALLBACK", allowedResp);
            });
    }

    [Fact]
    public void FastRuleIndex_And_RoutingMatchHelper_EnforceRootedPath_AndAllowLegacyBareName()
    {
        var rootedRule = new TrafficRule
        {
            IsEnabled = true,
            Action = RuleAction.Direct,
            TargetApps = new List<string> { @"C:\Apps\Browser\browser.exe" },
            TargetHosts = new List<string> { "example.com" }
        };
        var legacyRule = new TrafficRule
        {
            IsEnabled = true,
            Action = RuleAction.Proxy,
            TargetApps = new List<string> { "legacy.exe" },
            TargetHosts = new List<string> { "example.com" }
        };

        var index = new FastRuleIndex(new[] { rootedRule, legacyRule });

        // Exact normalized full path matches rooted rule
        Assert.True(index.Match(@"c:/Apps/Browser/../Browser/browser.exe", "example.com", DateTime.Now, out TrafficRule? matched));
        Assert.Same(rootedRule, matched);

        // Different directory with same exe filename MUST NOT match rooted rule
        Assert.False(index.Match(@"D:\Spoof\browser.exe", "example.com", DateTime.Now, out _));
        // Bare name without path MUST NOT match rooted rule
        Assert.False(index.Match("browser.exe", "example.com", DateTime.Now, out _));

        // Legacy rule without path still matches both full path and bare name
        Assert.True(index.Match(@"D:\Anywhere\legacy.exe", "example.com", DateTime.Now, out TrafficRule? legacyMatched1));
        Assert.Same(legacyRule, legacyMatched1);
        Assert.True(index.Match("legacy", "example.com", DateTime.Now, out TrafficRule? legacyMatched2));
        Assert.Same(legacyRule, legacyMatched2);

        // RoutingMatchHelper parity
        Assert.True(RoutingMatchHelper.AppMatches(@"c:/Apps/Browser/../Browser/browser.exe", @"C:\Apps\Browser\browser.exe"));
        Assert.False(RoutingMatchHelper.AppMatches(@"D:\Spoof\browser.exe", @"C:\Apps\Browser\browser.exe"));
        Assert.False(RoutingMatchHelper.AppMatches("browser.exe", @"C:\Apps\Browser\browser.exe"));
        Assert.True(RoutingMatchHelper.AppMatches(@"D:\Anywhere\legacy.exe", "legacy.exe"));
    }

    private static async Task RunTcpProxyHarnessAsync(
        PolicyDocument initialPolicy,
        string backendResponseBody,
        Action<TcpProxyService> configureProxy,
        Func<TcpProxyService, INetworkCoordinator, int, Task> runAssertions)
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-12a-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        using var backend = new TcpListener(IPAddress.Loopback, 0);
        backend.Start();
        int backendPort = ((IPEndPoint)backend.LocalEndpoint).Port;
        using var backendCts = new CancellationTokenSource();
        Task backendTask = Task.Run(async () =>
        {
            while (!backendCts.Token.IsCancellationRequested)
            {
                try
                {
                    using TcpClient c = await backend.AcceptTcpClientAsync(backendCts.Token);
                    using NetworkStream s = c.GetStream();
                    byte[] reqBuf = new byte[1024];
                    _ = await s.ReadAsync(reqBuf, backendCts.Token);
                    byte[] body = Encoding.UTF8.GetBytes(backendResponseBody);
                    byte[] resp = Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n");
                    await s.WriteAsync(resp, backendCts.Token);
                    await s.WriteAsync(body, backendCts.Token);
                }
                catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException or IOException)
                {
                    break;
                }
            }
        });

        var store = new PolicyStore(tempDir);
        store.SaveEffective(initialPolicy);

        using INetworkCoordinator coordinator = new PolicyCoordinator(
            store,
            new NamedPipeIpcClient($"unused-fw-{Guid.NewGuid():N}", "Test", "4.0.0"),
            new InMemoryDiagnosticSink(),
            coreInternalMixedPort: TestPortAllocator.AllocateConsecutiveCoreBasePort());
        await coordinator.InitializeAsync();

        var monitor = new TrafficMonitorService(Path.Combine(tempDir, "traffic"));
        var proxy = new TcpProxyService(monitor)
        {
            BindAddress = IPAddress.Loopback,
            LocalPort = 0,
            EnableSystemProxyManagement = false
        };
        configureProxy(proxy);
        proxy.AttachCoordinator(coordinator);
        proxy.UpdateConfig(new AppConfig { LocalProxyPort = 0, IsSystemProxyEnabled = false }, new List<ProxyItem>());
        proxy.Start();

        try
        {
            await runAssertions(proxy, coordinator, backendPort);
        }
        finally
        {
            proxy.Stop();
            backendCts.Cancel();
            backend.Stop();
            try
            {
                await backendTask;
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException or IOException)
            {
                // Expected on test teardown.
            }

            try
            {
                Directory.Delete(tempDir, recursive: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Best-effort temp cleanup.
            }
        }
    }

    private static async Task<string> SendRawHttpAsync(int port, string rawRequest)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, port);
        using NetworkStream stream = client.GetStream();
        byte[] reqBytes = Encoding.ASCII.GetBytes(rawRequest);
        await stream.WriteAsync(reqBytes);
        await stream.FlushAsync();

        using var ms = new MemoryStream();
        byte[] buf = new byte[4096];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        while (true)
        {
            int read = await stream.ReadAsync(buf, cts.Token);
            if (read <= 0) break;
            ms.Write(buf, 0, read);
            string text = Encoding.UTF8.GetString(ms.ToArray());
            if (text.Contains("403 Forbidden", StringComparison.Ordinal) || text.Contains("200 OK", StringComparison.Ordinal))
            {
                if (text.Contains("\r\n\r\n", StringComparison.Ordinal))
                {
                    // Drain any trailing body briefly
                    await Task.Delay(30);
                    while (stream.DataAvailable)
                    {
                        int extra = await stream.ReadAsync(buf, cts.Token);
                        if (extra <= 0) break;
                        ms.Write(buf, 0, extra);
                    }
                    break;
                }
            }
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }
}
