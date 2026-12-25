using System;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using ProxyControl.Contracts;
using ProxyControl.Cores;
using ProxyControl.Diagnostics;
using ProxyControl.Network.Service;
using ProxyControl.Services;
using ProxyControl.Updater;
using Xunit;

namespace ProxyControl.Tests;

public sealed class AuditRemediationTests
{
    [Fact]
    public void TcpProxyService_DefaultBindAddress_IsLoopback()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"pcn-audit-{Guid.NewGuid():N}");
        try
        {
            using var monitor = new TrafficMonitorService(tempDir);
            var proxy = new TcpProxyService(monitor);
            Assert.Equal(IPAddress.Loopback, proxy.BindAddress);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Theory]
    [InlineData("https://github.com/KoksMen/ProxyControl/releases/download/v4.0.0/app.zip", true)]
    [InlineData("https://objects.githubusercontent.com/some/asset.zip", true)]
    [InlineData("https://release-assets.githubusercontent.com/some/asset.zip", true)]
    [InlineData("http://github.com/KoksMen/ProxyControl/releases/download/v4.0.0/app.zip", false)]
    [InlineData("https://evil.example.com/app.zip", false)]
    [InlineData("https://github.com.evil.com/app.zip", false)]
    [InlineData("", false)]
    public void GithubUpdateService_IsAllowedUpdateUrl_EnforcesHttpsAndGitHubHosts(string url, bool expected)
    {
        Assert.Equal(expected, GithubUpdateService.IsAllowedUpdateUrl(url, out _));
    }

    [Fact]
    public void ProxyTlsValidator_RejectsRemoteCertificateNameMismatch_AndAllowsNone()
    {
        Assert.True(ProxyTlsValidator.Validate(this, null, null, SslPolicyErrors.None));
        Assert.False(ProxyTlsValidator.Validate(this, null, null, SslPolicyErrors.RemoteCertificateNameMismatch));
        Assert.False(ProxyTlsValidator.Validate(this, null, null, SslPolicyErrors.RemoteCertificateChainErrors));
    }

    [Fact]
    public async Task SubscriptionFetcher_BlocksLoopbackInitialUrl()
    {
        var result = await SubscriptionFetcher.FetchAsync("http://127.0.0.1:12345/sub");
        Assert.False(result.Success);
        Assert.Contains("blocked", result.SanitizedError ?? string.Empty, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void WfpFilterPlanCompiler_FakeProxyControlExeOutsideBootstrap_DoesNotSkipHashOrGainDns()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-audit-spoof-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string fakeExe = Path.Combine(tempDir, "ProxyControl.exe");
        File.WriteAllBytes(fakeExe, Encoding.UTF8.GetBytes("fake-binary"));

        try
        {
            var plan = new FirewallPlanDto
            {
                Generation = 1,
                ProtectionMode = FirewallMode.Normal,
                Rules =
                [
                    new FirewallRuleEntryDto
                    {
                        RuleId = "user-spoofed-rule",
                        Action = FirewallRuleAction.Allow,
                        Direction = TrafficDirection.Outbound,
                        ScopeKind = FirewallRuleScopeKind.App,
                        AppPathOrId = fakeExe,
                        DestinationPattern = "*",
                        IsCoreBootstrapRule = false,
                        ExpectedFileHashSha256 = new string('a', 64)
                    }
                ]
            };

            WfpCompiledPlan compiled = WfpFilterPlanCompiler.Compile(
                plan,
                overlays: null,
                fileExists: p => string.Equals(p, fakeExe, StringComparison.OrdinalIgnoreCase));

            Assert.Contains(compiled.Diagnostics, d => d.Code == "ExecutableHashMismatch");
            Assert.DoesNotContain(compiled.Filters, f =>
                string.Equals(f.AppPath, fakeExe, StringComparison.OrdinalIgnoreCase) && f.RemotePort == 53);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void SafeUpdateManager_VerifyStreamSha256_AcceptsSha256Prefix_AndRejectsMismatch()
    {
        byte[] payload = Encoding.UTF8.GetBytes("proxycontrol-update-payload");
        string hex = Convert.ToHexString(SHA256.HashData(payload)).ToLowerInvariant();
        using var ms = new MemoryStream(payload);

        Assert.True(SafeUpdateManager.VerifyStreamSha256(ms, $"sha256:{hex}"));
        Assert.True(SafeUpdateManager.VerifyStreamSha256(ms, hex.ToUpperInvariant()));
        Assert.False(SafeUpdateManager.VerifyStreamSha256(ms, new string('0', 64)));
    }

    [Fact]
    public void SafeUpdateManager_ExtractZipSafely_BlocksPathTraversal()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-audit-zip-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            using var ms = new MemoryStream();
            using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
            {
                var entry = zip.CreateEntry("../evil.txt");
                using var es = entry.Open();
                es.Write(Encoding.UTF8.GetBytes("pwned"));
            }

            ms.Position = 0;
            Assert.Throws<InvalidDataException>(() => SafeUpdateManager.ExtractZipSafely(ms, Path.Combine(tempDir, "extract")));
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void SecretSanitizer_RedactsExtendedProtocolsAndHeaders()
    {
        string sample = string.Join("\n",
            "hysteria2://supersecretpass@example.com:443/?obfs-password=obfs123&psk=psk999",
            "Cookie: session=abc123; csrf=xyz",
            "Set-Cookie: auth=secret456; HttpOnly",
            "X-Api-Key: key-7890",
            "{\"api-key\":\"jsonkey123\",\"access-token\":\"tok456\"}");

        string sanitized = SecretSanitizer.Sanitize(sample);

        Assert.DoesNotContain("supersecretpass", sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("obfs123", sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("psk999", sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("abc123", sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("secret456", sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("key-7890", sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("jsonkey123", sanitized, StringComparison.Ordinal);
        Assert.DoesNotContain("tok456", sanitized, StringComparison.Ordinal);
    }

    [Fact]
    public void TrafficHistoryStore_BatchedRecordAndFlush_PersistsAllEntries()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-audit-sqlite-{Guid.NewGuid():N}");
        try
        {
            using (var store = new TrafficHistoryStore(tempDir))
            {
                for (int i = 0; i < 25; i++)
                {
                    store.Record(new CompletedConnectionInfo("app.exe", $"host{i}.example.com", 443, "Direct", null, 100 + i, 50 + i));
                }

                TrafficStatsSnapshotDto snap = store.GetSnapshot(maxRecent: 50);
                Assert.Equal(25, snap.TotalConnections);
                Assert.Equal(25, snap.RecentConnections.Count);
            }
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void RealWfpEnforcer_ApplyAdditionalFilters_ExistsAndDoesNotDeleteExistingFilters()
    {
        string source = File.ReadAllText(ResolveRepoFile("src", "ProxyControl.Firewall.Service", "RealWfpEnforcer.cs"));
        int methodStart = source.IndexOf("public void ApplyAdditionalFilters(IReadOnlyList<WfpFilterSpec> filters)", StringComparison.Ordinal);
        Assert.True(methodStart >= 0, "RealWfpEnforcer must expose ApplyAdditionalFilters(IReadOnlyList<WfpFilterSpec> filters).");

        int nextMethod = source.IndexOf("public void ", methodStart + 10, StringComparison.Ordinal);
        string body = nextMethod > methodStart ? source.Substring(methodStart, nextMethod - methodStart) : source.Substring(methodStart);

        Assert.DoesNotContain("DeleteNextFiltersOnlyLocked", body, StringComparison.Ordinal);
        Assert.Contains("RegisterFilterSpecLocked", body, StringComparison.Ordinal);
        Assert.Contains("tx.Commit()", body, StringComparison.Ordinal);
        Assert.Contains("_attributionTracker.AddActiveFilters", body, StringComparison.Ordinal);
    }

    [Fact]
    public void FirewallRuleEngine_OnProcessStarted_UsesIncrementalAddAndCapsSeenChildInstances()
    {
        string source = File.ReadAllText(ResolveRepoFile("src", "ProxyControl.Firewall.Service", "FirewallRuleEngine.cs"));
        Assert.Contains("public const int MaxSeenChildInstances = 2048;", source, StringComparison.Ordinal);

        int methodStart = source.IndexOf("private void OnProcessStarted(int pid, int parentPid)", StringComparison.Ordinal);
        Assert.True(methodStart >= 0, "FirewallRuleEngine.OnProcessStarted must exist.");

        int nextMethod = source.IndexOf("private static FirewallPlanDto ClonePlan", methodStart + 10, StringComparison.Ordinal);
        string body = nextMethod > methodStart ? source.Substring(methodStart, nextMethod - methodStart) : source.Substring(methodStart);

        Assert.Contains("ApplyAdditionalFilters", body, StringComparison.Ordinal);
        Assert.DoesNotContain("ApplyCompiledPlan", body, StringComparison.Ordinal);
    }

    [Fact]
    public void RealWfpEnforcer_OnWfpNetEvent_OffloadsNormalizeBlockedAppIdToBoundedQueue()
    {
        string source = File.ReadAllText(ResolveRepoFile("src", "ProxyControl.Firewall.Service", "RealWfpEnforcer.cs"));
        Assert.Contains("MaxNetEventQueueCapacity = 2048", source, StringComparison.Ordinal);

        int methodStart = source.IndexOf("private void OnWfpNetEvent(NetEventData data)", StringComparison.Ordinal);
        Assert.True(methodStart >= 0, "RealWfpEnforcer.OnWfpNetEvent must exist.");

        int nextMethod = source.IndexOf("private const uint FILE_SHARE_READ", methodStart + 10, StringComparison.Ordinal);
        string body = nextMethod > methodStart ? source.Substring(methodStart, nextMethod - methodStart) : source.Substring(methodStart);

        Assert.DoesNotContain("NormalizeBlockedAppId", body, StringComparison.Ordinal);
        Assert.Contains("Enqueue", body, StringComparison.Ordinal);
    }

    [Fact]
    public void WfpFilterAttributionTracker_AddActiveFilters_PreservesExistingActiveFilters()
    {
        var tracker = new WfpFilterAttributionTracker();
        tracker.CommitPlan(
            isFirewallDisabled: false,
            new[] { (10UL, "RuleInitial", WfpLayerKind.AleAuthConnectV4) });

        tracker.AddActiveFilters(new[] { (20UL, "RuleChildInherited", WfpLayerKind.AleAuthConnectV4) });

        Assert.True(tracker.TryResolveBlockedEvent(10UL, out string reasonInitial, out _));
        Assert.Equal("RuleInitial", reasonInitial);
        Assert.True(tracker.TryResolveBlockedEvent(20UL, out string reasonChild, out _));
        Assert.Equal("RuleChildInherited", reasonChild);
    }

    [Fact]
    public void FirewallServiceInstaller_ValidateServiceBinaryPath_RejectsInvalidAndReparsePoint()
    {
        Assert.False(FirewallServiceInstaller.ValidateServiceBinaryPath("", out string? emptyError));
        Assert.False(string.IsNullOrWhiteSpace(emptyError));

        Assert.False(FirewallServiceInstaller.ValidateServiceBinaryPath("relative\\ProxyControl.Firewall.Service.exe", out string? relError));
        Assert.False(string.IsNullOrWhiteSpace(relError));

        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-audit-reparse-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string realExe = Path.Combine(tempDir, "ProxyControl.Firewall.Service.exe");
        File.WriteAllBytes(realExe, Encoding.UTF8.GetBytes("test"));
        string linkExe = Path.Combine(tempDir, "link.exe");

        try
        {
            Assert.True(FirewallServiceInstaller.ValidateServiceBinaryPath(realExe, out string? okError));
            Assert.Null(okError);

            try
            {
                File.CreateSymbolicLink(linkExe, realExe);
            }
            catch (IOException)
            {
                // Developer mode / admin required to create symlink on some Windows machines; check source guard too
                string installerSource = File.ReadAllText(ResolveRepoFile("ProxyControl", "Services", "FirewallServiceInstaller.cs"));
                Assert.DoesNotContain("fileExists == null && File.Exists(serviceExePath)", installerSource, StringComparison.Ordinal);
                Assert.Contains("FileAttributes.ReparsePoint", installerSource, StringComparison.Ordinal);
                return;
            }

            Assert.False(FirewallServiceInstaller.ValidateServiceBinaryPath(linkExe, out string? linkError));
            Assert.Contains("reparse point", linkError ?? string.Empty, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task FirewallServiceInstaller_EnsureRunningAsync_RejectsInvalidPathWithoutCallingScCreateOrConfig()
    {
        var sc = new RecordingScRunner();
        string result = await FirewallServiceInstaller.EnsureRunningAsync(sc, "relative\\bad.exe", isAdmin: true);

        Assert.Equal("Invalid service executable path", result);
        Assert.DoesNotContain(sc.Calls, c => c.StartsWith("create ", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(sc.Calls, c => c.StartsWith("config ", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void FirewallServiceInstaller_EnsureRunningAsync_HasNoDeadCodeFileExistsNullCheck()
    {
        string source = File.ReadAllText(ResolveRepoFile("ProxyControl", "Services", "FirewallServiceInstaller.cs"));
        Assert.DoesNotContain("fileExists == null && File.Exists(serviceExePath)", source, StringComparison.Ordinal);
        Assert.Contains("ValidateServiceBinaryPath", source, StringComparison.Ordinal);
    }

    [Fact]
    public void NetworkServiceHost_TryGetClientProcessId_FailClosedOnNullOrUnconnectedPipe()
    {
        Assert.False(NetworkServiceHost.TryGetClientProcessId(null, out uint nullPid));
        Assert.Equal(0u, nullPid);

        using var unconnectedPipe = new System.IO.Pipes.NamedPipeServerStream(
            $"pcn-audit-pipe-{Guid.NewGuid():N}",
            System.IO.Pipes.PipeDirection.InOut,
            1,
            System.IO.Pipes.PipeTransmissionMode.Byte,
            System.IO.Pipes.PipeOptions.Asynchronous);
        Assert.False(NetworkServiceHost.TryGetClientProcessId(unconnectedPipe, out uint unconnectedPid));
        Assert.Equal(0u, unconnectedPid);
    }

    [Fact]
    public async Task NamedPipeIpcServer_ClientValidator_RejectsClientBeforeHandlingRequest()
    {
        string pipeName = $"pcn-audit-validator-{Guid.NewGuid():N}";
        bool validatorCalled = false;
        bool handlerCalled = false;
        string? lastLog = null;

        using var server = new NamedPipeIpcServer(
            pipeName,
            (req, ct) =>
            {
                handlerCalled = true;
                return Task.FromResult(IpcResponse.Ok(req.CorrelationId));
            },
            logCallback: msg => lastLog = msg,
            clientValidator: pipe =>
            {
                validatorCalled = true;
                return false;
            });

        server.Start();
        try
        {
            var client = new NamedPipeIpcClient(pipeName, "AuditTest", "1.0");
            IpcResponse response = await client.SendAsync(
                IpcCommands.GetHealth,
                connectTimeout: TimeSpan.FromSeconds(2),
                requestTimeout: TimeSpan.FromSeconds(2));

            Assert.True(validatorCalled, "clientValidator must be invoked for connected client pipes.");
            Assert.False(handlerCalled, "Request handler must not run when clientValidator returns false.");
            Assert.False(response.Success);
            Assert.Contains("rejected", lastLog ?? string.Empty, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            await server.StopAsync();
        }
    }

    [Fact]
    public void NetworkServiceHost_WiresClientValidatorWithTryGetClientProcessId()
    {
        string source = File.ReadAllText(ResolveRepoFile("src", "ProxyControl.Network.Service", "NetworkServiceHost.cs"));
        Assert.Contains("clientValidator: ValidateClientPipe", source, StringComparison.Ordinal);

        int methodStart = source.IndexOf("private bool ValidateClientPipe(NamedPipeServerStream pipe)", StringComparison.Ordinal);
        Assert.True(methodStart >= 0, "NetworkServiceHost must define ValidateClientPipe.");

        int nextMethod = source.IndexOf("private static NamedPipeServerStream CreateSecuredPipe", methodStart + 10, StringComparison.Ordinal);
        string body = nextMethod > methodStart ? source.Substring(methodStart, nextMethod - methodStart) : source.Substring(methodStart);

        Assert.Contains("TryGetClientProcessId(pipe, out uint clientProcessId)", body, StringComparison.Ordinal);
        Assert.Contains("return false;", body, StringComparison.Ordinal);
    }

    [Fact]
    public void RealWfpEnforcer_ProcessNetEventQueueLoop_ChecksStoppingBeforeDequeuing()
    {
        string source = File.ReadAllText(ResolveRepoFile("src", "ProxyControl.Firewall.Service", "RealWfpEnforcer.cs"));
        int methodStart = source.IndexOf("private void ProcessNetEventQueueLoop()", StringComparison.Ordinal);
        Assert.True(methodStart >= 0, "RealWfpEnforcer.ProcessNetEventQueueLoop must exist.");

        int nextMethod = source.IndexOf("private void OnWfpNetEvent", methodStart + 10, StringComparison.Ordinal);
        string body = nextMethod > methodStart ? source.Substring(methodStart, nextMethod - methodStart) : source.Substring(methodStart);

        int stoppingIdx = body.IndexOf("if (_netEventWorkerStopping)", StringComparison.Ordinal);
        int dequeueIdx = body.IndexOf("_netEventQueue.Dequeue()", StringComparison.Ordinal);
        Assert.True(stoppingIdx >= 0, "ProcessNetEventQueueLoop must check _netEventWorkerStopping.");
        Assert.True(dequeueIdx >= 0, "ProcessNetEventQueueLoop must dequeue from _netEventQueue.");
        Assert.True(stoppingIdx < dequeueIdx, "ProcessNetEventQueueLoop must check _netEventWorkerStopping BEFORE dequeuing the next item.");
    }

    [Fact]
    public void DnsProxyService_EnforcesConcurrencyGateAndImplementsDispose()
    {
        string source = File.ReadAllText(ResolveRepoFile("ProxyControl", "Services", "DnsProxyService.cs"));
        Assert.Contains("MaxConcurrentQueries = 128", source, StringComparison.Ordinal);
        Assert.Contains("_queryConcurrencyGate", source, StringComparison.Ordinal);
        Assert.Contains("ObjectDisposedException", source, StringComparison.Ordinal);

        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-audit-dns-{Guid.NewGuid():N}");
        try
        {
            using var monitor = new TrafficMonitorService(tempDir);
            using var dns = new DnsProxyService(monitor);
            Assert.IsAssignableFrom<IDisposable>(dns);
            Assert.Equal(128, DnsProxyService.MaxConcurrentQueries);
            dns.Dispose();
            dns.Dispose(); // idempotent
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void TrafficMonitorService_GetOrAddLiveProcess_CapsEntriesAt512AndEvictsInactive()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-audit-tm-{Guid.NewGuid():N}");
        try
        {
            using var monitor = new TrafficMonitorService(tempDir);
            var heavy = monitor.GetOrAddLiveProcess("heavy.exe", "", null);
            heavy.TotalDownload = 10_000_000;

            for (int i = 0; i < TrafficMonitorService.MaxLiveProcessEntries + 80; i++)
            {
                monitor.GetOrAddLiveProcess($"proc-{i}.exe", "", null);
            }

            Assert.Equal(512, TrafficMonitorService.MaxLiveProcessEntries);
            Assert.True(monitor.LiveProcessCount <= TrafficMonitorService.MaxLiveProcessEntries,
                $"Expected LiveProcessCount <= {TrafficMonitorService.MaxLiveProcessEntries}, got {monitor.LiveProcessCount}");
            Assert.True(heavy.TotalDownload == 10_000_000);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void GithubUpdateService_PerformUpdate_DisablesAutoRedirectAndVerifiesAuthenticode()
    {
        string source = File.ReadAllText(ResolveRepoFile("ProxyControl", "Services", "GithubUpdateService.cs"));
        int methodStart = source.IndexOf("public async Task PerformUpdate(", StringComparison.Ordinal);
        Assert.True(methodStart >= 0, "GithubUpdateService.PerformUpdate must exist.");

        int nextMethod = source.IndexOf("private static string EscapePowerShellSingleQuoted(", methodStart + 10, StringComparison.Ordinal);
        string body = nextMethod > methodStart ? source.Substring(methodStart, nextMethod - methodStart) : source.Substring(methodStart);

        Assert.Contains("AllowAutoRedirect = false", body, StringComparison.Ordinal);
        Assert.DoesNotContain("AllowAutoRedirect = true", body, StringComparison.Ordinal);
        Assert.Contains("MaxRedirects", body, StringComparison.Ordinal);
        Assert.Contains("IsAllowedUpdateUrl(", body, StringComparison.Ordinal);
        Assert.Contains("SafeUpdateManager.HasValidAuthenticodeSignature(", body, StringComparison.Ordinal);
    }

    [Fact]
    public void WindowsFirewallRuleSync_SyncInboundAllowRules_VerifiesExpectedFileHashFailClosed()
    {
        string source = File.ReadAllText(ResolveRepoFile("src", "ProxyControl.Firewall.Service", "WindowsFirewallRuleSync.cs"));
        int methodStart = source.IndexOf("public void SyncInboundAllowRules(", StringComparison.Ordinal);
        Assert.True(methodStart >= 0, "WindowsFirewallRuleSync.SyncInboundAllowRules must exist.");

        int nextMethod = source.IndexOf("public void ClearAll(", methodStart + 10, StringComparison.Ordinal);
        string body = nextMethod > methodStart ? source.Substring(methodStart, nextMethod - methodStart) : source.Substring(methodStart);

        Assert.Contains("ExpectedFileHashSha256", body, StringComparison.Ordinal);
        Assert.Contains("ExecutableHashHelper.VerifyFileHash(", body, StringComparison.Ordinal);
        Assert.Contains("FirewallRuleHashStatus.Valid", body, StringComparison.Ordinal);
        Assert.Contains("onDiagnosticLog?.Invoke(", body, StringComparison.Ordinal);
    }

    [Fact]
    public void TcpProxyService_BridgeStreams_EnforcesResettableIdleTimeout()
    {
        string source = File.ReadAllText(ResolveRepoFile("ProxyControl", "Services", "TcpProxyService.cs"));
        Assert.Contains("DefaultBridgeIdleTimeout = TimeSpan.FromMinutes(5)", source, StringComparison.Ordinal);

        int methodStart = source.IndexOf("private async Task<TunnelFailure?> BridgeStreams(", StringComparison.Ordinal);
        Assert.True(methodStart >= 0, "TcpProxyService.BridgeStreams must exist.");

        int nextMethod = source.IndexOf("private async Task<CopyOutcome> DiscardAsync(", methodStart + 10, StringComparison.Ordinal);
        string body = nextMethod > methodStart ? source.Substring(methodStart, nextMethod - methodStart) : source.Substring(methodStart);

        Assert.Contains("DefaultBridgeIdleTimeout", body, StringComparison.Ordinal);
        Assert.Contains("lastActivityTicks", body, StringComparison.Ordinal);
        Assert.Contains("onActivity", body, StringComparison.Ordinal);
    }

    [Fact]
    public void MainViewModel_Cleanup_DisposesSiteIconConcurrency()
    {
        string source = File.ReadAllText(ResolveRepoFile("ProxyControl", "ViewModels", "MainViewModel.cs"));
        int methodStart = source.IndexOf("public void Cleanup()", StringComparison.Ordinal);
        Assert.True(methodStart >= 0, "MainViewModel.Cleanup must exist.");

        int nextMethod = source.IndexOf("private void PruneExpiredRulesInRuntime()", methodStart + 10, StringComparison.Ordinal);
        string body = nextMethod > methodStart ? source.Substring(methodStart, nextMethod - methodStart) : source.Substring(methodStart);

        Assert.Contains("_siteIconConcurrency.Dispose();", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Socks5Client_RejectsOverlengthDomainAndUtf8CredentialsOver255Bytes()
    {
        string overlengthDomain = new string('a', 256) + ".example";
        Assert.Throws<ArgumentException>(() => Socks5Client.PackUdp(new byte[] { 1, 2, 3 }, overlengthDomain, 53));

        // 130 Cyrillic chars encode to 260 UTF-8 bytes (> 255 byte RFC 1929 limit).
        string utf8UserOver255Bytes = new string('я', 130);
        using var listener = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        Task serverTask = Task.Run(async () =>
        {
            using var accepted = await listener.AcceptTcpClientAsync();
            using var stream = accepted.GetStream();
            var greeting = new byte[4];
            int read = await stream.ReadAsync(greeting);
            if (read > 0)
            {
                await stream.WriteAsync(new byte[] { 0x05, 0x02 }); // Select username/password auth
            }
        });

        using var client = new System.Net.Sockets.TcpClient();
        var proxy = new ProxyControl.Models.ProxyItem
        {
            IpAddress = "127.0.0.1",
            Port = port,
            Username = utf8UserOver255Bytes,
            Password = "ok"
        };

        var ex = await Assert.ThrowsAsync<Exception>(() =>
            Socks5Client.ConnectAsync(client, proxy, "example.com", 443, System.Threading.CancellationToken.None));
        Assert.Contains("255 bytes", ex.Message, StringComparison.OrdinalIgnoreCase);

        await serverTask;
    }

    [Fact]
    public void SiteIconCacheService_Dispose_IsIdempotent()
    {
        var service = new SiteIconCacheService();
        Assert.IsAssignableFrom<IDisposable>(service);
        service.Dispose();
        service.Dispose();
    }

    private sealed class RecordingScRunner : IScRunner
    {
        public System.Collections.Generic.List<string> Calls { get; } = new();

        public Task<(int ExitCode, string Output)> RunAsync(string args)
        {
            Calls.Add(args);
            return Task.FromResult((1060, string.Empty));
        }
    }

    private static string ResolveRepoFile(params string[] relativeParts)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null)
        {
            string candidate = Path.Combine(dir.FullName, Path.Combine(relativeParts));
            if (File.Exists(candidate))
            {
                return candidate;
            }
            dir = dir.Parent;
        }
        throw new FileNotFoundException($"Could not locate repo file: {Path.Combine(relativeParts)}");
    }
}
