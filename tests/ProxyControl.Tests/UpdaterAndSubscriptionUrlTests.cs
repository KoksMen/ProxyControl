using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Xml.Linq;
using ProxyControl.Contracts;
using ProxyControl.Cores;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Network.Service;
using ProxyControl.Policy;
using ProxyControl.Updater;
using Xunit;

namespace ProxyControl.Tests;

public sealed class UpdaterAndSubscriptionUrlTests
{
    private sealed class StubHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(responder(request));
    }

    [Fact]
    public async Task SubscriptionFetcher_Fetches_GeneralMultiProtocolSubscription_And_Sanitizes_Errors()
    {
        string multiProtocolPayload = Convert.ToBase64String(Encoding.UTF8.GetBytes("""
            vless://00000000-0000-0000-0000-000000000001@node1.example.invalid:443?security=tls#Node-VLESS
            trojan://secretpass@node2.example.invalid:443?security=tls#Node-Trojan
            ss://2022-blake3-aes-128-gcm:testkey@node3.example.invalid:8388#Node-SS
            """));

        var handler = new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(multiProtocolPayload, Encoding.UTF8, "text/plain")
        });

        SubscriptionFetchResult fetched = await SubscriptionFetcher.FetchAsync("https://sub.example.invalid/api?token=SUPER_SECRET_TOKEN", handler);
        Assert.True(fetched.Success, fetched.SanitizedError);

        SubscriptionImportResult imported = SubscriptionImporter.ApplySubscriptionPayload(PolicyDocument.CreateEmpty(), "sub-general", fetched.Payload!);
        Assert.True(imported.Success, imported.Error);
        Assert.Equal(3, imported.ImportedCount);
        Assert.Contains(imported.ResultingPolicy.Profiles, p => p.Protocol == ProfileProtocol.VLess);
        Assert.Contains(imported.ResultingPolicy.Profiles, p => p.Protocol == ProfileProtocol.Trojan);
        Assert.Contains(imported.ResultingPolicy.Profiles, p => p.Protocol == ProfileProtocol.Shadowsocks);

        // Error case: token must NOT leak into error message
        var errHandler = new StubHttpHandler(_ => throw new HttpRequestException("Connection failed for https://sub.example.invalid/api?token=SUPER_SECRET_TOKEN"));
        SubscriptionFetchResult failed = await SubscriptionFetcher.FetchAsync("https://sub.example.invalid/api?token=SUPER_SECRET_TOKEN", errHandler);
        Assert.False(failed.Success);
        Assert.DoesNotContain("SUPER_SECRET_TOKEN", failed.SanitizedError);
    }

    [Fact]
    public async Task SubscriptionFetcher_Blocks_HttpsDowngrade_UnsupportedScheme_And_LoopbackLinkLocal_Redirects()
    {
        // 1. HTTPS -> HTTP downgrade
        var downgradeHandler = new StubHttpHandler(_ =>
        {
            var resp = new HttpResponseMessage(HttpStatusCode.Found);
            resp.Headers.Location = new Uri("http://sub.example.invalid/next");
            return resp;
        });
        SubscriptionFetchResult r1 = await SubscriptionFetcher.FetchAsync("https://sub.example.invalid/start", downgradeHandler);
        Assert.False(r1.Success);
        Assert.Contains("downgrade", r1.SanitizedError ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        // 2. Non-http(s) redirect (e.g. file://)
        var fileHandler = new StubHttpHandler(_ =>
        {
            var resp = new HttpResponseMessage(HttpStatusCode.MovedPermanently);
            resp.Headers.Location = new Uri("file:///C:/Windows/win.ini");
            return resp;
        });
        SubscriptionFetchResult r2 = await SubscriptionFetcher.FetchAsync("https://sub.example.invalid/start", fileHandler);
        Assert.False(r2.Success);

        // 3. Loopback & link-local redirect targets
        string[] blockedTargets =
        {
            "https://127.0.0.1/secret",
            "https://127.1.2.3/secret",
            "https://[::1]/secret",
            "https://169.254.169.254/latest/meta-data",
            "https://[fe80::1]/secret",
            "https://localhost/secret"
        };
        foreach (string target in blockedTargets)
        {
            var ssrfHandler = new StubHttpHandler(_ =>
            {
                var resp = new HttpResponseMessage(HttpStatusCode.RedirectKeepVerb);
                resp.Headers.Location = new Uri(target);
                return resp;
            });
            SubscriptionFetchResult res = await SubscriptionFetcher.FetchAsync("https://sub.example.invalid/start", ssrfHandler);
            Assert.False(res.Success, $"Expected redirect to '{target}' to be blocked.");
        }
    }

    [Fact]
    public async Task SubscriptionFetcher_Follows_SafeCrossOriginRedirect_StripsSensitiveHeaders_And_ReadsProfileTitle()
    {
        var seenRequests = new List<(Uri Uri, bool HasHwid, bool HasAuth)>();
        var handler = new StubHttpHandler(req =>
        {
            seenRequests.Add((
                req.RequestUri!,
                req.Headers.Contains("X-Hwid"),
                req.Headers.Authorization != null));

            if (req.RequestUri!.Host == "origin1.example.invalid")
            {
                var redir = new HttpResponseMessage(HttpStatusCode.Found);
                redir.Headers.Location = new Uri("https://cdn.example.invalid/sub/final");
                return redir;
            }

            string titleB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("Мой VPN Сервер"));
            var ok = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("vless://00000000-0000-0000-0000-000000000001@1.2.3.4:443#N1", Encoding.UTF8, "text/plain")
            };
            ok.Headers.TryAddWithoutValidation("Profile-Title", $"base64:{titleB64}");
            return ok;
        });

        SubscriptionFetchResult fetched = await SubscriptionFetcher.FetchAsync("https://origin1.example.invalid/sub", handler);
        Assert.True(fetched.Success, fetched.SanitizedError);
        Assert.Equal("Мой VPN Сервер", fetched.ProfileTitle);
        Assert.Equal(2, seenRequests.Count);
        Assert.True(seenRequests[0].HasHwid);
        Assert.False(seenRequests[1].HasHwid);
        Assert.False(seenRequests[1].HasAuth);

        // Plain Profile-Title header
        var plainHandler = new StubHttpHandler(_ =>
        {
            var ok = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("vless://00000000-0000-0000-0000-000000000001@1.2.3.4:443#N1", Encoding.UTF8, "text/plain")
            };
            ok.Headers.TryAddWithoutValidation("Profile-Title", "Plain Panel Name");
            return ok;
        });
        SubscriptionFetchResult plain = await SubscriptionFetcher.FetchAsync("https://origin1.example.invalid/sub", plainHandler);
        Assert.True(plain.Success, plain.SanitizedError);
        Assert.Equal("Plain Panel Name", plain.ProfileTitle);

        // Redirect loop exceeds max redirects
        var loopHandler = new StubHttpHandler(_ =>
        {
            var resp = new HttpResponseMessage(HttpStatusCode.Found);
            resp.Headers.Location = new Uri("https://origin1.example.invalid/loop");
            return resp;
        });
        SubscriptionFetchResult loopRes = await SubscriptionFetcher.FetchAsync("https://origin1.example.invalid/start", loopHandler);
        Assert.False(loopRes.Success);
    }

    [Fact]
    public async Task PolicyCoordinator_Uses_ProfileTitle_When_User_Did_Not_Specify_Name()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-sub-title-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var store = new PolicyStore(tempDir);
            var fwClient = new NamedPipeIpcClient("unused-sub-" + Guid.NewGuid().ToString("N"), "Test", "4.0.0");
            using var coordinator = new PolicyCoordinator(store, fwClient, new InMemoryDiagnosticSink(), coreInternalMixedPort: 19835);

            var handler = new StubHttpHandler(_ =>
            {
                var ok = new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("vless://00000000-0000-0000-0000-000000000001@1.2.3.4:443#N1", Encoding.UTF8, "text/plain")
                };
                ok.Headers.TryAddWithoutValidation("Profile-Title", "base64:" + Convert.ToBase64String(Encoding.UTF8.GetBytes("3x-ui Europe")));
                return ok;
            });

            var (ok1, err1, state1) = await coordinator.AddAndFetchSubscriptionUrlAsync("", "https://panel.example.invalid/sub/a", "c1", handler);
            Assert.True(ok1, err1);
            var doc1 = System.Text.Json.JsonSerializer.Deserialize<PolicyDocument>(state1.DraftPolicyJson!, PolicyStore.JsonOptions)!;
            Assert.Equal("3x-ui Europe", doc1.Subscriptions![0].Name);

            // Manual name overrides Profile-Title
            var (ok2, err2, state2) = await coordinator.AddAndFetchSubscriptionUrlAsync("Custom Label", "https://panel.example.invalid/sub/b", "c2", handler);
            Assert.True(ok2, err2);
            var doc2 = System.Text.Json.JsonSerializer.Deserialize<PolicyDocument>(state2.DraftPolicyJson!, PolicyStore.JsonOptions)!;
            Assert.Equal("Custom Label", doc2.Subscriptions!.Single(s => s.Url.EndsWith("/sub/b")).Name);
        }
        finally
        {
            try
            {
                if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public void SafeUpdateManager_VerifiesSha256_BlocksPathTraversal_And_CreatesBackup()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), $"pcn-upd-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        try
        {
            string targetDir = Path.Combine(tempRoot, "installed");
            string backupRoot = Path.Combine(tempRoot, "backups");
            Directory.CreateDirectory(targetDir);
            File.WriteAllText(Path.Combine(targetDir, "app.bin"), "old-version-1.0");

            // 1. Create valid update ZIP
            string goodZip = Path.Combine(tempRoot, "good.zip");
            using (ZipArchive z = ZipFile.Open(goodZip, ZipArchiveMode.Create))
            {
                ZipArchiveEntry e = z.CreateEntry("app.bin");
                using var w = new StreamWriter(e.Open());
                w.Write("new-version-2.0");
            }
            string goodSha = SafeUpdateManager.ComputeFileSha256(goodZip);

            // Wrong hash MUST block update and keep old binary untouched
            UpdateApplyResult badHash = SafeUpdateManager.ApplyVerifiedZipUpdate(goodZip, "0000000000000000000000000000000000000000000000000000000000000000", targetDir, backupRoot);
            Assert.False(badHash.Success);
            Assert.Equal("old-version-1.0", File.ReadAllText(Path.Combine(targetDir, "app.bin")));

            // 2. Path traversal ZIP MUST be rejected
            string evilZip = Path.Combine(tempRoot, "evil.zip");
            using (ZipArchive z = ZipFile.Open(evilZip, ZipArchiveMode.Create))
            {
                ZipArchiveEntry e = z.CreateEntry("../../escaped.txt");
                using var w = new StreamWriter(e.Open());
                w.Write("evil");
            }
            string evilSha = SafeUpdateManager.ComputeFileSha256(evilZip);
            UpdateApplyResult evilRes = SafeUpdateManager.ApplyVerifiedZipUpdate(evilZip, evilSha, targetDir, backupRoot);
            Assert.False(evilRes.Success);
            Assert.Contains("path traversal", evilRes.Error, StringComparison.OrdinalIgnoreCase);

            // 3. Valid hash + clean ZIP succeeds and creates backup of old version
            UpdateApplyResult okRes = SafeUpdateManager.ApplyVerifiedZipUpdate(goodZip, goodSha, targetDir, backupRoot);
            Assert.True(okRes.Success, okRes.Error);
            Assert.Equal("new-version-2.0", File.ReadAllText(Path.Combine(targetDir, "app.bin")));
            Assert.NotNull(okRes.BackupDirectory);
            Assert.Equal("old-version-1.0", File.ReadAllText(Path.Combine(okRes.BackupDirectory!, "app.bin")));
        }
        finally
        {
            if (Directory.Exists(tempRoot)) Directory.Delete(tempRoot, recursive: true);
        }
    }

    [Fact]
    public void LocalizationResources_Have_Complete_RU_EN_Parity()
    {
        string? dir = AppContext.BaseDirectory;
        string? resDir = null;
        while (!string.IsNullOrEmpty(dir))
        {
            string candidate = Path.Combine(dir, "ProxyControl", "Resources");
            if (Directory.Exists(candidate))
            {
                resDir = candidate;
                break;
            }
            dir = Directory.GetParent(dir)?.FullName;
        }

        Assert.NotNull(resDir);
        HashSet<string> enKeys = XDocument.Load(Path.Combine(resDir!, "Strings.resx"))
            .Descendants("data").Select(d => d.Attribute("name")!.Value).ToHashSet();
        HashSet<string> ruKeys = XDocument.Load(Path.Combine(resDir!, "Strings.ru.resx"))
            .Descendants("data").Select(d => d.Attribute("name")!.Value).ToHashSet();

        Assert.Equal(enKeys, ruKeys);
        Assert.True(enKeys.Count >= 40);
    }

    [Fact]
    public async Task SubscriptionFetcher_And_Coordinator_Mask_Custom3xUiUrl_WithoutSubOrQuery_InNetworkErrors_And_Diagnostics()
    {
        const string customUrl = "https://panel.example.invalid:2096/custom3xui/my-secret-token";
        const string redirectUrl = "https://cdn.example.invalid/xui-redir-secret/tok987";

        // 1. Direct network failure quoting the custom 3x-ui URL (no /sub/, no query params)
        var directErrHandler = new StubHttpHandler(_ => throw new HttpRequestException(
            $"Connection failed for {customUrl}",
            new InvalidOperationException($"Inner GET /custom3xui/my-secret-token failed on panel.example.invalid:2096")));

        SubscriptionFetchResult directFail = await SubscriptionFetcher.FetchAsync(customUrl, directErrHandler);
        Assert.False(directFail.Success);
        Assert.DoesNotContain("custom3xui", directFail.SanitizedError ?? string.Empty);
        Assert.DoesNotContain("my-secret-token", directFail.SanitizedError ?? string.Empty);
        Assert.Contains("https://panel.example.invalid:2096/***REDACTED***", directFail.SanitizedError ?? string.Empty);

        // 2. Redirect to another custom path that then throws a network error
        var redirErrHandler = new StubHttpHandler(req =>
        {
            if (req.RequestUri!.Host == "panel.example.invalid")
            {
                var resp = new HttpResponseMessage(HttpStatusCode.Found);
                resp.Headers.Location = new Uri(redirectUrl);
                return resp;
            }
            throw new HttpRequestException($"Upstream timeout for {redirectUrl}");
        });

        SubscriptionFetchResult redirFail = await SubscriptionFetcher.FetchAsync(customUrl, redirErrHandler);
        Assert.False(redirFail.Success);
        Assert.DoesNotContain("xui-redir-secret", redirFail.SanitizedError ?? string.Empty);
        Assert.DoesNotContain("tok987", redirFail.SanitizedError ?? string.Empty);
        Assert.Contains("https://cdn.example.invalid/***REDACTED***", redirFail.SanitizedError ?? string.Empty);

        // 3. Through PolicyCoordinator -> InMemoryDiagnosticSink & AppLoggerService
        string tempDir = Path.Combine(Path.GetTempPath(), $"pcn-sub-err-{Guid.NewGuid():N}");
        string logDir = Path.Combine(Path.GetTempPath(), $"pcn-sub-log-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        Directory.CreateDirectory(logDir);
        try
        {
            var store = new PolicyStore(tempDir);
            var diagnostics = new InMemoryDiagnosticSink();
            var fwClient = new NamedPipeIpcClient("unused-sub-err-" + Guid.NewGuid().ToString("N"), "Test", "4.0.0");
            using var coordinator = new PolicyCoordinator(store, fwClient, diagnostics, coreInternalMixedPort: 19836);

            var (ok, err, _) = await coordinator.AddAndFetchSubscriptionUrlAsync("", customUrl, "corr-sub-err-1", directErrHandler);
            Assert.False(ok);
            Assert.DoesNotContain("custom3xui", err ?? string.Empty);
            Assert.DoesNotContain("my-secret-token", err ?? string.Empty);
            Assert.Contains("https://panel.example.invalid:2096/***REDACTED***", err ?? string.Empty);

            string exportedDiag = diagnostics.ExportSanitizedText("corr-sub-err-1");
            Assert.DoesNotContain("custom3xui", exportedDiag);
            Assert.DoesNotContain("my-secret-token", exportedDiag);
            Assert.Contains("corr-sub-err-1", exportedDiag);
            Assert.Contains("https://panel.example.invalid:2096/***REDACTED***", exportedDiag);

            var logger = new ProxyControl.Services.AppLoggerService(logDir, emitStartupEntry: false);
            logger.Warning("Subscriptions", err ?? string.Empty);
            await logger.StopAndFlushAsync();
            string logFile = Directory.GetFiles(logDir, "app_*.log").Single();
            string diskLog = await File.ReadAllTextAsync(logFile);
            Assert.DoesNotContain("custom3xui", diskLog);
            Assert.DoesNotContain("my-secret-token", diskLog);
            Assert.Contains("https://panel.example.invalid:2096/***REDACTED***", diskLog);
        }
        finally
        {
            try
            {
                if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
                if (Directory.Exists(logDir)) Directory.Delete(logDir, recursive: true);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}
