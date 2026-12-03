using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Xml.Linq;
using ProxyControl.Cores;
using ProxyControl.Domain;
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
}
