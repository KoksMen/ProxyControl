using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using ProxyControl.Services;
using Xunit;

namespace ProxyControl.Tests;

public class FirewallServiceInstallerTests
{
    private sealed class FakeScRunner : IScRunner
    {
        private readonly Queue<(int ExitCode, string Output)> _responses = new();
        public List<string> Commands { get; } = new();

        public void Enqueue(int exitCode, string output = "")
        {
            _responses.Enqueue((exitCode, output));
        }

        public Task<(int ExitCode, string Output)> RunAsync(string args)
        {
            Commands.Add(args);
            if (_responses.Count == 0)
            {
                return Task.FromResult((0, string.Empty));
            }
            return Task.FromResult(_responses.Dequeue());
        }
    }

    [Fact]
    public async Task EnsureRunningAsync_WhenNotAdmin_ReturnsDisabledBannerWithoutCallingSc()
    {
        var sc = new FakeScRunner();
        var status = await FirewallServiceInstaller.EnsureRunningAsync(
            sc,
            @"D:\App\Release\ProxyControl.Firewall.Service.exe",
            isAdmin: false,
            _ => true);

        Assert.Equal("WFP disabled (Administrator required)", status);
        Assert.Empty(sc.Commands);
    }

    [Fact]
    public async Task EnsureRunningAsync_WhenNotInstalled_CreatesAndStartsService()
    {
        var sc = new FakeScRunner();
        sc.Enqueue(1060, "The specified service does not exist"); // query
        sc.Enqueue(0, ""); // create
        sc.Enqueue(0, ""); // start

        var exe = @"D:\App\Release\ProxyControl.Firewall.Service.exe";
        var status = await FirewallServiceInstaller.EnsureRunningAsync(sc, exe, isAdmin: true, _ => true);

        Assert.Equal("Running", status);
        Assert.Equal(3, sc.Commands.Count);
        Assert.Equal("query ProxyControl.Firewall.Service", sc.Commands[0]);
        Assert.Equal($"create ProxyControl.Firewall.Service binPath= \"\\\"{exe}\\\" --enable-wfp\" start= auto", sc.Commands[1]);
        Assert.Equal("start ProxyControl.Firewall.Service", sc.Commands[2]);
    }

    [Fact]
    public async Task EnsureRunningAsync_WhenCreateReturns1073_UpdatesConfigAndStartsService()
    {
        var sc = new FakeScRunner();
        sc.Enqueue(1060, ""); // query
        sc.Enqueue(1073, ""); // create -> 1073 already exists
        sc.Enqueue(0, ""); // config
        sc.Enqueue(0, ""); // start

        var exe = @"D:\App\Release\ProxyControl.Firewall.Service.exe";
        var status = await FirewallServiceInstaller.EnsureRunningAsync(sc, exe, isAdmin: true, _ => true);

        Assert.Equal("Running", status);
        Assert.Equal(4, sc.Commands.Count);
        Assert.Equal($"config ProxyControl.Firewall.Service binPath= \"\\\"{exe}\\\" --enable-wfp\" start= auto", sc.Commands[2]);
        Assert.Equal("start ProxyControl.Firewall.Service", sc.Commands[3]);
    }

    [Fact]
    public async Task EnsureRunningAsync_WhenInstalledWithDifferentBinPathAndRunning_StopsUpdatesConfigAndStarts()
    {
        var sc = new FakeScRunner();
        sc.Enqueue(0, "STATE              : 4  RUNNING"); // query
        sc.Enqueue(0, "BINARY_PATH_NAME   : \"D:\\App\\Debug\\ProxyControl.Firewall.Service.exe\""); // qc
        sc.Enqueue(0, ""); // stop
        sc.Enqueue(0, "STATE              : 1  STOPPED"); // query after stop
        sc.Enqueue(0, ""); // config
        sc.Enqueue(0, ""); // start

        var releaseExe = @"D:\App\Release\ProxyControl.Firewall.Service.exe";
        var status = await FirewallServiceInstaller.EnsureRunningAsync(sc, releaseExe, isAdmin: true, _ => true);

        Assert.Equal("Running", status);
        Assert.Contains("stop ProxyControl.Firewall.Service", sc.Commands);
        Assert.Contains($"config ProxyControl.Firewall.Service binPath= \"\\\"{releaseExe}\\\" --enable-wfp\" start= auto", sc.Commands);
        Assert.Contains("start ProxyControl.Firewall.Service", sc.Commands);
    }

    [Fact]
    public async Task EnsureRunningAsync_WhenInstalledWithMatchingBinPathAndRunning_DoesNothing()
    {
        var sc = new FakeScRunner();
        var exe = @"D:\App\Release\ProxyControl.Firewall.Service.exe";
        sc.Enqueue(0, "STATE              : 4  RUNNING"); // query
        sc.Enqueue(0, $"BINARY_PATH_NAME   : \"{exe}\" --enable-wfp"); // qc

        var status = await FirewallServiceInstaller.EnsureRunningAsync(sc, exe, isAdmin: true, _ => true);

        Assert.Equal("Running", status);
        Assert.Equal(2, sc.Commands.Count);
    }

    [Fact]
    public async Task EnsureRunningAsync_WhenCreateReturns1073AndConfigFails_ReturnsErrorWithoutStarting()
    {
        var sc = new FakeScRunner();
        sc.Enqueue(1060, ""); // query
        sc.Enqueue(1073, ""); // create -> already exists
        sc.Enqueue(5, "Access is denied"); // config -> failed

        var exe = @"D:\App\Release\ProxyControl.Firewall.Service.exe";
        var status = await FirewallServiceInstaller.EnsureRunningAsync(sc, exe, isAdmin: true, _ => true);

        Assert.Contains("5", status);
        Assert.NotEqual("Running", status);
        Assert.DoesNotContain(sc.Commands, c => c.StartsWith("start ", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task EnsureRunningAsync_WhenUpdatingBinPathAndConfigFails_ReturnsErrorWithoutStarting()
    {
        var sc = new FakeScRunner();
        sc.Enqueue(0, "STATE              : 1  STOPPED"); // query
        sc.Enqueue(0, "BINARY_PATH_NAME   : \"D:\\App\\Old\\ProxyControl.Firewall.Service.exe\""); // qc (stale path, missing --enable-wfp)
        sc.Enqueue(1072, "Marked for deletion"); // config -> failed

        var exe = @"D:\App\Release\ProxyControl.Firewall.Service.exe";
        var status = await FirewallServiceInstaller.EnsureRunningAsync(sc, exe, isAdmin: true, _ => true);

        Assert.Contains("1072", status);
        Assert.NotEqual("Running", status);
        Assert.DoesNotContain(sc.Commands, c => c.StartsWith("start ", StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData("        BINARY_PATH_NAME   : \"D:\\App\\Release\\ProxyControl.Firewall.Service.exe\"", @"D:\App\Release\ProxyControl.Firewall.Service.exe")]
    [InlineData("        BINARY_PATH_NAME   : \"D:\\App\\Release\\ProxyControl.Firewall.Service.exe\" --enable-wfp", @"D:\App\Release\ProxyControl.Firewall.Service.exe")]
    [InlineData("        BINARY_PATH_NAME   : D:\\App\\Debug\\ProxyControl.Firewall.Service.exe", @"D:\App\Debug\ProxyControl.Firewall.Service.exe")]
    public void ParseBinaryPathName_ExtractsPath(string line, string expected)
    {
        var actual = FirewallServiceInstaller.ParseBinaryPathName(line);
        Assert.Equal(expected, actual);
    }

    [Fact]
    public void ResolveServiceExecutablePath_PrefersIsolatedFirewallServiceDirectory()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"pcn-fw-resolve-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempRoot);
        try
        {
            var rootExe = Path.Combine(tempRoot, "ProxyControl.Firewall.Service.exe");
            File.WriteAllText(rootExe, string.Empty);
            Assert.Equal(rootExe, FirewallServiceInstaller.ResolveServiceExecutablePath(tempRoot));

            var fwDir = Path.Combine(tempRoot, "firewall-service");
            Directory.CreateDirectory(fwDir);
            var isolatedExe = Path.Combine(fwDir, "ProxyControl.Firewall.Service.exe");
            File.WriteAllText(isolatedExe, string.Empty);
            Assert.Equal(isolatedExe, FirewallServiceInstaller.ResolveServiceExecutablePath(tempRoot));
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch (IOException) { }
        }
    }

    [Fact]
    public async Task EnsureRunningAsync_WhenInstalledWithDemandStart_ReconfiguresToAutoStart()
    {
        var sc = new FakeScRunner();
        var exe = @"D:\App\Release\ProxyControl.Firewall.Service.exe";
        sc.Enqueue(0, "STATE              : 4  RUNNING"); // query
        sc.Enqueue(0,
            $"        START_TYPE         : 3   DEMAND_START\r\n" +
            $"        BINARY_PATH_NAME   : \"{exe}\" --enable-wfp"); // qc
        sc.Enqueue(0, ""); // stop
        sc.Enqueue(0, "STATE              : 1  STOPPED"); // query after stop
        sc.Enqueue(0, ""); // config
        sc.Enqueue(0, ""); // start

        var status = await FirewallServiceInstaller.EnsureRunningAsync(sc, exe, isAdmin: true, _ => true);

        Assert.Equal("Running", status);
        Assert.Contains($"config ProxyControl.Firewall.Service binPath= \"\\\"{exe}\\\" --enable-wfp\" start= auto", sc.Commands);
    }

    [Fact]
    public void ResolveServiceExecutablePath_NormalizesRelativeAndTrailingSeparators()
    {
        var tempRoot = Path.Combine(Path.GetTempPath(), $"pcn-fw-norm-{Guid.NewGuid():N}");
        var subDir = Path.Combine(tempRoot, "sub");
        Directory.CreateDirectory(subDir);
        try
        {
            var fwDir = Path.Combine(tempRoot, "firewall-service");
            Directory.CreateDirectory(fwDir);
            var isolatedExe = Path.Combine(fwDir, "ProxyControl.Firewall.Service.exe");
            File.WriteAllText(isolatedExe, string.Empty);

            var unnormalizedBase = Path.Combine(subDir, "..") + Path.DirectorySeparatorChar;
            Assert.Equal(Path.GetFullPath(isolatedExe), FirewallServiceInstaller.ResolveServiceExecutablePath(unnormalizedBase));
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch (IOException) { }
        }
    }

    [Fact]
    public async Task EnsureRunningAsync_WhenInstalledUnderNonLocalSystem_ReconfiguresToLocalSystem()
    {
        var sc = new FakeScRunner();
        var exe = @"D:\App\Release\ProxyControl.Firewall.Service.exe";
        sc.Enqueue(0, "STATE              : 4  RUNNING");
        sc.Enqueue(0,
            $"        START_TYPE         : 2   AUTO_START\r\n" +
            $"        BINARY_PATH_NAME   : \"{exe}\" --enable-wfp\r\n" +
            $"        SERVICE_START_NAME : NT AUTHORITY\\NetworkService");
        sc.Enqueue(0, "");
        sc.Enqueue(0, "STATE              : 1  STOPPED");
        sc.Enqueue(0, "");
        sc.Enqueue(0, "");

        var status = await FirewallServiceInstaller.EnsureRunningAsync(sc, exe, isAdmin: true, _ => true);

        Assert.Equal("Running", status);
        Assert.Contains($"config ProxyControl.Firewall.Service binPath= \"\\\"{exe}\\\" --enable-wfp\" start= auto obj= LocalSystem", sc.Commands);
    }
}
