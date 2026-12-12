using System;
using System.Diagnostics;
using System.IO;
using System.Reflection.PortableExecutable;
using ProxyControl.Contracts;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Ticket14gServiceOnlyLaunchTests
{
    [Theory]
    [InlineData(true, false, new string[0], ServiceStartupMode.RejectInteractive, true)]
    [InlineData(true, false, new[] { "--enable-wfp" }, ServiceStartupMode.RejectInteractive, false)]
    [InlineData(true, false, new[] { "--console" }, ServiceStartupMode.RejectInteractive, true)]
    [InlineData(true, true, new string[0], ServiceStartupMode.RejectInteractive, true)]
    [InlineData(true, true, new[] { "--console", "--pipe", "test-pipe" }, ServiceStartupMode.DebugConsole, true)]
    [InlineData(false, false, new[] { "--enable-wfp" }, ServiceStartupMode.RunWindowsService, false)]
    [InlineData(false, false, new string[0], ServiceStartupMode.RunWindowsService, true)]
    [InlineData(true, false, new[] { "--cleanup-wfp" }, ServiceStartupMode.CleanupWfp, true)]
    [InlineData(false, false, new[] { "--cleanup-wfp" }, ServiceStartupMode.CleanupWfp, true)]
    public void ServiceStartupModeResolver_ResolvesServiceOnlyDispatch(
        bool isUserInteractive,
        bool isDebugBuild,
        string[] args,
        ServiceStartupMode expectedMode,
        bool expectedDryRunWfp)
    {
        ServiceStartupPlan plan = ServiceStartupModeResolver.Resolve(
            args,
            isUserInteractive: isUserInteractive,
            isDebugBuild: isDebugBuild,
            allowWfpCleanup: true);

        Assert.Equal(expectedMode, plan.Mode);
        Assert.Equal(expectedDryRunWfp, plan.DryRunWfp);
    }

    [Fact]
    public void ServiceStartupModeResolver_ExtractsAllServiceArguments_AndGatesCleanupWfp()
    {
        ServiceStartupPlan fwPlan = ServiceStartupModeResolver.Resolve(
            new[] { "--enable-wfp", "--pipe", "p1", "--hosts-path", "h1", "--state-dir", "s1", "--logs-dir", "l1" },
            isUserInteractive: false,
            isDebugBuild: false,
            allowWfpCleanup: true);

        Assert.Equal(ServiceStartupMode.RunWindowsService, fwPlan.Mode);
        Assert.False(fwPlan.DryRunWfp);
        Assert.Equal("p1", fwPlan.PipeName);
        Assert.Equal("h1", fwPlan.HostsPath);
        Assert.Equal("s1", fwPlan.StateDir);
        Assert.Equal("l1", fwPlan.LogsDir);

        ServiceStartupPlan netPlan = ServiceStartupModeResolver.Resolve(
            new[] { "--cleanup-wfp", "--pipe", "np", "--firewall-pipe", "fp", "--data-dir", "dd" },
            isUserInteractive: true,
            isDebugBuild: false,
            allowWfpCleanup: false);

        Assert.Equal(ServiceStartupMode.RejectInteractive, netPlan.Mode);
        Assert.Equal("np", netPlan.PipeName);
        Assert.Equal("fp", netPlan.FirewallPipeName);
        Assert.Equal("dd", netPlan.DataDir);
    }

    [Theory]
    [InlineData("")]
    [InlineData("--console")]
    [InlineData("--enable-wfp")]
    [InlineData("--console --pipe ProxyControlNext.Test.ShouldNotStart")]
    public void FirewallServiceReleaseExe_IsWinExe_AndExitsWithoutHostingPipeWhenLaunchedDirectly(string arguments)
    {
        string fwReleaseExe = TestFirewallServiceLocator.LocateReleaseExe();
        AssertWinExeAndExitsNonZero(fwReleaseExe, arguments);
    }

    [Theory]
    [InlineData("")]
    [InlineData("--enable-wfp")]
    public void FirewallServiceDebugExe_IsWinExe_AndExitsWithoutConsoleFlag(string arguments)
    {
        string fwDebugExe = TestFirewallServiceLocator.LocateDebugExe();
        AssertWinExeAndExitsNonZero(fwDebugExe, arguments);
    }

    [Theory]
    [InlineData("")]
    [InlineData("--console")]
    public void NetworkServiceReleaseExe_IsWinExe_AndExitsWithoutHostingPipeWhenLaunchedDirectly(string arguments)
    {
        DirectoryInfo root = TestFirewallServiceLocator.LocateSolutionRoot();
        string netReleaseExe = Path.Combine(root.FullName, "src", "ProxyControl.Network.Service", "bin", "Release", "net10.0-windows", "ProxyControl.Network.Service.exe");
        Assert.True(File.Exists(netReleaseExe), $"Missing Release binary: {netReleaseExe}");
        AssertWinExeAndExitsNonZero(netReleaseExe, arguments);
    }

    private static void AssertWinExeAndExitsNonZero(string exePath, string arguments)
    {
        using (var fs = File.OpenRead(exePath))
        using (var pe = new PEReader(fs))
        {
            Assert.NotNull(pe.PEHeaders.PEHeader);
            Assert.Equal(Subsystem.WindowsGui, pe.PEHeaders.PEHeader!.Subsystem);
            Assert.Equal(Machine.Amd64, pe.PEHeaders.CoffHeader.Machine);
        }

        using var proc = Process.Start(new ProcessStartInfo
        {
            FileName = exePath,
            Arguments = arguments,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        });
        Assert.NotNull(proc);

        try
        {
            bool exited = proc!.WaitForExit(5000);
            Assert.True(exited, $"'{Path.GetFileName(exePath)}' did not exit immediately on direct launch (args='{arguments}').");
            Assert.NotEqual(0, proc.ExitCode);
        }
        finally
        {
            if (!proc!.HasExited)
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
            }
        }
    }
}
