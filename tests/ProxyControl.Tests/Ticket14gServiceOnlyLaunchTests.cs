using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Reflection.PortableExecutable;
using System.Security.Principal;
using ProxyControl.Contracts;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Ticket14gServiceOnlyLaunchTests
{
    [Theory]
    [InlineData(true, false, new string[0], ServiceStartupMode.RejectInteractive)]
    [InlineData(true, false, new[] { "--enable-wfp" }, ServiceStartupMode.RejectInteractive)]
    [InlineData(true, false, new[] { "--console" }, ServiceStartupMode.RejectInteractive)]
    [InlineData(true, true, new string[0], ServiceStartupMode.RejectInteractive)]
    [InlineData(true, true, new[] { "--console", "--pipe", "test-pipe" }, ServiceStartupMode.DebugConsole)]
    [InlineData(false, false, new[] { "--enable-wfp" }, ServiceStartupMode.RunWindowsService)]
    [InlineData(false, false, new string[0], ServiceStartupMode.RunWindowsService)]
    [InlineData(true, false, new[] { "--cleanup-wfp" }, ServiceStartupMode.CleanupWfp)]
    [InlineData(false, false, new[] { "--cleanup-wfp" }, ServiceStartupMode.CleanupWfp)]
    public void ServiceStartupModeResolver_ResolvesServiceOnlyDispatch(
        bool isUserInteractive,
        bool isDebugBuild,
        string[] args,
        ServiceStartupMode expectedMode)
    {
        ServiceStartupMode mode = ServiceStartupModeResolver.ResolveMode(
            args,
            isUserInteractive: isUserInteractive,
            isDebugBuild: isDebugBuild,
            allowWfpCleanup: true);

        Assert.Equal(expectedMode, mode);
    }

    [Fact]
    public void ServiceStartupModeResolver_ExtractsServiceArguments_AndGatesCleanupWfp()
    {
        string[] fwArgs = new[] { "--enable-wfp", "--pipe", "p1", "--hosts-path", "h1", "--state-dir", "s1", "--logs-dir", "l1" };
        Assert.Equal(ServiceStartupMode.RunWindowsService, ServiceStartupModeResolver.ResolveMode(fwArgs, isUserInteractive: false, isDebugBuild: false, allowWfpCleanup: true));
        Assert.True(ServiceStartupModeResolver.HasFlag(fwArgs, "--enable-wfp"));
        Assert.Equal("p1", ServiceStartupModeResolver.GetArgValue(fwArgs, "--pipe"));
        Assert.Equal("h1", ServiceStartupModeResolver.GetArgValue(fwArgs, "--hosts-path"));
        Assert.Equal("s1", ServiceStartupModeResolver.GetArgValue(fwArgs, "--state-dir"));
        Assert.Equal("l1", ServiceStartupModeResolver.GetArgValue(fwArgs, "--logs-dir"));

        string[] netArgs = new[] { "--cleanup-wfp", "--pipe", "np", "--firewall-pipe", "fp", "--data-dir", "dd" };
        Assert.Equal(ServiceStartupMode.RejectInteractive, ServiceStartupModeResolver.ResolveMode(netArgs, isUserInteractive: true, isDebugBuild: false, allowWfpCleanup: false));
        Assert.Equal("np", ServiceStartupModeResolver.GetArgValue(netArgs, "--pipe"));
        Assert.Equal("fp", ServiceStartupModeResolver.GetArgValue(netArgs, "--firewall-pipe"));
        Assert.Equal("dd", ServiceStartupModeResolver.GetArgValue(netArgs, "--data-dir"));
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
        string netReleaseExe = TestFirewallServiceLocator.LocateNetworkServiceReleaseExe();
        AssertWinExeAndExitsNonZero(netReleaseExe, arguments);
    }

    [Fact]
    public void FirewallServiceReleaseExe_CleanupWfp_WhenNotElevated_ExitsNonZeroWithClearMessage()
    {
        if (IsCurrentProcessAdministrator())
        {
            // Avoid mutating live host WFP objects when tests run elevated.
            return;
        }

        string fwReleaseExe = TestFirewallServiceLocator.LocateReleaseExe();
        var (_, stderr) = AssertWinExeAndExitsNonZero(fwReleaseExe, "--cleanup-wfp");
        Assert.Contains("Administrator privileges are required", stderr, StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsCurrentProcessAdministrator()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    private static (string Stdout, string Stderr) AssertWinExeAndExitsNonZero(string exePath, string arguments)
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
            return (proc.StandardOutput.ReadToEnd(), proc.StandardError.ReadToEnd());
        }
        finally
        {
            if (!proc!.HasExited)
            {
                try
                {
                    proc.Kill(entireProcessTree: true);
                }
                catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or NotSupportedException)
                {
                    Debug.WriteLine($"Process cleanup warning for '{exePath}': {ex.Message}");
                }
            }
        }
    }
}
