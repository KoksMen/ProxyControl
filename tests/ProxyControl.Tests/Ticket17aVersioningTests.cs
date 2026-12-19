using System;
using System.IO;
using System.Text.RegularExpressions;
using ProxyControl.Contracts;
using ProxyControl.Network.Service;
using Xunit;

namespace ProxyControl.Tests;

public sealed class Ticket17aVersioningTests
{
    private static readonly Regex FourPart400Regex = new(@"^4\.0\.0\.\d+$", RegexOptions.Compiled);

    [Fact]
    public void FormatVersion_UsesFourDigits()
    {
        Assert.Equal("4.0.0.1", AppVersionInfo.FormatVersion(new Version(4, 0, 0, 1)));
        Assert.Equal("4.0.0.0", AppVersionInfo.FormatVersion(new Version(4, 0, 0)));
        Assert.Equal("0.0.0.0", AppVersionInfo.FormatVersion(null));
    }

    [Fact]
    public void AllReferencedAssemblies_ShareSingleSourceVersion400x()
    {
        string contractsVer = AppVersionInfo.Current;
        string networkSvcVer = NetworkServiceHost.ComponentVersion;
        string uiVer = AppVersionInfo.GetAssemblyVersion(typeof(ProxyControl.ViewModels.MainViewModel).Assembly);

        Assert.Matches(FourPart400Regex, contractsVer);
        Assert.Equal(contractsVer, networkSvcVer);
        Assert.Equal(contractsVer, uiVer);
        Assert.Equal("v" + contractsVer, AppVersionInfo.GetVersionWithPrefix(typeof(ProxyControl.ViewModels.MainViewModel).Assembly));
    }

    [Fact]
    public void CsprojFiles_DoNotHardcodeLegacy350OrOverrideVersion()
    {
        string repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        string uiCsproj = File.ReadAllText(Path.Combine(repoRoot, "ProxyControl", "ProxyControl.csproj"));
        string fwCsproj = File.ReadAllText(Path.Combine(repoRoot, "src", "ProxyControl.Firewall.Service", "ProxyControl.Firewall.Service.csproj"));
        string netCsproj = File.ReadAllText(Path.Combine(repoRoot, "src", "ProxyControl.Network.Service", "ProxyControl.Network.Service.csproj"));

        Assert.DoesNotContain("<Version>", uiCsproj, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<Version>", fwCsproj, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<Version>", netCsproj, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("3.5.0", uiCsproj, StringComparison.Ordinal);
        Assert.DoesNotContain("3.5.0", fwCsproj, StringComparison.Ordinal);
    }

    [Fact]
    public void DirectoryBuildProps_Defines400AndBuildNumber()
    {
        string repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));
        string propsPath = Path.Combine(repoRoot, "Directory.Build.props");
        Assert.True(File.Exists(propsPath));

        string content = File.ReadAllText(propsPath);
        Assert.Contains("<VersionPrefix>4.0.0</VersionPrefix>", content, StringComparison.Ordinal);
        Assert.Contains("<BuildNumber>", content, StringComparison.Ordinal);
    }
}
