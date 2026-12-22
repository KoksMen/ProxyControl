using System;
using System.IO;

namespace ProxyControl.Tests;

internal static class TestFirewallServiceLocator
{
    public static DirectoryInfo LocateSolutionRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !File.Exists(Path.Combine(dir.FullName, "ProxyControl.Next.sln")))
        {
            dir = dir.Parent;
        }

        if (dir == null)
        {
            throw new DirectoryNotFoundException("Could not locate ProxyControl.Next.sln from test base directory.");
        }

        return dir;
    }

    public static string LocateDebugExe()
    {
        DirectoryInfo root = LocateSolutionRoot();
        string debug = Path.Combine(root.FullName, "src", "ProxyControl.Firewall.Service", "bin", "Debug", "net48", "ProxyControl.Firewall.Service.exe");
        if (File.Exists(debug))
        {
            return debug;
        }

        throw new FileNotFoundException($"Debug ProxyControl.Firewall.Service.exe (required for --console tests) not found at '{debug}'.");
    }

    public static string LocateReleaseExe()
    {
        DirectoryInfo root = LocateSolutionRoot();
        string release = Path.Combine(root.FullName, "src", "ProxyControl.Firewall.Service", "bin", "Release", "net48", "ProxyControl.Firewall.Service.exe");
        if (File.Exists(release))
        {
            return release;
        }

        throw new FileNotFoundException($"Release ProxyControl.Firewall.Service.exe not found at '{release}'.");
    }

    public static string LocateNetworkServiceReleaseExe()
    {
        DirectoryInfo root = LocateSolutionRoot();
        string release = Path.Combine(root.FullName, "src", "ProxyControl.Network.Service", "bin", "Release", "net10.0-windows", "ProxyControl.Network.Service.exe");
        if (File.Exists(release))
        {
            return release;
        }

        throw new FileNotFoundException($"Release ProxyControl.Network.Service.exe not found at '{release}'.");
    }
}
