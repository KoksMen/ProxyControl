using System;
using System.Reflection;

namespace ProxyControl.Contracts;

public static class AppVersionInfo
{
    public static string FormatVersion(Version? version)
    {
        if (version is null)
        {
            return "0.0.0.0";
        }

        int major = Math.Max(0, version.Major);
        int minor = Math.Max(0, version.Minor);
        int build = Math.Max(0, version.Build);
        int revision = Math.Max(0, version.Revision);
        return $"{major}.{minor}.{build}.{revision}";
    }

    public static string GetAssemblyVersion(Assembly assembly)
    {
        if (assembly is null)
        {
            throw new ArgumentNullException(nameof(assembly));
        }

        return FormatVersion(assembly.GetName().Version);
    }

    public static string GetVersionWithPrefix(Assembly assembly) => "v" + GetAssemblyVersion(assembly);

    public static string Current => GetAssemblyVersion(typeof(AppVersionInfo).Assembly);
}
