using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace ProxyControl.Network.Service;

/// <summary>
/// Real WinINet system proxy controller with ownership backup and crash-safe restore (ADR 0003).
/// Only called when explicitly enabling/disabling system proxy in ProxyOnly/Mixed mode.
/// </summary>
public static class WinInetProxyManager
{
    private const string InternetSettingsPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const string OwnershipStatePath = @"Software\ProxyControlNext\SystemState";
    private const int InternetOptionSettingsChanged = 39;
    private const int InternetOptionRefresh = 37;

    public static void EnableLocalProxy(string hostPort, string proxyOverride = "<local>")
    {
        using RegistryKey? inetKey = Registry.CurrentUser.OpenSubKey(InternetSettingsPath, writable: true);
        if (inetKey == null) return;

        using RegistryKey stateKey = Registry.CurrentUser.CreateSubKey(OwnershipStatePath);
        bool alreadyOwned = Convert.ToInt32(stateKey.GetValue("ProxyOwned", 0)) == 1;

        if (!alreadyOwned)
        {
            stateKey.SetValue("PrevProxyEnable", inetKey.GetValue("ProxyEnable", 0) ?? 0, RegistryValueKind.DWord);
            stateKey.SetValue("PrevProxyServer", inetKey.GetValue("ProxyServer", string.Empty)?.ToString() ?? string.Empty, RegistryValueKind.String);
            stateKey.SetValue("PrevProxyOverride", inetKey.GetValue("ProxyOverride", string.Empty)?.ToString() ?? string.Empty, RegistryValueKind.String);
            stateKey.SetValue("ProxyOwned", 1, RegistryValueKind.DWord);
        }

        inetKey.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
        inetKey.SetValue("ProxyServer", hostPort, RegistryValueKind.String);
        inetKey.SetValue("ProxyOverride", proxyOverride, RegistryValueKind.String);
        NotifyWinInetChanged();
    }

    public static void RestorePreviousProxy()
    {
        using RegistryKey? stateKey = Registry.CurrentUser.OpenSubKey(OwnershipStatePath, writable: true);
        if (stateKey == null || Convert.ToInt32(stateKey.GetValue("ProxyOwned", 0)) != 1)
        {
            return;
        }

        using RegistryKey? inetKey = Registry.CurrentUser.OpenSubKey(InternetSettingsPath, writable: true);
        if (inetKey != null)
        {
            int prevEnable = Convert.ToInt32(stateKey.GetValue("PrevProxyEnable", 0));
            string prevServer = stateKey.GetValue("PrevProxyServer", string.Empty)?.ToString() ?? string.Empty;
            string prevOverride = stateKey.GetValue("PrevProxyOverride", string.Empty)?.ToString() ?? string.Empty;

            inetKey.SetValue("ProxyEnable", prevEnable, RegistryValueKind.DWord);
            if (string.IsNullOrEmpty(prevServer)) inetKey.DeleteValue("ProxyServer", throwOnMissingValue: false);
            else inetKey.SetValue("ProxyServer", prevServer, RegistryValueKind.String);

            if (string.IsNullOrEmpty(prevOverride)) inetKey.DeleteValue("ProxyOverride", throwOnMissingValue: false);
            else inetKey.SetValue("ProxyOverride", prevOverride, RegistryValueKind.String);

            NotifyWinInetChanged();
        }

        stateKey.SetValue("ProxyOwned", 0, RegistryValueKind.DWord);
    }

    private static void NotifyWinInetChanged()
    {
        InternetSetOption(IntPtr.Zero, InternetOptionSettingsChanged, IntPtr.Zero, 0);
        InternetSetOption(IntPtr.Zero, InternetOptionRefresh, IntPtr.Zero, 0);
    }

    [DllImport("wininet.dll", SetLastError = true)]
    private static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
}
