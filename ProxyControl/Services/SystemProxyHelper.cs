using Microsoft.Win32;
using ProxyControl.Models;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Net;
using System.Text;
using System.Threading.Tasks;
using System.Net.NetworkInformation;

namespace ProxyControl.Services
{
    public static class SystemProxyHelper
    {
        [DllImport("wininet.dll")]
        public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
        public const int INTERNET_OPTION_SETTINGS_CHANGED = 39;
        public const int INTERNET_OPTION_REFRESH = 37;

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int dwOutBufLen, bool sort, int ipVersion, int tblClass, int reserved);

        private const string RunOnceKey = @"Software\Microsoft\Windows\CurrentVersion\RunOnce";
        private const string AppName = "ProxyManagerSafetyNet";
        private const string InternetSettingsKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        private const string StateKey = @"Software\ProxyControl\SystemState";
        private static string _managedProxyServer = "127.0.0.1:8000";
        private static readonly object ProxyStateLock = new object();
        private static readonly object ManagedDnsLock = new object();
        private static readonly HashSet<string> ManagedDnsServers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private static bool _localDnsApplied;


        private static IEnumerable<string> GetActiveEthernetInterfaces()
        {
            return NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up &&
                           (n.NetworkInterfaceType == NetworkInterfaceType.Ethernet ||
                            n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211))
                .Select(n => n.Name);
        }

        private static IEnumerable<int> GetActiveEthernetInterfaceIndexes()
        {
            return NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up &&
                           (n.NetworkInterfaceType == NetworkInterfaceType.Ethernet ||
                            n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211))
                .Select(n =>
                {
                    try { return n.GetIPProperties().GetIPv4Properties()?.Index ?? 0; }
                    catch { return 0; }
                })
                .Where(index => index > 0);
        }

        private const int AfInet = 2;
        private const int AfInet6 = 23;
        private const int TcpTableOwnerPidAll = 5;
        private const uint ErrorInsufficientBuffer = 122;
        private const uint MibTcpStateListen = 2;
        internal const uint MibTcpStateSynSent = 3;
        private const uint MibTcpStateSynRcvd = 4;
        internal const uint MibTcpStateEstablished = 5;
        private const uint MibTcpStateFinWait1 = 6;
        private const uint MibTcpStateFinWait2 = 7;
        private const uint MibTcpStateCloseWait = 8;
        private const uint MibTcpStateClosing = 9;
        private const uint MibTcpStateLastAck = 10;
        private const uint MibTcpStateTimeWait = 11;
        private const uint MibTcpStateDeleteTcb = 12;

        public readonly record struct TcpSocketRow(
            int AddressFamily,
            IPAddress LocalAddress,
            int LocalPort,
            IPAddress RemoteAddress,
            int RemotePort,
            uint State,
            int OwningPid);

        public readonly record struct PidLookupResult(int Pid, string? FailureReason);

        private sealed record TcpTableSnapshot(
            IReadOnlyList<TcpSocketRow> Rows,
            string? TableError);

        [StructLayout(LayoutKind.Sequential)]
        private struct MibTcpRowOwnerPid
        {
            public uint dwState;
            public uint dwLocalAddr;
            public uint dwLocalPort;
            public uint dwRemoteAddr;
            public uint dwRemotePort;
            public uint dwOwningPid;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MibTcp6RowOwnerPid
        {
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            public byte[] ucLocalAddr;
            public uint dwLocalScopeId;
            public uint dwLocalPort;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
            public byte[] ucRemoteAddr;
            public uint dwRemoteScopeId;
            public uint dwRemotePort;
            public uint dwState;
            public uint dwOwningPid;
        }

        private static readonly object _cacheLock = new object();
        private static TcpTableSnapshot _snapshotCache = new TcpTableSnapshot(Array.Empty<TcpSocketRow>(), null);
        private static DateTime _lastCacheUpdate = DateTime.MinValue;
        private const int CacheDurationMs = 100;

        // Task coalescing: If multiple threads request refresh, they await the SAME task.
        private static Task<TcpTableSnapshot>? _refreshTask;

        public static async ValueTask<int> GetPidByPortAsync(
            int port,
            bool forceRefresh = false,
            System.Threading.CancellationToken cancellationToken = default)
        {
            PidLookupResult res = await ResolvePidByPortAsync(port, forceRefresh, cancellationToken).ConfigureAwait(false);
            return res.Pid;
        }

        public static ValueTask<PidLookupResult> ResolvePidByPortAsync(
            int port,
            bool forceRefresh = false,
            System.Threading.CancellationToken cancellationToken = default) =>
            ResolvePidByEndpointAsync(
                port > 0 ? new IPEndPoint(IPAddress.Any, port) : null,
                null,
                forceRefresh,
                cancellationToken);

        public static async ValueTask<PidLookupResult> ResolvePidByEndpointAsync(
            IPEndPoint? clientRemoteEndPoint,
            IPEndPoint? proxyLocalEndPoint = null,
            bool forceRefresh = false,
            System.Threading.CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (clientRemoteEndPoint == null || clientRemoteEndPoint.Port <= 0)
            {
                return new PidLookupResult(0, "InvalidClientEndpoint");
            }

            int clientPort = clientRemoteEndPoint.Port;
            IPAddress? clientAddr = clientRemoteEndPoint.Address.Equals(IPAddress.Any) || clientRemoteEndPoint.Address.Equals(IPAddress.IPv6Any)
                ? null
                : NormalizeIp(clientRemoteEndPoint.Address);
            int proxyPort = proxyLocalEndPoint?.Port ?? 0;

            Task<TcpTableSnapshot> refreshTask;
            lock (_cacheLock)
            {
                if (!forceRefresh && (DateTime.UtcNow - _lastCacheUpdate).TotalMilliseconds < CacheDurationMs)
                {
                    PidLookupResult cachedResult = SelectPidFromTcpRows(_snapshotCache.Rows, clientPort, clientAddr, proxyPort);
                    if (cachedResult.Pid > 0)
                    {
                        return cachedResult;
                    }
                }

                if (_refreshTask == null || _refreshTask.IsCompleted)
                {
                    _refreshTask = Task.Run(BuildTcpTableSnapshot);
                }
                refreshTask = _refreshTask;
            }

            TcpTableSnapshot snapshot;
            try
            {
                snapshot = await refreshTask.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                return new PidLookupResult(0, $"TcpTableSnapshotException({ex.GetType().Name}:{ex.Message})");
            }

            lock (_cacheLock)
            {
                _snapshotCache = snapshot;
                _lastCacheUpdate = DateTime.UtcNow;
            }

            PidLookupResult result = SelectPidFromTcpRows(snapshot.Rows, clientPort, clientAddr, proxyPort);
            if (result.Pid > 0)
            {
                return result;
            }

            // A shared refresh may have started just before this connection was accepted.
            // Retry immediately once with forceRefresh=true before giving up.
            if (!forceRefresh)
            {
                return await ResolvePidByEndpointAsync(clientRemoteEndPoint, proxyLocalEndPoint, forceRefresh: true, cancellationToken).ConfigureAwait(false);
            }

            if (!string.IsNullOrEmpty(snapshot.TableError))
            {
                return new PidLookupResult(0, $"{result.FailureReason};{snapshot.TableError}");
            }

            return result;
        }

        public static int GetPidByDestAddress(IPAddress destIp, int destPort) =>
            ResolvePidByDestAddress(destIp, destPort).Pid;

        public static PidLookupResult ResolvePidByDestAddress(IPAddress destIp, int destPort)
        {
            if (destIp == null || destPort <= 0)
            {
                return new PidLookupResult(0, "InvalidDestEndpointForPidLookup");
            }

            IPAddress normalizedDest = NormalizeIp(destIp);
            int currentPid = Environment.ProcessId;

            for (int attempt = 0; attempt < 2; attempt++)
            {
                TcpTableSnapshot snapshot = attempt == 0 ? GetOrRefreshSnapshotForSyncLookup() : BuildTcpTableSnapshot();
                PidLookupResult match = SelectPidByDestFromRows(snapshot.Rows, normalizedDest, destPort, currentPid, snapshot.TableError);
                if (match.Pid > 0 || !string.IsNullOrEmpty(snapshot.TableError))
                {
                    return match;
                }
            }

            return new PidLookupResult(0, $"DestEndpointNotFoundInIpv4OrIpv6Table({normalizedDest}:{destPort})");
        }

        private static TcpTableSnapshot GetOrRefreshSnapshotForSyncLookup()
        {
            lock (_cacheLock)
            {
                if ((DateTime.UtcNow - _lastCacheUpdate).TotalMilliseconds < CacheDurationMs)
                {
                    return _snapshotCache;
                }
            }

            TcpTableSnapshot fresh = BuildTcpTableSnapshot();
            lock (_cacheLock)
            {
                _snapshotCache = fresh;
                _lastCacheUpdate = DateTime.UtcNow;
            }
            return fresh;
        }

        private static PidLookupResult SelectPidByDestFromRows(
            IReadOnlyList<TcpSocketRow> rows,
            IPAddress normalizedDest,
            int destPort,
            int currentPid,
            string? tableError)
        {
            int bestPid = 0;
            int bestScore = -1;
            bool sawZeroPid = false;

            for (int i = 0; i < rows.Count; i++)
            {
                TcpSocketRow row = rows[i];
                if (row.RemotePort != destPort) continue;
                if (!NormalizeIp(row.RemoteAddress).Equals(normalizedDest)) continue;
                if (row.State == MibTcpStateListen || row.State == MibTcpStateTimeWait || row.State == MibTcpStateDeleteTcb) continue;

                if (row.OwningPid <= 0)
                {
                    sawZeroPid = true;
                    continue;
                }

                int score = (row.OwningPid != currentPid ? 4 : 0)
                    + (IsActiveTcpState(row.State) ? 2 : 1);
                if (score > bestScore)
                {
                    bestScore = score;
                    bestPid = row.OwningPid;
                }
            }

            if (bestPid > 0)
            {
                return new PidLookupResult(bestPid, null);
            }

            string reason = sawZeroPid
                ? $"DestEndpointHasZeroPid({normalizedDest}:{destPort})"
                : $"DestEndpointNotFoundInIpv4OrIpv6Table({normalizedDest}:{destPort})";
            if (!string.IsNullOrEmpty(tableError))
            {
                reason = $"{reason};{tableError}";
            }
            return new PidLookupResult(0, reason);
        }

        internal static IReadOnlyList<TcpSocketRow> ReadAllTcpSocketRows() =>
            BuildTcpTableSnapshot().Rows;

        internal static PidLookupResult SelectPidFromTcpRows(
            IReadOnlyList<TcpSocketRow> rows,
            int clientPort,
            IPAddress? clientAddress = null,
            int proxyPort = 0)
        {
            if (clientPort <= 0)
            {
                return new PidLookupResult(0, "InvalidClientPort");
            }

            IPAddress? normalizedClientAddr = clientAddress != null ? NormalizeIp(clientAddress) : null;
            int bestPid = 0;
            int bestScore = -1;
            bool sawMatchingTimeWait = false;
            bool sawMatchingZeroPid = false;
            uint lastZeroState = 0;

            for (int i = 0; i < rows.Count; i++)
            {
                TcpSocketRow row = rows[i];
                if (row.LocalPort != clientPort) continue;
                if (row.State == MibTcpStateListen || row.State == MibTcpStateDeleteTcb) continue;

                bool addressMatches = normalizedClientAddr == null || NormalizeIp(row.LocalAddress).Equals(normalizedClientAddr);
                bool proxyPortMatches = proxyPort <= 0 || row.RemotePort == proxyPort;

                if (row.State == MibTcpStateTimeWait)
                {
                    if (addressMatches && proxyPortMatches)
                    {
                        sawMatchingTimeWait = true;
                    }
                    continue;
                }

                if (row.OwningPid <= 0)
                {
                    if (addressMatches && proxyPortMatches)
                    {
                        sawMatchingZeroPid = true;
                        lastZeroState = row.State;
                    }
                    continue;
                }

                int score = (addressMatches && normalizedClientAddr != null ? 8 : 0)
                    + (proxyPortMatches && proxyPort > 0 ? 4 : 0)
                    + (IsActiveTcpState(row.State) ? 2 : 1);

                if (score > bestScore)
                {
                    bestScore = score;
                    bestPid = row.OwningPid;
                }
            }

            if (bestPid > 0)
            {
                return new PidLookupResult(bestPid, null);
            }

            if (sawMatchingTimeWait)
            {
                return new PidLookupResult(0, $"TcpTableEntryInTimeWaitWithZeroPid(port={clientPort})");
            }

            if (sawMatchingZeroPid)
            {
                return new PidLookupResult(0, $"TcpTableEntryHasZeroPid(port={clientPort},state={lastZeroState})");
            }

            string addrLabel = normalizedClientAddr?.ToString() ?? "*";
            return new PidLookupResult(0, $"TcpPortNotFoundInIpv4OrIpv6Table(addr={addrLabel},port={clientPort})");
        }

        private static bool IsActiveTcpState(uint state) =>
            state == MibTcpStateEstablished || state == MibTcpStateSynSent || state == MibTcpStateSynRcvd;

        private static IPAddress NormalizeIp(IPAddress addr) =>
            addr.IsIPv4MappedToIPv6 ? addr.MapToIPv4() : addr;

        private static int DecodeNetworkPort(uint rawPort) =>
            ((int)(rawPort & 0xFF) << 8) | ((int)(rawPort >> 8) & 0xFF);

        private static TcpTableSnapshot BuildTcpTableSnapshot()
        {
            var rows = new List<TcpSocketRow>(128);
            var errors = new List<string>(2);

            ReadTcpTableForFamily(AfInet, rows, errors);
            ReadTcpTableForFamily(AfInet6, rows, errors);

            string? combinedError = errors.Count > 0 ? string.Join(";", errors) : null;
            return new TcpTableSnapshot(rows, combinedError);
        }

        private static void ReadTcpTableForFamily(int addressFamily, List<TcpSocketRow> rows, List<string> errors)
        {
            int bufferSize = 0;
            uint firstRet = GetExtendedTcpTable(IntPtr.Zero, ref bufferSize, false, addressFamily, TcpTableOwnerPidAll, 0);
            if (firstRet != 0 && firstRet != ErrorInsufficientBuffer)
            {
                errors.Add($"GetExtendedTcpTableSizeFailed(af={addressFamily},err={firstRet})");
                return;
            }

            if (bufferSize <= 0)
            {
                return;
            }

            // Grow slightly to reduce ERROR_INSUFFICIENT_BUFFER retries on busy systems.
            bufferSize = Math.Max(bufferSize * 2, bufferSize + 4096);
            for (int attempt = 0; attempt < 4; attempt++)
            {
                IntPtr tcpTablePtr = Marshal.AllocHGlobal(bufferSize);
                try
                {
                    uint ret = GetExtendedTcpTable(tcpTablePtr, ref bufferSize, false, addressFamily, TcpTableOwnerPidAll, 0);
                    if (ret == ErrorInsufficientBuffer)
                    {
                        bufferSize = Math.Max(bufferSize * 2, bufferSize + 4096);
                        continue;
                    }

                    if (ret != 0)
                    {
                        errors.Add($"GetExtendedTcpTableFailed(af={addressFamily},err={ret})");
                        return;
                    }

                    ParseTcpTableBuffer(addressFamily, tcpTablePtr, rows);
                    return;
                }
                finally
                {
                    Marshal.FreeHGlobal(tcpTablePtr);
                }
            }

            errors.Add($"GetExtendedTcpTableInsufficientBuffer(af={addressFamily})");
        }

        internal static void ParseTcpTableBuffer(int addressFamily, IntPtr tcpTablePtr, List<TcpSocketRow> rows)
        {
            int rowCount = Marshal.ReadInt32(tcpTablePtr);
            IntPtr rowPtr = IntPtr.Add(tcpTablePtr, sizeof(int));

            if (addressFamily == AfInet)
            {
                int rowSize = Marshal.SizeOf<MibTcpRowOwnerPid>();
                for (int i = 0; i < rowCount; i++)
                {
                    var row = Marshal.PtrToStructure<MibTcpRowOwnerPid>(rowPtr);
                    rowPtr = IntPtr.Add(rowPtr, rowSize);
                    rows.Add(new TcpSocketRow(
                        AfInet,
                        new IPAddress(row.dwLocalAddr),
                        DecodeNetworkPort(row.dwLocalPort),
                        new IPAddress(row.dwRemoteAddr),
                        DecodeNetworkPort(row.dwRemotePort),
                        row.dwState,
                        unchecked((int)row.dwOwningPid)));
                }
            }
            else
            {
                int rowSize = Marshal.SizeOf<MibTcp6RowOwnerPid>();
                for (int i = 0; i < rowCount; i++)
                {
                    var row = Marshal.PtrToStructure<MibTcp6RowOwnerPid>(rowPtr);
                    rowPtr = IntPtr.Add(rowPtr, rowSize);
                    IPAddress localIp = row.ucLocalAddr is { Length: 16 }
                        ? new IPAddress(row.ucLocalAddr, row.dwLocalScopeId)
                        : IPAddress.IPv6None;
                    IPAddress remoteIp = row.ucRemoteAddr is { Length: 16 }
                        ? new IPAddress(row.ucRemoteAddr, row.dwRemoteScopeId)
                        : IPAddress.IPv6None;

                    rows.Add(new TcpSocketRow(
                        AfInet6,
                        localIp,
                        DecodeNetworkPort(row.dwLocalPort),
                        remoteIp,
                        DecodeNetworkPort(row.dwRemotePort),
                        row.dwState,
                        unchecked((int)row.dwOwningPid)));
                }
            }
        }

        public const string DefaultProxyOverride =
            "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;[::1];*.local;<local>";

        public static void SetSystemProxy(bool enable, string host, int port)
        {
            lock (ProxyStateLock)
            {
                try
                {
                    using var key = Registry.CurrentUser.CreateSubKey(InternetSettingsKey, true);
                    if (key == null) return;
                    if (enable)
                    {
                        CaptureProxyStateIfNeeded(key);
                        _managedProxyServer = $"{host}:{port}";
                        key.SetValue("ProxyEnable", 1);
                        key.SetValue("ProxyServer", _managedProxyServer);
                        key.SetValue("ProxyOverride", DefaultProxyOverride);
                    }
                    else
                    {
                        RestoreCapturedProxyState(key);
                    }
                    RefreshSettings();
                }
                catch (Exception ex)
                {
                    AppLoggerService.Instance.Debug("SystemProxy", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"SetSystemProxy({enable}) failed: {ex.Message}"));
                }
            }
        }

        public static void EnforceSystemProxy(string host, int port)
        {
            lock (ProxyStateLock)
            {
                try
                {
                    using var key = Registry.CurrentUser.CreateSubKey(InternetSettingsKey, true);
                    if (key == null) return;
                    int? enabled = key.GetValue("ProxyEnable") as int?;
                    string currentServer = key.GetValue("ProxyServer") as string ?? string.Empty;
                    string currentOverride = key.GetValue("ProxyOverride") as string ?? string.Empty;
                    if (enabled == null
                        || enabled == 0
                        || !string.Equals(currentServer, $"{host}:{port}", StringComparison.OrdinalIgnoreCase)
                        || !string.Equals(currentOverride, DefaultProxyOverride, StringComparison.OrdinalIgnoreCase))
                    {
                        CaptureProxyStateIfNeeded(key);
                        _managedProxyServer = $"{host}:{port}";
                        key.SetValue("ProxyEnable", 1);
                        key.SetValue("ProxyServer", _managedProxyServer);
                        key.SetValue("ProxyOverride", DefaultProxyOverride);
                        RefreshSettings();
                    }
                }
                catch (Exception ex)
                {
                    AppLoggerService.Instance.Debug("SystemProxy", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"EnforceSystemProxy failed: {ex.Message}"));
                }
            }
        }

        public static void RestoreSystemProxy()
        {
            SetSystemProxy(false, "", 0);
        }

        private static void CaptureProxyStateIfNeeded(RegistryKey internetSettings)
        {
            using var state = Registry.CurrentUser.CreateSubKey(StateKey, true);
            if (Convert.ToInt32(state?.GetValue("ProxyOwned", 0)) == 1) return;

            SaveRegistryValue(state!, internetSettings, "ProxyEnable");
            SaveRegistryValue(state!, internetSettings, "ProxyServer");
            SaveRegistryValue(state!, internetSettings, "ProxyOverride");
            state!.SetValue("ProxyOwned", 1, RegistryValueKind.DWord);
        }

        private static void SaveRegistryValue(RegistryKey state, RegistryKey source, string name)
        {
            object? value = source.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            state.SetValue(name + "Exists", value == null ? 0 : 1, RegistryValueKind.DWord);
            if (value != null) state.SetValue(name + "Value", value, source.GetValueKind(name));
        }

        private static void RestoreCapturedProxyState(RegistryKey internetSettings)
        {
            using var state = Registry.CurrentUser.CreateSubKey(StateKey, true);
            if (Convert.ToInt32(state?.GetValue("ProxyOwned", 0)) == 1)
            {
                RestoreRegistryValue(state!, internetSettings, "ProxyEnable");
                RestoreRegistryValue(state!, internetSettings, "ProxyServer");
                RestoreRegistryValue(state!, internetSettings, "ProxyOverride");
                foreach (var name in state!.GetValueNames()) state.DeleteValue(name, false);
                return;
            }

            // Recover installations that predate ownership tracking without touching
            // a proxy configured by another application or by the user.
            string currentServer = internetSettings.GetValue("ProxyServer") as string ?? string.Empty;
            if (string.Equals(currentServer, _managedProxyServer, StringComparison.OrdinalIgnoreCase)
                || string.Equals(currentServer, "127.0.0.1:8000", StringComparison.OrdinalIgnoreCase))
            {
                internetSettings.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                internetSettings.DeleteValue("ProxyServer", false);
                internetSettings.DeleteValue("ProxyOverride", false);
            }
        }

        private static void RestoreRegistryValue(RegistryKey state, RegistryKey destination, string name)
        {
            if (Convert.ToInt32(state.GetValue(name + "Exists", 0)) == 0)
            {
                destination.DeleteValue(name, false);
                return;
            }

            object? value = state.GetValue(name + "Value", null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (value != null) destination.SetValue(name, value, state.GetValueKind(name + "Value"));
        }

        private static void RefreshSettings()
        {
            InternetSetOption(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
            InternetSetOption(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);
        }

        public static void EnableSafetyNet()
        {
            try
            {
                var interfaceIndexes = GetActiveEthernetInterfaceIndexes().ToArray();
                string resetDnsPart = interfaceIndexes.Length > 0
                    ? $"; foreach ($idx in @({string.Join(", ", interfaceIndexes)})) {{ Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses -ErrorAction SilentlyContinue | Out-Null }}"
                    : string.Empty;

                // Use numeric InterfaceIndex only (never interpolate adapter names into a shell command).
                string psScript =
                    "Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings' -Name ProxyEnable -Type DWord -Value 0 -ErrorAction SilentlyContinue"
                    + resetDnsPart;

                string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(psScript));
                string runOnceCmd = $"powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand {encoded}";

                using (var key = Registry.CurrentUser.OpenSubKey(RunOnceKey, true))
                {
                    key?.SetValue(AppName, runOnceCmd);
                }
            }
            catch
            {
            }
        }

        public static void DisableSafetyNet()
        {
            try
            {
                using (var key = Registry.CurrentUser.OpenSubKey(RunOnceKey, true))
                {
                    if (key?.GetValue(AppName) != null)
                    {
                        key.DeleteValue(AppName, false);
                    }
                }
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Debug("SystemProxy", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"DisableSafetyNet failed: {ex.Message}"));
            }
        }

        public static void SetSystemDns(bool useLocalProxy)
        {
            if (!IsAdministrator()) return;

            if (useLocalProxy)
            {
                lock (ManagedDnsLock)
                {
                    if (_localDnsApplied) return;
                }
                SetSystemDnsServers(new[] { "127.0.0.1" }, markManaged: false);
                lock (ManagedDnsLock) _localDnsApplied = true;
            }
            else
            {
                RestoreSystemDns();
            }
        }

        public static void SetSystemDns(AppConfig config)
        {
            // The local DNS service performs DoH itself so domain rules continue to
            // work. Windows only needs to point at the loopback listener when ProxyControl manages DNS.
            SetSystemDns(config.EnableDnsProtection && AppConfig.NormalizeDnsManager(config.DnsManager) == ProxyControl.Domain.DnsManagementMode.ProxyControl);
        }

        public static void FlushSystemDnsCache()
        {
            RunPowerShell("Clear-DnsClientCache -ErrorAction SilentlyContinue");
        }

        private static readonly Dictionary<string, string[]> SavedOriginalDnsByInterface = new(StringComparer.OrdinalIgnoreCase);

        private static void CaptureOriginalDnsSnapshotIfNeeded()
        {
            foreach (var iface in GetActiveEthernetInterfaces())
            {
                try
                {
                    lock (ManagedDnsLock)
                    {
                        if (SavedOriginalDnsByInterface.ContainsKey(iface)) continue;
                    }

                    var networkInterface = NetworkInterface.GetAllNetworkInterfaces()
                        .FirstOrDefault(n => n.Name == iface);
                    if (networkInterface == null) continue;

                    var ipv4Dns = networkInterface.GetIPProperties().DnsAddresses
                        .Where(a => a.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                        .ToList();

                    // Do not snapshot if DNS is already pointing at ProxyControl's loopback listener.
                    if (ipv4Dns.Any(IsProxyControlDnsAddress)) continue;

                    // Check via PowerShell whether the interface uses static DNS or DHCP.
                    string escaped = EscapePowerShellSingleQuoted(iface);
                    string output = RunPowerShellWithOutput(
                        "$a = Get-DnsClientServerAddress -InterfaceAlias '" + escaped + "' -AddressFamily IPv4 -ErrorAction SilentlyContinue; " +
                        "if ($a -and $a.ServerAddresses -and $a.ServerAddresses.Count -gt 0) { $a.ServerAddresses -join ',' }");
                    string[] saved = !string.IsNullOrWhiteSpace(output)
                        ? output.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                            .Where(s => IPAddress.TryParse(s, out var ip) && !IsProxyControlDnsAddress(ip))
                            .ToArray()
                        : Array.Empty<string>();

                    lock (ManagedDnsLock)
                    {
                        if (!SavedOriginalDnsByInterface.ContainsKey(iface))
                        {
                            SavedOriginalDnsByInterface[iface] = saved;
                        }
                    }
                }
                catch
                {
                }
            }
        }

        private static void RestoreDnsForInterface(string iface)
        {
            string[]? originalServers;
            lock (ManagedDnsLock)
            {
                SavedOriginalDnsByInterface.TryGetValue(iface, out originalServers);
                SavedOriginalDnsByInterface.Remove(iface);
            }

            if (originalServers != null && originalServers.Length > 0)
            {
                string escaped = EscapePowerShellSingleQuoted(iface);
                string dnsArray = ToPowerShellStringArray(originalServers);
                RunPowerShell($"Set-DnsClientServerAddress -InterfaceAlias '{escaped}' -ServerAddresses @({dnsArray}) -ErrorAction SilentlyContinue | Out-Null");
            }
            else
            {
                RunNetsh("interface", "ip", "set", "dns", $"name={iface}", "source=dhcp");
            }
        }

        private static void SetSystemDnsServers(IReadOnlyList<string> dnsServers, bool markManaged)
        {
            if (dnsServers.Count == 0) return;
            CaptureOriginalDnsSnapshotIfNeeded();

            var interfaceIndexes = GetActiveEthernetInterfaceIndexes().ToArray();
            if (interfaceIndexes.Length == 0) return;

            var indexArray = string.Join(", ", interfaceIndexes);
            var dnsArray = ToPowerShellStringArray(dnsServers);
            RunPowerShell(
                "$indexes = @(" + indexArray + "); " +
                "$servers = @(" + dnsArray + "); " +
                "foreach ($index in $indexes) { " +
                "Set-DnsClientServerAddress -InterfaceIndex $index -ServerAddresses $servers -ErrorAction SilentlyContinue | Out-Null " +
                "}");

            if (markManaged)
            {
                lock (ManagedDnsLock)
                {
                    foreach (var dnsServer in dnsServers)
                    {
                        ManagedDnsServers.Add(dnsServer);
                    }
                }
            }
        }

        private static void ConfigureWindowsDohServer(string serverAddress, string dohTemplate, bool enableDoh, bool isAutoDetected, bool shouldApplyTemplate)
        {
            var address = EscapePowerShellSingleQuoted(serverAddress);
            var template = EscapePowerShellSingleQuoted(dohTemplate ?? string.Empty);

            if (!enableDoh)
            {
                RunPowerShell(
                    "$existing = Get-DnsClientDohServerAddress -ServerAddress '" + address + "' -ErrorAction SilentlyContinue; " +
                    "if ($existing) { Set-DnsClientDohServerAddress -ServerAddress '" + address + "' -AutoUpgrade $false -ErrorAction SilentlyContinue | Out-Null }");
                return;
            }

            if (isAutoDetected && !shouldApplyTemplate)
            {
                RunPowerShell(
                    "$existing = Get-DnsClientDohServerAddress -ServerAddress '" + address + "' -ErrorAction SilentlyContinue; " +
                    "if ($existing) { Set-DnsClientDohServerAddress -ServerAddress '" + address + "' -AllowFallbackToUdp $false -AutoUpgrade $true -ErrorAction SilentlyContinue | Out-Null }");
                return;
            }

            if (shouldApplyTemplate)
            {
                RunPowerShell(
                    "$existing = Get-DnsClientDohServerAddress -ServerAddress '" + address + "' -ErrorAction SilentlyContinue; " +
                    "if ($existing) { Remove-DnsClientDohServerAddress -ServerAddress '" + address + "' -Confirm:$false -ErrorAction SilentlyContinue | Out-Null }; " +
                    "Add-DnsClientDohServerAddress -ServerAddress '" + address + "' -DohTemplate '" + template + "' -AllowFallbackToUdp $false -AutoUpgrade $true -ErrorAction SilentlyContinue | Out-Null");
                return;
            }

            var templateAssignment = string.IsNullOrWhiteSpace(template)
                ? string.Empty
                : " -DohTemplate '" + template + "'";

            RunPowerShell(
                "$existing = Get-DnsClientDohServerAddress -ServerAddress '" + address + "' -ErrorAction SilentlyContinue; " +
                "if ($existing) { Set-DnsClientDohServerAddress -ServerAddress '" + address + "'" + templateAssignment + " -AllowFallbackToUdp $false -AutoUpgrade $true -ErrorAction SilentlyContinue | Out-Null } " +
                "else { Add-DnsClientDohServerAddress -ServerAddress '" + address + "' -DohTemplate '" + template + "' -AllowFallbackToUdp $false -AutoUpgrade $true -ErrorAction SilentlyContinue | Out-Null }");
        }

        public static bool ValidateWindowsDohSettings(AppConfig config, out string message)
        {
            message = string.Empty;
            if (!config.EnableDoh) return true;

            if (!DnsOverHttpsClient.TryGetEndpoint(config, out _, out message)) return false;
            if (config.EnableDohFallback && !DnsOverHttpsClient.TryGetFallbackEndpoint(config, out _, out message)) return false;
            return true;
        }

        private static bool AreDnsServersApplied(IReadOnlyList<string> expectedServers)
        {
            var expected = expectedServers
                .Select(x => IPAddress.TryParse(x, out var ip) ? ip.ToString() : x)
                .ToArray();

            foreach (var iface in GetActiveEthernetInterfaces())
            {
                try
                {
                    var networkInterface = NetworkInterface.GetAllNetworkInterfaces()
                        .FirstOrDefault(n => n.Name == iface);
                    if (networkInterface == null) continue;

                    var current = networkInterface.GetIPProperties().DnsAddresses
                        .Where(x => x.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                        .Select(x => x.ToString())
                        .ToArray();

                    if (expected.All(x => current.Contains(x, StringComparer.OrdinalIgnoreCase)))
                    {
                        return true;
                    }
                }
                catch (Exception ex)
                {
                    AppLoggerService.Instance.Debug("SystemProxy", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"DNS verify skipped on '{iface}': {ex.Message}"));
                }
            }

            return false;
        }

        private static bool TryReadWindowsDohState(string serverAddress, out string dohTemplate, out bool autoUpgrade, out bool allowFallback)
        {
            dohTemplate = string.Empty;
            autoUpgrade = false;
            allowFallback = true;

            try
            {
                var address = EscapePowerShellSingleQuoted(serverAddress);
                var output = RunPowerShellWithOutput(
                    "$item = Get-DnsClientDohServerAddress -ServerAddress '" + address + "' -ErrorAction SilentlyContinue | Select-Object -First 1; " +
                    "if ($item) { \"$($item.DohTemplate)`t$($item.AutoUpgrade)`t$($item.AllowFallbackToUdp)\" }");

                if (string.IsNullOrWhiteSpace(output))
                {
                    return false;
                }

                var parts = output.Trim().Split('\t');
                if (parts.Length < 3)
                {
                    return false;
                }

                dohTemplate = parts[0].Trim();
                autoUpgrade = bool.TryParse(parts[1].Trim(), out var parsedAuto) && parsedAuto;
                allowFallback = bool.TryParse(parts[2].Trim(), out var parsedFallback) && parsedFallback;
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static string NormalizeDohTemplate(string value)
        {
            return (value ?? string.Empty).Trim().TrimEnd('/');
        }

        public static void RestoreSystemDnsIfManagedByProxyControl()
        {
            if (!IsAdministrator()) return;

            foreach (var iface in GetActiveEthernetInterfaces())
            {
                try
                {
                    var networkInterface = NetworkInterface.GetAllNetworkInterfaces()
                        .FirstOrDefault(n => n.Name == iface);
                    if (networkInterface == null) continue;

                    var dnsAddresses = networkInterface.GetIPProperties().DnsAddresses;

                    if (dnsAddresses?.Any(IsProxyControlDnsAddress) == true)
                    {
                        RestoreDnsForInterface(iface);
                    }
                }
                catch (Exception ex)
                {
                    AppLoggerService.Instance.Debug("SystemProxy", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"RestoreSystemDnsIfManaged skipped on '{iface}': {ex.Message}"));
                }
            }
            lock (ManagedDnsLock) _localDnsApplied = false;
        }

        public static void RestoreSystemDns()
        {
            if (!IsAdministrator()) return;

            foreach (var iface in GetActiveEthernetInterfaces())
            {
                try
                {
                    RestoreDnsForInterface(iface);
                }
                catch (Exception ex)
                {
                    AppLoggerService.Instance.Debug("SystemProxy", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"RestoreSystemDns skipped on '{iface}': {ex.Message}"));
                }
            }
            lock (ManagedDnsLock) _localDnsApplied = false;
        }

        private static bool IsProxyControlDnsAddress(IPAddress address)
        {
            if (IPAddress.IsLoopback(address))
            {
                return true;
            }

            lock (ManagedDnsLock)
            {
                return ManagedDnsServers.Contains(address.ToString());
            }
        }

        private static void RunNetsh(params string[] arguments)
        {
            try
            {
                var psi = new ProcessStartInfo("netsh")
                {
                    WindowStyle = ProcessWindowStyle.Hidden,
                    CreateNoWindow = true,
                    UseShellExecute = false
                };
                foreach (var arg in arguments)
                {
                    psi.ArgumentList.Add(arg);
                }
                using var process = Process.Start(psi);
                process?.WaitForExit(5000);
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Debug("SystemProxy", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"netsh failed: {ex.Message}"));
            }
        }

        private static void RunPowerShell(string command)
        {
            try
            {
                var psi = new ProcessStartInfo("powershell.exe")
                {
                    WindowStyle = ProcessWindowStyle.Hidden,
                    CreateNoWindow = true,
                    UseShellExecute = false
                };
                psi.ArgumentList.Add("-NoProfile");
                psi.ArgumentList.Add("-ExecutionPolicy");
                psi.ArgumentList.Add("Bypass");
                psi.ArgumentList.Add("-Command");
                psi.ArgumentList.Add(command);
                using var process = Process.Start(psi);
                process?.WaitForExit(5000);
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Debug("SystemProxy", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"powershell invocation failed: {ex.Message}"));
            }
        }

        private static string RunPowerShellWithOutput(string command)
        {
            try
            {
                var psi = new ProcessStartInfo("powershell.exe")
                {
                    WindowStyle = ProcessWindowStyle.Hidden,
                    CreateNoWindow = true,
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                psi.ArgumentList.Add("-NoProfile");
                psi.ArgumentList.Add("-ExecutionPolicy");
                psi.ArgumentList.Add("Bypass");
                psi.ArgumentList.Add("-Command");
                psi.ArgumentList.Add(command);

                using var process = Process.Start(psi);
                if (process == null)
                {
                    return string.Empty;
                }

                if (!process.WaitForExit(5000))
                {
                    try { process.Kill(); }
                    catch (Exception killEx) { AppLoggerService.Instance.Debug("SystemProxy", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"powershell kill skipped: {killEx.Message}")); }
                    return string.Empty;
                }

                return process.StandardOutput.ReadToEnd();
            }
            catch
            {
                return string.Empty;
            }
        }

        private static string EscapePowerShellSingleQuoted(string value)
        {
            return value.Replace("'", "''");
        }

        private static string ToPowerShellStringArray(IEnumerable<string> values)
        {
            return string.Join(", ", values.Select(x => "'" + EscapePowerShellSingleQuoted(x) + "'"));
        }

        public static bool IsAdministrator()
        {
            try
            {
                using (var identity = WindowsIdentity.GetCurrent())
                {
                    var principal = new WindowsPrincipal(identity);
                    return principal.IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch
            {
                return false;
            }
        }

        public static void RestartAsAdmin() => TryRestartAsAdmin();

        public static bool TryRestartAsAdmin()
        {
            try
            {
                string? exePath = Environment.ProcessPath ?? Process.GetCurrentProcess().MainModule?.FileName;
                if (string.IsNullOrWhiteSpace(exePath))
                {
                    return false;
                }

                var processInfo = new ProcessStartInfo(exePath)
                {
                    UseShellExecute = true,
                    Verb = "runas"
                };
                return Process.Start(processInfo) != null;
            }
            catch
            {
                return false;
            }
        }
    }
}
