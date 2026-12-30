using ProxyControl.Contracts;
using ProxyControl.Models;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace ProxyControl.Services
{
    public class DnsProxyService : IDisposable
    {
        public const int MaxConcurrentQueries = 128;
        private readonly SemaphoreSlim _queryConcurrencyGate = new SemaphoreSlim(MaxConcurrentQueries, MaxConcurrentQueries);
        private int _disposed;
        private long _droppedQueriesOverLimit;
        public long DroppedQueriesOverLimit => Interlocked.Read(ref _droppedQueriesOverLimit);
        private enum DnsResponseCode
        {
            NoError = 0,
            ServFail = 2,
            NxDomain = 3
        }

        private int _localDnsPort = 53;
        private int RemoteDnsPort = 53;
        private string _remoteDnsHost = "8.8.8.8";
        private string _fallbackDnsHost = "1.1.1.1";
        private AppConfig _config = new AppConfig();
        private string _lastAppliedDnsConfigSignature = string.Empty;
        private INetworkCoordinator? _coordinator;

        public int LocalDnsPort
        {
            get => _localDnsPort;
            set => _localDnsPort = value is >= 0 and <= 65535 ? value : 53;
        }

        public int UpstreamDnsPort
        {
            get => RemoteDnsPort;
            set => RemoteDnsPort = value is >= 1 and <= 65535 ? value : 53;
        }

        public int ListeningPort
        {
            get
            {
                var listener = Volatile.Read(ref _udpListener);
                if (listener == null) return _localDnsPort;
                try
                {
                    return (listener.Client?.LocalEndPoint as IPEndPoint)?.Port ?? _localDnsPort;
                }
                catch (ObjectDisposedException)
                {
                    return _localDnsPort;
                }
            }
        }
        public bool EnableSystemDnsConfiguration { get; set; } = true;

        public void AttachCoordinator(INetworkCoordinator? coordinator)
        {
            if (_coordinator != null)
            {
                _coordinator.PolicyChanged -= OnCoordinatorPolicyChanged;
            }

            _coordinator = coordinator;
            if (_coordinator != null)
            {
                _coordinator.PolicyChanged += OnCoordinatorPolicyChanged;
            }
        }

        private void OnCoordinatorPolicyChanged()
        {
            ClearConnectionPool();
        }

        private readonly object _lifecycleLock = new object();
        private UdpClient? _udpListener;
        private volatile bool _isRunning;
        public bool IsRunning => _isRunning;
        private ShutdownTokenScope? _ctsScope;

        private sealed class ShutdownTokenScope
        {
            private readonly CancellationTokenSource _cts = new CancellationTokenSource();
            private int _refCount = 1;
            private int _canceled;

            public CancellationToken Token => _cts.Token;

            public Lease? TryAcquireLease()
            {
                while (true)
                {
                    if (Volatile.Read(ref _canceled) != 0)
                    {
                        return null;
                    }

                    int current = Volatile.Read(ref _refCount);
                    if (current <= 0)
                    {
                        return null;
                    }

                    if (Interlocked.CompareExchange(ref _refCount, current + 1, current) == current)
                    {
                        return new Lease(this);
                    }
                }
            }

            public void CancelAndRelease()
            {
                if (Interlocked.Exchange(ref _canceled, 1) == 0)
                {
                    try
                    {
                        _cts.Cancel();
                    }
                    catch (ObjectDisposedException)
                    {
                        // Already disposed
                    }
                    catch (Exception ex)
                    {
                        AppLoggerService.Instance.Debug("DNS", $"DNS CTS cancel failed: {ex.Message}");
                    }

                    Release();
                }
            }

            private void Release()
            {
                if (Interlocked.Decrement(ref _refCount) == 0)
                {
                    try
                    {
                        _cts.Dispose();
                    }
                    catch (Exception ex)
                    {
                        AppLoggerService.Instance.Debug("DNS", $"DNS CTS dispose failed: {ex.Message}");
                    }
                }
            }

            public sealed class Lease : IDisposable
            {
                private ShutdownTokenScope? _scope;

                public Lease(ShutdownTokenScope scope)
                {
                    _scope = scope;
                }

                public CancellationToken Token => _scope?.Token ?? new CancellationToken(canceled: true);

                public void Dispose()
                {
                    Interlocked.Exchange(ref _scope, null)?.Release();
                }
            }
        }

        private ShutdownTokenScope.Lease? TryAcquireShutdownLease(out CancellationToken shutdownToken)
        {
            var scope = Volatile.Read(ref _ctsScope);
            var lease = scope?.TryAcquireLease();
            if (lease != null)
            {
                shutdownToken = lease.Token;
                return lease;
            }

            shutdownToken = new CancellationToken(canceled: true);
            return null;
        }

        private List<ProxyItem> _localProxies = new List<ProxyItem>();
        private List<TrafficRule> _localBlackList = new List<TrafficRule>();
        private List<TrafficRule> _localWhiteList = new List<TrafficRule>();

        // High-performance compiled rule indices
        private FastRuleIndex _fastBlackIndex = FastRuleIndex.Empty;
        private FastRuleIndex _fastWhiteIndex = FastRuleIndex.Empty;
        private string? _blackListProxyId;
        private RuleMode _currentMode;
        private bool _isWebRtcBlockingEnabled = true;
        private readonly TrafficMonitorService _trafficMonitor;
        public event Action<ConnectionLog>? OnConnectionLog;

        private readonly ConcurrentDictionary<string, ConcurrentBag<PooledTcpClient>> _connectionPool
            = new ConcurrentDictionary<string, ConcurrentBag<PooledTcpClient>>();

        private sealed class DnsCacheEntry
        {
            public byte[] ResponseData { get; }
            public DateTime ExpiresUtc { get; }

            public DnsCacheEntry(byte[] responseData, DateTime expiresUtc)
            {
                ResponseData = responseData;
                ExpiresUtc = expiresUtc;
            }
        }

        private readonly ConcurrentDictionary<string, DnsCacheEntry> _dnsCache
            = new ConcurrentDictionary<string, DnsCacheEntry>(StringComparer.OrdinalIgnoreCase);

        private sealed class Socks5UdpSession : IDisposable
        {
            private int _disposed;
            private int _refCount = 1; // 1 for pool ownership

            public TcpClient ControlClient { get; }
            public IPEndPoint RelayEp { get; }
            public UdpClient UdpClient { get; }
            public DateTime LastUsed { get; set; }
            public SemaphoreSlim Lock { get; } = new SemaphoreSlim(1, 1);

            public Socks5UdpSession(TcpClient controlClient, IPEndPoint relayEp, UdpClient udpClient)
            {
                ControlClient = controlClient;
                RelayEp = relayEp;
                UdpClient = udpClient;
                LastUsed = DateTime.UtcNow;
            }

            public bool TryAddRef()
            {
                while (true)
                {
                    int current = Volatile.Read(ref _refCount);
                    if (current <= 0 || Volatile.Read(ref _disposed) != 0)
                    {
                        return false;
                    }

                    if (Interlocked.CompareExchange(ref _refCount, current + 1, current) == current)
                    {
                        return true;
                    }
                }
            }

            public void ReleaseRef()
            {
                if (Interlocked.Decrement(ref _refCount) == 0)
                {
                    DisposeResources();
                }
            }

            public bool IsAlive()
            {
                if (Volatile.Read(ref _disposed) != 0) return false;
                try
                {
                    return ControlClient.Connected &&
                           !(ControlClient.Client.Poll(1, SelectMode.SelectRead) && ControlClient.Client.Available == 0);
                }
                catch { return false; }
            }

            public void Dispose()
            {
                if (Interlocked.Exchange(ref _disposed, 1) == 0)
                {
                    // Close underlying sockets immediately to unblock any in-flight I/O,
                    // while deferring SemaphoreSlim disposal until the last active user releases its ref.
                    try { UdpClient?.Close(); }
                    catch (Exception ex) { AppLoggerService.Instance.Debug("DNS", $"Socks5UdpSession UdpClient close: {ex.Message}"); }

                    try { ControlClient?.Close(); }
                    catch (Exception ex) { AppLoggerService.Instance.Debug("DNS", $"Socks5UdpSession ControlClient close: {ex.Message}"); }

                    ReleaseRef();
                }
            }

            private void DisposeResources()
            {
                try { UdpClient?.Dispose(); }
                catch (Exception ex) { AppLoggerService.Instance.Debug("DNS", $"Socks5UdpSession UdpClient dispose: {ex.Message}"); }

                try { ControlClient?.Dispose(); }
                catch (Exception ex) { AppLoggerService.Instance.Debug("DNS", $"Socks5UdpSession ControlClient dispose: {ex.Message}"); }

                try { Lock?.Dispose(); }
                catch (Exception ex) { AppLoggerService.Instance.Debug("DNS", $"Socks5UdpSession Lock dispose: {ex.Message}"); }
            }
        }

        private readonly ConcurrentDictionary<string, Socks5UdpSession> _socks5UdpPool
            = new ConcurrentDictionary<string, Socks5UdpSession>();

        private class PooledTcpClient : IDisposable
        {
            public TcpClient Client { get; }
            public Stream Stream { get; }
            public DateTime LastUsed { get; set; }

            public PooledTcpClient(TcpClient client, Stream stream)
            {
                Client = client;
                Stream = stream;
                LastUsed = DateTime.Now;
            }

            public void Dispose()
            {
                try { Stream?.Dispose(); }
                catch (Exception ex) { AppLoggerService.Instance.Debug("DNS", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"DNS stream dispose skipped: {ex.Message}")); }
                try { Client?.Close(); }
                catch (Exception ex) { AppLoggerService.Instance.Debug("DNS", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"DNS client close skipped: {ex.Message}")); }
            }

            public bool IsConnected()
            {
                try
                {
                    return Client.Connected && !(Client.Client.Poll(1, SelectMode.SelectRead) && Client.Client.Available == 0);
                }
                catch { return false; }
            }
        }

        public DnsProxyService(TrafficMonitorService trafficMonitor)
        {
            _trafficMonitor = trafficMonitor;
        }

        public void UpdateDnsSettings(AppConfig config)
        {
            _config = config;
            _isWebRtcBlockingEnabled = config.IsWebRtcBlockingEnabled;
            _remoteDnsHost = NormalizeDnsHost(config.DnsHost, "8.8.8.8");
            _fallbackDnsHost = NormalizeDnsHost(config.DnsFallbackHost, "1.1.1.1");

            _dnsCache.Clear();

            if (_isRunning && EnableSystemDnsConfiguration)
            {
                ApplySystemDnsIfNeeded(force: false);
            }
        }

        public void UpdateConfig(AppConfig config, List<ProxyItem> proxies)
        {
            _config = config;
            _localProxies = CloneAndFlattenProxies(proxies);

            _localBlackList = config.BlackListRules?.ToList() ?? new List<TrafficRule>();
            _localWhiteList = config.WhiteListRules?.ToList() ?? new List<TrafficRule>();

            _fastBlackIndex = new FastRuleIndex(_localBlackList);
            _fastWhiteIndex = new FastRuleIndex(_localWhiteList);

            _blackListProxyId = !string.IsNullOrWhiteSpace(config.DefaultProxyProfileId)
                ? config.DefaultProxyProfileId
                : config.BlackListSelectedProxyId?.ToString();
            _currentMode = config.CurrentMode;
            _isWebRtcBlockingEnabled = config.IsWebRtcBlockingEnabled;

            // DNS hosts may be IP addresses or domain names.
            _remoteDnsHost = NormalizeDnsHost(config.DnsHost, "8.8.8.8");
            _fallbackDnsHost = NormalizeDnsHost(config.DnsFallbackHost, "1.1.1.1");

            ClearConnectionPool();

            if (_isRunning && EnableSystemDnsConfiguration)
            {
                ApplySystemDnsIfNeeded(force: false);
            }
        }

        private static List<ProxyItem> CloneAndFlattenProxies(IEnumerable<ProxyItem> proxies)
        {
            var result = new List<ProxyItem>();
            foreach (var p in proxies)
            {
                if (p.IsSubscription)
                {
                    foreach (var srv in p.SubscriptionServers)
                    {
                        result.Add(CloneProxyItem(srv));
                    }
                    continue;
                }
                result.Add(CloneProxyItem(p));
            }
            return result;
        }

        private static ProxyItem CloneProxyItem(ProxyItem p) => new()
        {
            Id = p.Id,
            Name = p.Name,
            IpAddress = p.IpAddress,
            Port = p.Port,
            Username = p.Username,
            Password = p.Password,
            IsEnabled = p.IsEnabled,
            CountryCode = p.CountryCode,
            Type = p.Type,
            UseTls = p.UseTls,
            UseSsl = p.UseSsl,
            SubscriptionId = p.SubscriptionId,
            IsPinned = p.IsPinned
        };

        private static bool IsSelectableRuleProxy(ProxyItem p) =>
            !p.IsSubscription && p.IsEnabled && (string.IsNullOrEmpty(p.SubscriptionId) || p.IsPinned);

        private void EvictSocks5UdpSession(string proxyId, Socks5UdpSession session)
        {
            if (_socks5UdpPool.TryRemove(new KeyValuePair<string, Socks5UdpSession>(proxyId, session)))
            {
                session.Dispose();
            }
        }

        private void ClearConnectionPool()
        {
            foreach (var bag in _connectionPool.Values)
            {
                while (bag.TryTake(out var conn))
                {
                    conn.Dispose();
                }
            }
            _connectionPool.Clear();

            foreach (var kvp in _socks5UdpPool)
            {
                EvictSocks5UdpSession(kvp.Key, kvp.Value);
            }

            _dnsCache.Clear();
        }

        public void Start()
        {
            lock (_lifecycleLock)
            {
                if (_isRunning) return;

                try
                {
                    // ИСПРАВЛЕНО: Вернул Loopback (127.0.0.1). 
                    // Any (0.0.0.0) часто блокируется фаерволом Windows для пользовательских приложений.
                    var listener = new UdpClient(new IPEndPoint(IPAddress.Loopback, _localDnsPort));
                    var ctsScope = new ShutdownTokenScope();
                    _udpListener = listener;
                    _ctsScope = ctsScope;
                    _isRunning = true;

                    if (EnableSystemDnsConfiguration)
                    {
                        ApplySystemDnsIfNeeded(force: true);
                    }

                    var listenLease = ctsScope.TryAcquireLease();
                    if (listenLease != null)
                    {
                        _ = Task.Run(() => ListenLoopAsync(listenLease));
                    }

                    var cleanupLease = ctsScope.TryAcquireLease();
                    if (cleanupLease != null)
                    {
                        _ = Task.Run(() => CleanupLoopAsync(cleanupLease));
                    }
                }
                catch (Exception ex)
                {
                    AppLoggerService.Instance.Error("DNS", $"Failed to bind DNS listener on port {_localDnsPort}: {ex.Message}");
                    Stop();
                }
            }
        }

        public void Stop()
        {
            lock (_lifecycleLock)
            {
                _isRunning = false;
                var ctsScope = Interlocked.Exchange(ref _ctsScope, null);
                ctsScope?.CancelAndRelease();

                var listener = Interlocked.Exchange(ref _udpListener, null);
                try { listener?.Close(); }
                catch (Exception ex) { AppLoggerService.Instance.Debug("DNS", $"DNS listener close failed: {ex.Message}"); }

                ClearConnectionPool();
                if (EnableSystemDnsConfiguration)
                {
                    SystemProxyHelper.RestoreSystemDnsIfManagedByProxyControl();
                }
            }
        }

        private async Task CleanupLoopAsync(ShutdownTokenScope.Lease lease)
        {
            CancellationToken token = lease.Token;
            using (lease)
            {
                while (_isRunning && !token.IsCancellationRequested)
                {
                    try
                    {
                        await Task.Delay(TimeSpan.FromSeconds(30), token).ConfigureAwait(false);
                        CleanupStaleConnections();
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                    catch (Exception ex)
                    {
                        AppLoggerService.Instance.Warning("DNS", $"Stale DNS connection cleanup error: {ex.Message}");
                    }
                }
            }
        }

        private void CleanupStaleConnections()
        {
            foreach (var key in _connectionPool.Keys)
            {
                if (_connectionPool.TryGetValue(key, out var bag))
                {
                    var active = new List<PooledTcpClient>();
                    while (bag.TryTake(out var conn))
                    {
                        if ((DateTime.Now - conn.LastUsed).TotalSeconds < 60 && conn.IsConnected())
                        {
                            active.Add(conn);
                        }
                        else
                        {
                            conn.Dispose();
                        }
                    }
                    foreach (var c in active) bag.Add(c);
                }
            }

            foreach (var kvp in _socks5UdpPool)
            {
                if ((DateTime.UtcNow - kvp.Value.LastUsed).TotalSeconds > 60 || !kvp.Value.IsAlive())
                {
                    EvictSocks5UdpSession(kvp.Key, kvp.Value);
                }
            }

            var now = DateTime.UtcNow;
            foreach (var kvp in _dnsCache)
            {
                if (now >= kvp.Value.ExpiresUtc)
                {
                    _dnsCache.TryRemove(kvp.Key, out _);
                }
            }
        }

        private async Task ListenLoopAsync(ShutdownTokenScope.Lease lease)
        {
            CancellationToken token = lease.Token;
            using (lease)
            {
                while (_isRunning && !token.IsCancellationRequested)
                {
                    var listener = Volatile.Read(ref _udpListener);
                    if (listener == null) break;

                    try
                    {
                        var result = await listener.ReceiveAsync(token).ConfigureAwait(false);
                        if (!TryAcquireQuerySlot())
                        {
                            Interlocked.Increment(ref _droppedQueriesOverLimit);
                            AppLoggerService.Instance.Debug("DNS", $"Dropped UDP DNS query from {result.RemoteEndPoint}: concurrency limit ({MaxConcurrentQueries}) reached.");
                            continue;
                        }

                        _ = HandleDnsQueryWithGateAsync(result.Buffer, result.RemoteEndPoint);
                    }
                    catch (OperationCanceledException) when (token.IsCancellationRequested)
                    {
                        break;
                    }
                    catch (ObjectDisposedException) when (!_isRunning || token.IsCancellationRequested)
                    {
                        break;
                    }
                    catch (SocketException) when (!_isRunning || token.IsCancellationRequested)
                    {
                        break;
                    }
                    catch (Exception ex)
                    {
                        if (!_isRunning || token.IsCancellationRequested) break;
                        AppLoggerService.Instance.Warning("DNS", $"DNS listener receive error: {ex.Message}");
                    }
                }
            }
        }

        private async Task<bool> TrySendUdpResponseAsync(byte[] data, IPEndPoint clientEndpoint, CancellationToken cancellationToken)
        {
            if (!_isRunning || cancellationToken.IsCancellationRequested)
            {
                return false;
            }

            var listener = Volatile.Read(ref _udpListener);
            if (listener == null)
            {
                return false;
            }

            try
            {
                await listener.SendAsync(data.AsMemory(), clientEndpoint, cancellationToken).ConfigureAwait(false);
                return true;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return false;
            }
            catch (ObjectDisposedException)
            {
                return false;
            }
            catch (SocketException) when (!_isRunning || cancellationToken.IsCancellationRequested)
            {
                return false;
            }
        }

        private void LogDnsEvent(string host, string result, string detail, string color)
        {
            _trafficMonitor.CreateConnectionItem("DNS System", null, host, result, detail, null, color);
            OnConnectionLog?.Invoke(new ConnectionLog
            {
                Time = DateTime.Now.ToString("HH:mm:ss"),
                ProcessName = "DNS System",
                Host = host,
                Result = result,
                Color = color,
                Type = TrafficType.DNS
            });
        }

        private bool TryAcquireQuerySlot()
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return false;
            }

            try
            {
                return _queryConcurrencyGate.Wait(0);
            }
            catch (ObjectDisposedException)
            {
                return false;
            }
        }

        private void ReleaseQuerySlot()
        {
            try
            {
                _queryConcurrencyGate.Release();
            }
            catch (ObjectDisposedException)
            {
                // Service disposed while query was in flight
            }
            catch (SemaphoreFullException)
            {
                // Defensive guard against double release
            }
        }

        private async Task HandleDnsQueryWithGateAsync(byte[] dnsQuery, IPEndPoint clientEndpoint)
        {
            try
            {
                await HandleDnsQueryAsync(dnsQuery, clientEndpoint).ConfigureAwait(false);
            }
            finally
            {
                ReleaseQuerySlot();
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            Stop();
            try
            {
                _queryConcurrencyGate.Dispose();
            }
            catch (ObjectDisposedException)
            {
            }
        }

        private async Task HandleDnsQueryAsync(byte[] dnsQuery, IPEndPoint clientEndpoint)
        {
            using var shutdownLease = TryAcquireShutdownLease(out CancellationToken shutdownToken);
            if (shutdownToken.IsCancellationRequested)
            {
                return;
            }

            try
            {
                if (!TryParseQuestion(dnsQuery, out string domain, out ushort qtype, out int questionEndOffset))
                {
                    if (IsStrictDefaultDenyMode())
                    {
                        AppLoggerService.Instance.Warning("DNS", $"Blocked malformed/unrecognized DNS packet ({dnsQuery?.Length ?? 0} bytes) in Default Deny mode (fail-closed).");
                        LogDnsEvent("(malformed)", "BLOCKED (Malformed DNS)", "Fail-Closed", "#FF5555");

                        if (dnsQuery is { Length: >= 12 })
                        {
                            byte[] servfail = BuildEmptyDnsResponse(dnsQuery, questionEndOffset: 0, rcode: 2);
                            await TrySendUdpResponseAsync(servfail, clientEndpoint, shutdownToken).ConfigureAwait(false);
                        }
                        return;
                    }

                    await ForwardDnsDirectly(dnsQuery, clientEndpoint, shutdownToken, cacheKey: null).ConfigureAwait(false);
                    return;
                }

                // Coordinator Global Block / Immediate BlockOverlay check -> instant NXDOMAIN (RCODE=3)
                if (_coordinator != null && _coordinator.HasActivePolicy && string.Equals(_coordinator.EvaluateDomainAction(domain), "Block", StringComparison.OrdinalIgnoreCase))
                {
                    byte[] nxdomain = BuildEmptyDnsResponse(dnsQuery, questionEndOffset, rcode: 3);
                    await TrySendUdpResponseAsync(nxdomain, clientEndpoint, shutdownToken).ConfigureAwait(false);
                    LogDnsEvent(domain, "BLOCKED (Policy)", "NXDOMAIN", "#FF5555");
                    return;
                }

                // 1.3 Fast AAAA Drop (IPv4-Only): eliminate 2-3s timeouts when IPv6 is blocked or unavailable
                if (_config.DisableIpv6Dns && qtype == 28)
                {
                    byte[] aaaaDrop = BuildEmptyDnsResponse(dnsQuery, questionEndOffset, rcode: 0);
                    await TrySendUdpResponseAsync(aaaaDrop, clientEndpoint, shutdownToken).ConfigureAwait(false);
                    LogDnsEvent(domain, "IPv6 Drop (AAAA)", "Fast Drop", "#888888");
                    return;
                }

                // WebRTC Protection: Block STUN/TURN server DNS resolution (if enabled)
                if (_isWebRtcBlockingEnabled && IsStunServer(domain))
                {
                    AppLoggerService.Instance.Warning("WebRTC", $"DNS blocked STUN/TURN: {domain}");
                    LogDnsEvent(domain, "BLOCKED (STUN)", "WebRTC Protection", "#FF5555");
                    // Don't respond - let it timeout (blocks WebRTC ICE candidate gathering)
                    return;
                }

                // 1.1 Local TTL DNS Cache
                string cacheKey = $"{qtype}:{domain.TrimEnd('.').ToLowerInvariant()}";
                if (await TryServeFromDnsCacheAsync(cacheKey, dnsQuery, clientEndpoint, domain, shutdownToken).ConfigureAwait(false))
                {
                    return;
                }

                var decision = ResolveDnsAction(domain);

                bool success = false;

                string logResult = "Direct";
                string logColor = "#AAAAAA";

                if (decision.Action == RuleAction.Block)
                {
                    // Block
                    logResult = "BLOCKED";
                    logColor = "#FF5555";
                    int blockRcode = decision.BlockCode == DnsResponseCode.ServFail
                        ? (int)DnsResponseCode.ServFail
                        : (int)DnsResponseCode.NxDomain;
                    byte[] blockedResponse = BuildEmptyDnsResponse(dnsQuery, questionEndOffset, rcode: blockRcode);
                    await TrySendUdpResponseAsync(blockedResponse, clientEndpoint, shutdownToken).ConfigureAwait(false);
                }
                else if (decision.Action == RuleAction.Proxy)
                {
                    if (decision.Proxy != null && decision.Proxy.IsEnabled)
                    {
                        logResult = $"Proxy: {decision.Proxy.Name}";
                        logColor = "#55FF55";
                        success = await TunnelDnsOverProxy(dnsQuery, clientEndpoint, decision.Proxy, cacheKey, shutdownToken).ConfigureAwait(false);
                    }

                    if (!success && !shutdownToken.IsCancellationRequested)
                    {
                        // Fail-closed: NEVER fall back to direct DoH or ForwardDnsDirectly when Proxy fails.
                        logResult = "SERVFAIL (Proxy Failed)";
                        logColor = "#FF5555";
                        byte[] servfail = BuildEmptyDnsResponse(dnsQuery, questionEndOffset, rcode: 2);
                        await TrySendUdpResponseAsync(servfail, clientEndpoint, shutdownToken).ConfigureAwait(false);
                    }
                }

                if (!success && decision.Action == RuleAction.Direct && _config.EnableDoh && !shutdownToken.IsCancellationRequested)
                {
                    success = await ForwardDnsOverHttpsAsync(dnsQuery, clientEndpoint, shutdownToken, cacheKey).ConfigureAwait(false);
                    if (success)
                    {
                        logResult = "DoH";
                        logColor = "#55CCFF";
                    }
                }

                if (shutdownToken.IsCancellationRequested)
                {
                    return;
                }

                // Log to Traffic Monitor
                LogDnsEvent(domain, logResult, "UDP 53", logColor);

                // Only Direct decisions may forward directly when DoH was disabled or failed
                if (!success && decision.Action == RuleAction.Direct && !shutdownToken.IsCancellationRequested)
                {
                    await ForwardDnsDirectly(dnsQuery, clientEndpoint, shutdownToken, cacheKey).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (shutdownToken.IsCancellationRequested)
            {
                // Clean shutdown cancellation
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Warning("DNS", $"DNS query handling error: {ex.Message}");
            }
        }

        private async Task<bool> ForwardDnsOverHttpsAsync(byte[] dnsQuery, IPEndPoint clientEndpoint, CancellationToken token, string? cacheKey)
        {
            if (token.IsCancellationRequested) return false;

            var endpoints = new List<string>(2);
            if (DnsOverHttpsClient.TryGetEndpoint(_config, out var primary, out _)) endpoints.Add(primary);
            if (_config.EnableDohFallback &&
                DnsOverHttpsClient.TryGetFallbackEndpoint(_config, out var fallback, out _) &&
                !endpoints.Contains(fallback, StringComparer.OrdinalIgnoreCase))
            {
                endpoints.Add(fallback);
            }

            foreach (var endpoint in endpoints)
            {
                if (token.IsCancellationRequested) return false;

                try
                {
                    var response = await DnsOverHttpsClient.QueryAsync(dnsQuery, endpoint, token).ConfigureAwait(false);
                    if (response is { Length: > 0 } && await TrySendUdpResponseAsync(response, clientEndpoint, token).ConfigureAwait(false))
                    {
                        if (cacheKey != null) CacheDnsResponse(cacheKey, response);
                        return true;
                    }
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    return false;
                }
                catch (Exception ex)
                {
                    AppLoggerService.Instance.Debug("DNS", $"DoH query failed for {endpoint}: {ex.Message}");
                }
            }

            return false;
        }

        // STUN server detection (same logic as TcpProxyService)
        private bool IsStunServer(string host)
        {
            // Quick check: most hosts are NOT stun
            if (host.Length < 4) return false;

            // Check for common STUN/TURN patterns
            if (host.StartsWith("stun.", StringComparison.OrdinalIgnoreCase) ||
                host.StartsWith("turn.", StringComparison.OrdinalIgnoreCase)) return true;

            if (host.IndexOf(".stun.", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            if (host.IndexOf(".turn.", StringComparison.OrdinalIgnoreCase) >= 0) return true;
            if (host.EndsWith(".stun", StringComparison.OrdinalIgnoreCase)) return true;
            if (host.EndsWith(".turn", StringComparison.OrdinalIgnoreCase)) return true;

            // Block common WebRTC relay patterns
            if (host.IndexOf("webrtc", StringComparison.OrdinalIgnoreCase) >= 0 &&
               (host.IndexOf("relay", StringComparison.OrdinalIgnoreCase) >= 0 || host.IndexOf("ice", StringComparison.OrdinalIgnoreCase) >= 0))
            {
                return true;
            }

            return false;
        }

        private async Task<PooledTcpClient> GetConnectionAsync(ProxyItem proxy, string dnsHost, CancellationToken shutdownToken)
        {
            shutdownToken.ThrowIfCancellationRequested();
            var poolKey = $"{proxy.Id}:{dnsHost}";
            var pool = _connectionPool.GetOrAdd(poolKey, _ => new ConcurrentBag<PooledTcpClient>());

            while (pool.TryTake(out var conn))
            {
                if (conn.IsConnected())
                {
                    return conn;
                }
                conn.Dispose();
            }

            var tcpClient = new TcpClient();
            try
            {
                using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(shutdownToken);
                connectCts.CancelAfter(3000);
                await tcpClient.ConnectAsync(proxy.IpAddress, proxy.Port, connectCts.Token).ConfigureAwait(false);

                Stream stream = tcpClient.GetStream();
                if (proxy.UseTls || proxy.UseSsl)
                {
                    var sslStream = new SslStream(stream, false, ProxyTlsValidator.Validate);
                    await sslStream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                    {
                        TargetHost = proxy.IpAddress
                    }, connectCts.Token).ConfigureAwait(false);
                    stream = sslStream;
                }

                string auth = "";
                if (!string.IsNullOrEmpty(proxy.Username))
                {
                    string creds = Convert.ToBase64String(Encoding.ASCII.GetBytes($"{proxy.Username}:{proxy.Password}"));
                    auth = $"Proxy-Authorization: Basic {creds}\r\n";
                }

                string endpoint = WfpPathAndEndpointHelper.FormatEndpoint(dnsHost, RemoteDnsPort);
                string connectReq = $"CONNECT {endpoint} HTTP/1.1\r\nHost: {endpoint}\r\n{auth}\r\n";
                byte[] reqBytes = Encoding.ASCII.GetBytes(connectReq);
                await stream.WriteAsync(reqBytes, 0, reqBytes.Length, connectCts.Token).ConfigureAwait(false);
                await stream.FlushAsync(connectCts.Token).ConfigureAwait(false);

                byte[] buffer = new byte[4096];
                int read = await stream.ReadAsync(buffer, 0, buffer.Length, connectCts.Token).ConfigureAwait(false);
                string response = Encoding.ASCII.GetString(buffer, 0, read);

                if (!IsHttp200StatusLine(response))
                {
                    tcpClient.Close();
                    throw new Exception("Proxy CONNECT failed");
                }

                return new PooledTcpClient(tcpClient, stream);
            }
            catch
            {
                tcpClient.Close();
                throw;
            }
        }

        private static bool IsHttp200StatusLine(string response)
        {
            if (string.IsNullOrEmpty(response)) return false;
            int lineEnd = response.IndexOfAny(new[] { '\r', '\n' });
            string statusLine = lineEnd >= 0 ? response.Substring(0, lineEnd) : response;
            string[] parts = statusLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            return parts.Length >= 2
                && parts[0].StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase)
                && string.Equals(parts[1], "200", StringComparison.Ordinal);
        }

        private void ReturnConnection(ProxyItem proxy, string dnsHost, PooledTcpClient conn)
        {
            if (conn.IsConnected())
            {
                conn.LastUsed = DateTime.Now;
                var poolKey = $"{proxy.Id}:{dnsHost}";
                var pool = _connectionPool.GetOrAdd(poolKey, _ => new ConcurrentBag<PooledTcpClient>());
                pool.Add(conn);
            }
            else
            {
                conn.Dispose();
            }
        }

        // Возвращает true, если успешно
        private async Task<bool> TunnelDnsOverProxy(byte[] dnsQuery, IPEndPoint clientEndpoint, ProxyItem proxy, string cacheKey, CancellationToken shutdownToken)
        {
            foreach (var dnsHost in GetConfiguredDnsHosts())
            {
                if (shutdownToken.IsCancellationRequested) return false;

                if (proxy.Type == ProxyType.Socks5)
                {
                    // Для SOCKS5 используем UDP Associate (лучше для DNS)
                    if (await TunnelDnsSocks5Udp(dnsQuery, clientEndpoint, proxy, dnsHost, cacheKey, shutdownToken).ConfigureAwait(false))
                    {
                        return true;
                    }
                }
                else if (await TunnelDnsHttpTcp(dnsQuery, clientEndpoint, proxy, dnsHost, cacheKey, shutdownToken).ConfigureAwait(false))
                {
                    return true;
                }
            }

            return false;
        }

        private async Task<bool> TunnelDnsSocks5Udp(byte[] dnsQuery, IPEndPoint clientEndpoint, ProxyItem proxy, string dnsHost, string cacheKey, CancellationToken shutdownToken)
        {
            string poolKey = Socks5Client.BuildRelaySessionKey(proxy);
            for (int attempt = 0; attempt < 2; attempt++)
            {
                if (shutdownToken.IsCancellationRequested) return false;

                Socks5UdpSession? session = null;
                bool refAcquired = false;

                if (_socks5UdpPool.TryGetValue(poolKey, out var existing))
                {
                    if (existing.IsAlive() && existing.TryAddRef())
                    {
                        session = existing;
                        refAcquired = true;
                    }
                    else
                    {
                        EvictSocks5UdpSession(poolKey, existing);
                    }
                }

                if (session == null)
                {
                    try
                    {
                        using var cts = CancellationTokenSource.CreateLinkedTokenSource(shutdownToken);
                        cts.CancelAfter(3000);
                        var (controlClient, relayEp) = await Socks5Client.UdpAssociateAsync(proxy, cts.Token).ConfigureAwait(false);
                        var udpClient = new UdpClient();
                        udpClient.Client.ReceiveTimeout = 2000;
                        udpClient.Client.SendTimeout = 2000;
                        var created = new Socks5UdpSession(controlClient, relayEp, udpClient);
                        if (!created.TryAddRef())
                        {
                            created.Dispose();
                            continue;
                        }

                        var previous = _socks5UdpPool.AddOrUpdate(
                            poolKey,
                            created,
                            (_, old) =>
                            {
                                old.Dispose();
                                return created;
                            });
                        session = created;
                        refAcquired = true;
                    }
                    catch (OperationCanceledException) when (shutdownToken.IsCancellationRequested)
                    {
                        return false;
                    }
                    catch (Exception ex)
                    {
                        AppLoggerService.Instance.Debug("DNS", $"SOCKS5 UDP Associate creation failed: {ex.Message}");
                        return false;
                    }
                }

                bool lockAcquired = false;
                try
                {
                    lockAcquired = await session.Lock.WaitAsync(2000, shutdownToken).ConfigureAwait(false);
                    if (!lockAcquired)
                    {
                        continue;
                    }

                    if (!session.IsAlive())
                    {
                        EvictSocks5UdpSession(poolKey, session);
                        continue;
                    }

                    byte[] packed = Socks5Client.PackUdp(dnsQuery, dnsHost, RemoteDnsPort);
                    await session.UdpClient.SendAsync(packed, packed.Length, session.RelayEp).ConfigureAwait(false);

                    using var recvCts = CancellationTokenSource.CreateLinkedTokenSource(shutdownToken);
                    recvCts.CancelAfter(2000);
                    var result = await session.UdpClient.ReceiveAsync(recvCts.Token).ConfigureAwait(false);
                    byte[] unpacked = Socks5Client.UnpackUdp(result.Buffer);

                    if (unpacked.Length > 0 && await TrySendUdpResponseAsync(unpacked, clientEndpoint, shutdownToken).ConfigureAwait(false))
                    {
                        CacheDnsResponse(cacheKey, unpacked);
                        session.LastUsed = DateTime.UtcNow;
                        return true;
                    }
                }
                catch (OperationCanceledException) when (shutdownToken.IsCancellationRequested)
                {
                    return false;
                }
                catch (OperationCanceledException)
                {
                    // Relay timeout, drop session to recreate on retry
                    EvictSocks5UdpSession(poolKey, session);
                }
                catch (Exception ex)
                {
                    AppLoggerService.Instance.Debug("DNS", $"SOCKS5 UDP DNS error: {ex.Message}");
                    EvictSocks5UdpSession(poolKey, session);
                }
                finally
                {
                    if (lockAcquired)
                    {
                        session.Lock.Release();
                    }
                    if (refAcquired)
                    {
                        session.ReleaseRef();
                    }
                }
            }

            return false;
        }

        private async Task<bool> TunnelDnsHttpTcp(byte[] dnsQuery, IPEndPoint clientEndpoint, ProxyItem proxy, string dnsHost, string cacheKey, CancellationToken shutdownToken)
        {
            if (shutdownToken.IsCancellationRequested) return false;

            PooledTcpClient? conn = null;
            bool retry = false;

            try
            {
                conn = await GetConnectionAsync(proxy, dnsHost, shutdownToken).ConfigureAwait(false);
                var resp = await PerformDnsTransaction(conn, dnsQuery, clientEndpoint, shutdownToken).ConfigureAwait(false);
                ReturnConnection(proxy, dnsHost, conn);
                if (resp != null) CacheDnsResponse(cacheKey, resp);
                return true;
            }
            catch (OperationCanceledException) when (shutdownToken.IsCancellationRequested)
            {
                conn?.Dispose();
                return false;
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Debug("DNS", $"HTTP/TCP DNS tunnel attempt failed: {ex.Message}");
                conn?.Dispose();
                retry = true;
            }

            if (retry && !shutdownToken.IsCancellationRequested)
            {
                try
                {
                    conn = await GetConnectionAsync(proxy, dnsHost, shutdownToken).ConfigureAwait(false);
                    var resp = await PerformDnsTransaction(conn, dnsQuery, clientEndpoint, shutdownToken).ConfigureAwait(false);
                    ReturnConnection(proxy, dnsHost, conn);
                    if (resp != null) CacheDnsResponse(cacheKey, resp);
                    return true;
                }
                catch (OperationCanceledException) when (shutdownToken.IsCancellationRequested)
                {
                    conn?.Dispose();
                    return false;
                }
                catch (Exception ex)
                {
                    AppLoggerService.Instance.Debug("DNS", $"HTTP/TCP DNS tunnel retry failed: {ex.Message}");
                    conn?.Dispose();
                    return false;
                }
            }
            return false;
        }

        private async Task<byte[]?> PerformDnsTransaction(PooledTcpClient conn, byte[] dnsQuery, IPEndPoint clientEndpoint, CancellationToken shutdownToken)
        {
            using var txCts = CancellationTokenSource.CreateLinkedTokenSource(shutdownToken);
            txCts.CancelAfter(TimeSpan.FromSeconds(5));
            CancellationToken token = txCts.Token;

            var stream = conn.Stream;

            byte[] lengthPrefix = BitConverter.GetBytes((ushort)dnsQuery.Length);
            if (BitConverter.IsLittleEndian) Array.Reverse(lengthPrefix);

            await stream.WriteAsync(lengthPrefix, 0, lengthPrefix.Length, token).ConfigureAwait(false);
            await stream.WriteAsync(dnsQuery, 0, dnsQuery.Length, token).ConfigureAwait(false);
            await stream.FlushAsync(token).ConfigureAwait(false);

            byte[] lenBuf = new byte[2];
            int lenRead = await ReadExactAsync(stream, lenBuf, 2, token).ConfigureAwait(false);
            if (lenRead != 2) throw new Exception("Incomplete DNS length");

            if (BitConverter.IsLittleEndian) Array.Reverse(lenBuf);
            ushort responseLength = BitConverter.ToUInt16(lenBuf, 0);
            if (responseLength < 12) throw new Exception($"Invalid DNS response length: {responseLength}");

            byte[] responseData = new byte[responseLength];
            int dataRead = await ReadExactAsync(stream, responseData, responseLength, token).ConfigureAwait(false);
            if (dataRead == responseLength && dnsQuery.Length >= 2 && (responseData[0] != dnsQuery[0] || responseData[1] != dnsQuery[1]))
            {
                throw new Exception("DNS transaction ID mismatch.");
            }

            if (dataRead == responseLength && await TrySendUdpResponseAsync(responseData, clientEndpoint, token).ConfigureAwait(false))
            {
                return responseData;
            }
            return null;
        }

        private async Task ForwardDnsDirectly(byte[] dnsQuery, IPEndPoint clientEndpoint, CancellationToken shutdownToken, string? cacheKey = null)
        {
            if (shutdownToken.IsCancellationRequested) return;

            if (_config.PreferPrimaryDns)
            {
                foreach (var server in GetConfiguredDnsHosts().Distinct(StringComparer.OrdinalIgnoreCase))
                {
                    if (shutdownToken.IsCancellationRequested) return;

                    using var serverTimeout = CancellationTokenSource.CreateLinkedTokenSource(shutdownToken);
                    serverTimeout.CancelAfter(TimeSpan.FromSeconds(2));
                    var response = await QueryDnsDirectAsync(dnsQuery, server, serverTimeout.Token).ConfigureAwait(false);
                    if (IsUsableDnsResponse(response))
                    {
                        if (cacheKey != null) CacheDnsResponse(cacheKey, response!);
                        await TrySendUdpResponseAsync(response!, clientEndpoint, shutdownToken).ConfigureAwait(false);
                        return;
                    }
                }

                return;
            }

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(shutdownToken);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(2));
            var pending = GetConfiguredDnsHosts()
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Select(server => QueryDnsDirectAsync(dnsQuery, server, timeoutCts.Token))
                .ToList();

            try
            {
                while (pending.Count > 0)
                {
                    var completed = await Task.WhenAny(pending).ConfigureAwait(false);
                    pending.Remove(completed);
                    var response = await completed.ConfigureAwait(false);
                    if (IsUsableDnsResponse(response))
                    {
                        timeoutCts.Cancel();
                        if (cacheKey != null) CacheDnsResponse(cacheKey, response!);
                        await TrySendUdpResponseAsync(response!, clientEndpoint, shutdownToken).ConfigureAwait(false);
                        break;
                    }
                }
            }
            finally
            {
                if (pending.Count > 0)
                {
                    try
                    {
                        await Task.WhenAll(pending).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        // Remaining upstream queries canceled after first usable response or shutdown.
                    }
                }
            }
        }

        private static bool IsUsableDnsResponse(byte[]? response)
        {
            if (response == null || response.Length < 12) return false;

            bool isResponse = (response[2] & 0x80) != 0;
            int responseCode = response[3] & 0x0F;

            // NOERROR and NXDOMAIN are final DNS answers. Other response codes
            // (for example SERVFAIL or REFUSED) allow trying another resolver.
            return isResponse && (responseCode == 0 || responseCode == 3);
        }

        private async Task<byte[]?> QueryDnsDirectAsync(byte[] dnsQuery, string dnsServer, CancellationToken token)
        {
            try
            {
                using var udpForwarder = new UdpClient();
                var serverAddress = await DnsOverHttpsClient.ResolveHostAsync(dnsServer, token).ConfigureAwait(false);
                if (serverAddress == null) return null;
                udpForwarder.Connect(serverAddress, RemoteDnsPort);
                await udpForwarder.SendAsync(dnsQuery, token).ConfigureAwait(false);
                var result = await udpForwarder.ReceiveAsync(token).ConfigureAwait(false);
                return result.Buffer;
            }
            catch (OperationCanceledException)
            {
                return null;
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Debug("DNS", $"Direct DNS query to {dnsServer} failed: {ex.Message}");
                return null;
            }
        }

        private IEnumerable<string> GetConfiguredDnsHosts()
        {
            yield return _remoteDnsHost;

            if (!string.Equals(_fallbackDnsHost, _remoteDnsHost, StringComparison.OrdinalIgnoreCase))
            {
                yield return _fallbackDnsHost;
            }
        }

        private static string NormalizeDnsHost(string? value, string fallback)
        {
            if (string.IsNullOrWhiteSpace(value)) return fallback;
            var normalized = value.Trim();
            if (Uri.TryCreate(normalized, UriKind.Absolute, out var uri) &&
                (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp))
            {
                return uri.Host;
            }
            return normalized.TrimEnd('.');
        }

        public static string BuildDnsConfigSignature(AppConfig config)
        {
            return string.Join("|",
                NormalizeDnsHost(config.DnsHost, "8.8.8.8"),
                NormalizeDnsHost(config.DnsFallbackHost, "1.1.1.1"),
                config.PreferPrimaryDns,
                config.EnableDoh,
                config.AutoDetectDohEndpoint,
                config.DohEndpoint,
                config.EnableDohFallback,
                config.AutoDetectDohFallbackEndpoint,
                config.DohFallbackEndpoint);
        }

        private void ApplySystemDnsIfNeeded(bool force)
        {
            var signature = BuildDnsConfigSignature(_config);
            if (!force && string.Equals(_lastAppliedDnsConfigSignature, signature, StringComparison.Ordinal))
            {
                return;
            }

            SystemProxyHelper.SetSystemDns(true);
            _lastAppliedDnsConfigSignature = signature;
        }

        private (RuleAction Action, ProxyItem? Proxy, DnsResponseCode BlockCode) ResolveDnsAction(string host)
        {
            if (_coordinator != null && _coordinator.HasActivePolicy)
            {
                CoordinatorSimulationResultDto sim = _coordinator.EvaluateConnection(new PolicySimulateRequestDto
                {
                    AppId = string.Empty,
                    Destination = host,
                    Zone = "Internet",
                    ViaLocalProxyEndpoint = false
                });

                if (string.Equals(sim.Action, "Block", StringComparison.OrdinalIgnoreCase))
                {
                    // System DNS cannot identify the originating application; do not apply per-app DefaultDeny
                    // or LanOnly Internet restrictions to system DNS lookups unless explicitly blocked globally.
                    if (string.Equals(sim.ReasonCode, "DefaultDeny", StringComparison.Ordinal)
                        || (sim.IsLanOnly && string.Equals(sim.ReasonCode, "LanOnlyInternetBlocked", StringComparison.Ordinal)))
                    {
                        return (RuleAction.Direct, null, DnsResponseCode.NoError);
                    }

                    DnsResponseCode blockCode = sim.ReasonCode is "MissingOrDisabledProxyProfile"
                        or "UnpinnedSubscriptionProfile"
                        or "ProxyUnavailableAutoProtect"
                        ? DnsResponseCode.ServFail
                        : DnsResponseCode.NxDomain;
                    return (RuleAction.Block, null, blockCode);
                }

                if (string.Equals(sim.Action, "Proxy", StringComparison.OrdinalIgnoreCase))
                {
                    int? coreSocksPort = _coordinator.GetActiveCoreSocksPort();
                    ProxyItem? targetProxy = null;
                    if (coreSocksPort is >= 1 and <= 65535)
                    {
                        string? corePassword = _coordinator.GetActiveCoreAuthPassword();
                        targetProxy = new ProxyItem
                        {
                            Id = !string.IsNullOrWhiteSpace(sim.ProfileId) ? sim.ProfileId! : "active-core",
                            Name = "Active Core",
                            IpAddress = "127.0.0.1",
                            Port = coreSocksPort.Value,
                            Type = ProxyType.Socks5,
                            Username = !string.IsNullOrWhiteSpace(sim.ProfileId) ? sim.ProfileId : null,
                            Password = !string.IsNullOrWhiteSpace(sim.ProfileId) ? corePassword : null,
                            IsEnabled = true
                        };
                    }
                    else if (!string.IsNullOrWhiteSpace(sim.ProfileId))
                    {
                        targetProxy = _localProxies.FirstOrDefault(x =>
                            IsSelectableRuleProxy(x) && string.Equals(x.Id, sim.ProfileId, StringComparison.OrdinalIgnoreCase));
                    }

                    // Fail-closed: if Proxy is required but neither active core nor enabled legacy proxy exists,
                    // HandleDnsQueryAsync will return SERVFAIL without Direct/DoH fallback.
                    return (RuleAction.Proxy, targetProxy, targetProxy == null ? DnsResponseCode.ServFail : DnsResponseCode.NoError);
                }

                return (RuleAction.Direct, null, DnsResponseCode.NoError);
            }

            if (_currentMode == RuleMode.BlackList)
            {
                var mainProxy = GetMainProxy();

                if (_fastBlackIndex.MatchDns(host, DateTime.Now, out var matchedRule))
                {
                    if (matchedRule!.Action == RuleAction.Block) return (RuleAction.Block, null, DnsResponseCode.NxDomain);
                    if (matchedRule.Action == RuleAction.Direct) return (RuleAction.Direct, null, DnsResponseCode.NoError);
                    if (matchedRule.ProxyId != null)
                    {
                        var p = _localProxies.FirstOrDefault(x => x.Id.Equals(matchedRule.ProxyId, StringComparison.OrdinalIgnoreCase));
                        if (p != null && IsSelectableRuleProxy(p)) return (RuleAction.Proxy, p, DnsResponseCode.NoError);
                        return (RuleAction.Block, null, DnsResponseCode.ServFail);
                    }
                    if (mainProxy != null) return (RuleAction.Proxy, mainProxy, DnsResponseCode.NoError);
                    return (RuleAction.Block, null, DnsResponseCode.ServFail);
                }

                // System DNS cannot identify the originating application. Keep the
                // default resolver path direct; only explicit global DNS rules may proxy it.
                return (RuleAction.Direct, null, DnsResponseCode.NoError);
            }
            else // White List
            {
                if (_fastWhiteIndex.MatchDns(host, DateTime.Now, out var matchedRule))
                {
                    if (matchedRule!.Action == RuleAction.Block) return (RuleAction.Block, null, DnsResponseCode.NxDomain);
                    if (matchedRule.Action == RuleAction.Direct) return (RuleAction.Direct, null, DnsResponseCode.NoError);
                    if (matchedRule.ProxyId != null)
                    {
                        var p = _localProxies.FirstOrDefault(x => x.Id.Equals(matchedRule.ProxyId, StringComparison.OrdinalIgnoreCase));
                        if (p != null && IsSelectableRuleProxy(p)) return (RuleAction.Proxy, p, DnsResponseCode.NoError);
                        return (RuleAction.Block, null, DnsResponseCode.ServFail);
                    }

                    var mainProxy = GetMainProxy();
                    if (mainProxy != null) return (RuleAction.Proxy, mainProxy, DnsResponseCode.NoError);
                    return (RuleAction.Block, null, DnsResponseCode.ServFail);
                }

                return (RuleAction.Direct, null, DnsResponseCode.NoError);
            }
        }

        private ProxyItem? GetMainProxy()
        {
            if (string.IsNullOrWhiteSpace(_blackListProxyId))
            {
                return null;
            }

            return _localProxies.FirstOrDefault(p =>
                IsSelectableRuleProxy(p)
                && string.Equals(p.Id, _blackListProxyId, StringComparison.OrdinalIgnoreCase));
        }

        internal (RuleAction Action, ProxyItem? Proxy, int BlockCode) ResolveDnsDecisionForTest(string host)
        {
            var res = ResolveDnsAction(host);
            return (res.Action, res.Proxy, (int)res.BlockCode);
        }



        public RuleAction ResolveDnsActionForHost(string host)
        {
            return ResolveDnsAction(host).Action;
        }

        private bool IsStrictDefaultDenyMode()
        {
            return _coordinator != null
                && _coordinator.HasActivePolicy
                && _coordinator.ActiveProtectionMode is FirewallMode.Normal or FirewallMode.BlockAll;
        }

        private static bool TryParseQuestion(byte[] data, out string domain, out ushort qtype, out int questionEndOffset)
        {
            domain = string.Empty;
            qtype = 0;
            questionEndOffset = 0;

            if (data == null || data.Length < 12) return false;
            if ((data[2] & 0x80) != 0) return false; // Must be a DNS query (QR=0)

            int qdCount = (data[4] << 8) | data[5];
            if (qdCount < 1) return false;

            int offset = 12;
            if (!TryParseDnsName(data, ref offset, out domain) ||
                string.IsNullOrEmpty(domain) ||
                offset + 4 > data.Length)
            {
                return false;
            }

            qtype = (ushort)((data[offset] << 8) | data[offset + 1]);
            questionEndOffset = offset + 4;
            return true;
        }

        private static bool TryParseDnsName(byte[] data, ref int offset, out string domain)
        {
            domain = string.Empty;
            var sb = new StringBuilder();
            int jumpOffset = -1;
            int steps = 0;
            HashSet<int>? visitedOffsets = null;

            while (true)
            {
                if (steps++ > 128 || offset < 0 || offset >= data.Length)
                {
                    return false;
                }

                byte len = data[offset];
                if (len == 0)
                {
                    offset++;
                    break;
                }

                int labelType = len & 0xC0;
                if (labelType == 0xC0)
                {
                    if (offset + 1 >= data.Length) return false;

                    int pointer = ((len & 0x3F) << 8) | data[offset + 1];
                    if (pointer < 12 || pointer >= data.Length) return false;

                    visitedOffsets ??= new HashSet<int>();
                    if (!visitedOffsets.Add(offset))
                    {
                        return false;
                    }

                    if (jumpOffset == -1) jumpOffset = offset + 2;
                    offset = pointer;
                    continue;
                }

                if (labelType != 0)
                {
                    return false;
                }

                offset++;
                if (offset + len > data.Length)
                {
                    return false;
                }

                if (sb.Length > 0) sb.Append('.');
                sb.Append(Encoding.ASCII.GetString(data, offset, len));
                if (sb.Length > 255)
                {
                    return false;
                }

                offset += len;
            }

            if (jumpOffset != -1) offset = jumpOffset;
            domain = sb.ToString();
            return true;
        }

        private static byte[] BuildEmptyDnsResponse(byte[] query, int questionEndOffset, int rcode = 0)
        {
            bool includeQuestion = questionEndOffset >= 12 && questionEndOffset <= query.Length;
            int length = includeQuestion ? questionEndOffset : 12;
            byte[] resp = new byte[length];
            Buffer.BlockCopy(query, 0, resp, 0, length);

            byte rd = (byte)(query[2] & 0x01); // Preserve Recursion Desired bit
            resp[2] = (byte)(0x80 | rd);        // QR=1 (Response), Opcode=0, RD preserved
            resp[3] = (byte)(0x80 | (rcode & 0x0F)); // RA=1 (Recursion Available), Z=0, RCODE

            // QDCOUNT = 1 (when question preserved) or 0, ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
            resp[4] = 0x00; resp[5] = includeQuestion ? (byte)0x01 : (byte)0x00;
            resp[6] = 0x00; resp[7] = 0x00;
            resp[8] = 0x00; resp[9] = 0x00;
            resp[10] = 0x00; resp[11] = 0x00;

            return resp;
        }

        private static uint ExtractDnsTtl(byte[] response)
        {
            try
            {
                if (response.Length < 12) return 60;
                int qdCount = (response[4] << 8) | response[5];
                int anCount = (response[6] << 8) | response[7];
                if (anCount <= 0) return 60;

                int offset = 12;
                for (int i = 0; i < qdCount; i++)
                {
                    if (!TryParseDnsName(response, ref offset, out _)) return 60;
                    offset += 4; // QTYPE + QCLASS
                    if (offset >= response.Length) return 60;
                }

                // First Answer RR: NAME
                if (!TryParseDnsName(response, ref offset, out _)) return 60;
                // TYPE (2), CLASS (2), TTL (4)
                if (offset + 8 <= response.Length)
                {
                    uint ttl = ((uint)response[offset + 4] << 24) |
                               ((uint)response[offset + 5] << 16) |
                               ((uint)response[offset + 6] << 8) |
                               ((uint)response[offset + 7]);
                    return Math.Clamp(ttl, 10u, 3600u);
                }
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Debug("DNS", $"ExtractDnsTtl failed: {ex.Message}");
            }
            return 60;
        }

        private void CacheDnsResponse(string cacheKey, byte[]? response)
        {
            if (response == null || !IsUsableDnsResponse(response)) return;

            int anCount = (response[6] << 8) | response[7];
            int rcode = response[3] & 0x0F;
            if (anCount <= 0 || rcode != 0) return;

            string? queriedDomain = null;
            int pipeIdx = cacheKey.IndexOf('|');
            int colonIdx = cacheKey.IndexOf(':');
            if (colonIdx > 0 && colonIdx + 1 < cacheKey.Length)
            {
                queriedDomain = cacheKey[(colonIdx + 1)..];
            }
            else if (pipeIdx > 0)
            {
                queriedDomain = cacheKey[..pipeIdx];
            }
            DnsDomainCorrelationService.RecordDnsResponsePacket(queriedDomain, response);

            uint ttl = ExtractDnsTtl(response);
            if (_dnsCache.Count >= 2048)
            {
                DateTime now = DateTime.UtcNow;
                foreach (var kv in _dnsCache)
                {
                    if (kv.Value.ExpiresUtc <= now) _dnsCache.TryRemove(kv.Key, out _);
                }
                if (_dnsCache.Count >= 2048)
                {
                    _dnsCache.Clear();
                }
            }
            _dnsCache[cacheKey] = new DnsCacheEntry(response, DateTime.UtcNow.AddSeconds(ttl));
        }

        private async Task<bool> TryServeFromDnsCacheAsync(string cacheKey, byte[] dnsQuery, IPEndPoint clientEndpoint, string domain, CancellationToken shutdownToken)
        {
            if (_dnsCache.TryGetValue(cacheKey, out var entry))
            {
                if (DateTime.UtcNow < entry.ExpiresUtc)
                {
                    byte[] resp = (byte[])entry.ResponseData.Clone();
                    resp[0] = dnsQuery[0];
                    resp[1] = dnsQuery[1];
                    await TrySendUdpResponseAsync(resp, clientEndpoint, shutdownToken).ConfigureAwait(false);
                    LogDnsEvent(domain, "Cache", "Memory (TTL)", "#33CC99");
                    return true;
                }
                else
                {
                    _dnsCache.TryRemove(cacheKey, out _);
                }
            }
            return false;
        }

        private async Task<int> ReadExactAsync(Stream stream, byte[] buffer, int length, CancellationToken cancellationToken)
        {
            int totalRead = 0;
            while (totalRead < length)
            {
                int read = await stream.ReadAsync(buffer, totalRead, length - totalRead, cancellationToken).ConfigureAwait(false);
                if (read == 0) break;
                totalRead += read;
            }
            return totalRead;
        }
    }
}
