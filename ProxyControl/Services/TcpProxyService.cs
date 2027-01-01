using ProxyControl.Contracts;
using ProxyControl.Helpers;
using ProxyControl.Models;
using System;
using System.Buffers;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Authentication;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Media;

namespace ProxyControl.Services
{
    public class GeoIpResult
    {
        [System.Text.Json.Serialization.JsonPropertyName("countryCode")]
        public string CountryCode { get; set; }

        [System.Text.Json.Serialization.JsonPropertyName("status")]
        public string Status { get; set; }
    }

    public class TcpProxyService
    {
        private TcpListener _listener;
        private bool _isRunning;

        private List<ProxyItem> _localProxies = new List<ProxyItem>();
        private List<TrafficRule> _localBlackList = new List<TrafficRule>();
        private List<TrafficRule> _localWhiteList = new List<TrafficRule>();
        // High-performance compiled rule indices (O(1) Domain Trie & IP lookup)
        private FastRuleIndex _fastBlackIndex = FastRuleIndex.Empty;
        private FastRuleIndex _fastWhiteIndex = FastRuleIndex.Empty;

        internal FastRuleIndex CurrentFastBlackIndex => _fastBlackIndex;
        internal FastRuleIndex CurrentFastWhiteIndex => _fastWhiteIndex;

        private string? _blackListProxyId;
        private RuleMode _currentMode;
        private bool _isWebRtcBlockingEnabled = true;
        private bool _isTunMode = false;
        private bool _isDohEnabled = false;
        private ProxyControl.Domain.DnsManagementMode _dnsManagementMode = ProxyControl.Domain.DnsManagementMode.System;
        private bool _isSystemProxyEnabled = true;
        private readonly ProcessMonitorService _processMonitor;
        private readonly TrafficMonitorService _trafficMonitor;
        private int _localPort = 8000;
        private INetworkCoordinator? _coordinator;
        private const int BufferSize = 81920; // 80KB for better throughput
        private const int AssumedKnownPid = 1;
        public static readonly TimeSpan DefaultBridgeIdleTimeout = TimeSpan.FromMinutes(5);

        public int LocalPort
        {
            get => _localPort;
            set => _localPort = value is >= 0 and <= 65535 ? value : 8000;
        }

        public int ListeningPort => (_listener?.LocalEndpoint as IPEndPoint)?.Port ?? _localPort;
        public IPAddress BindAddress { get; set; } = IPAddress.Loopback;
        public bool AllowHeaderAppOverride { get; set; } = false;
        public Func<int, Task<int>>? PidLookupOverride { get; set; }
        public Func<int, (string Name, string Path)>? ProcessIdentityOverride { get; set; }
        public Func<string, CancellationToken, Task<IPAddress[]>>? DnsLookupOverride { get; set; }
        public bool EnableSystemProxyManagement { get; set; } = true;
        public bool UseImmediateRuleReapplyV350 { get; set; } = false;
        internal Func<DateTimeOffset> UtcNowProviderForTest { get; set; } = () => DateTimeOffset.UtcNow;

        private readonly object _udpLogThrottleSync = new();
        private readonly Dictionary<(int Pid, string Host, int Port), DateTimeOffset> _udpLogThrottle = new();
        private static readonly TimeSpan UdpLogThrottleWindow = TimeSpan.FromSeconds(5);

        public void AttachCoordinator(INetworkCoordinator? coordinator)
        {
            if (_coordinator != null)
            {
                _coordinator.PolicyChanged -= OnCoordinatorPolicyChanged;
            }

            _coordinator = coordinator;
            if (_coordinator != null)
            {
                if (_coordinator.LocalProxyPort is >= 1 and <= 65535 && _localPort == 8000)
                {
                    _localPort = _coordinator.LocalProxyPort;
                }
                _coordinator.PolicyChanged += OnCoordinatorPolicyChanged;
            }
        }

        private bool IsImmediateReapplyMode =>
            UseImmediateRuleReapplyV350 || _coordinator?.RuleApplicationMode == RuleApplicationMode.ImmediateV350;

        private void OnCoordinatorPolicyChanged()
        {
            if (!_isRunning) return;
            if (IsImmediateReapplyMode)
            {
                ObserveBackgroundEnforcement(EnforceActiveConnectionPoliciesAsync("immediate policy reapply"), "immediate policy reapply");
            }
            else
            {
                ObserveBackgroundEnforcement(EnforceBlockedActiveConnectionsOnlyAsync("immediate BlockOverlay"), "immediate BlockOverlay");
            }
        }

        private void ObserveBackgroundEnforcement(Task task, string context)
        {
            _ = task.ContinueWith(
                t => _logger.Warning("Schedule", $"Background policy enforcement failed ({context}): {t.Exception?.GetBaseException().Message}"),
                CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted,
                TaskScheduler.Default);
        }
        private const int MaxHeaderSize = 16 * 1024;
        private const int SpeedProbeMinBytes = 256 * 1024;
        private const int SpeedProbeMaxBytes = 10 * 1024 * 1024;
        private static readonly TimeSpan SpeedProbeDuration = TimeSpan.FromSeconds(8);

        public string ProxyCheckUrl { get; set; } = "https://www.google.com/generate_204";
        public string ProxySpeedTestUrl { get; set; } = "https://speed.cloudflare.com/__down?bytes=10000000";

        private static readonly (string Host, int Port, string Path)[] Socks5VerificationTargets =
        {
            ("example.com", 80, "/"),
            ("cloudflare.com", 80, "/"),
            ("clients3.google.com", 80, "/generate_204")
        };

        private static readonly (string Host, int Port, string Path)[] Socks5SpeedTargets =
        {
            ("speedtest.tele2.net", 80, "/10MB.zip"),
            ("speedtest4.tele2.net", 80, "/10MB.zip")
        };

        private static readonly string[] HttpSpeedTargets =
        {
            "https://speed.cloudflare.com/__down?bytes=10000000",
            "http://speedtest.tele2.net/10MB.zip",
            "http://speedtest4.tele2.net/10MB.zip"
        };

        private readonly SemaphoreSlim _connectionLimiter = new SemaphoreSlim(2000);
        private CancellationTokenSource? _scheduleEnforcerCts;

        private readonly ConcurrentDictionary<Guid, ClientContext> _activeClients = new ConcurrentDictionary<Guid, ClientContext>();
        private readonly HttpClient _geoHttpClient;
        private readonly AppLoggerService _logger;
        private string _routingFingerprint = string.Empty;

        public event Action<ConnectionLog>? OnConnectionLog;

        private class ClientContext
        {
            public TcpClient Client { get; set; }
            public TcpClient Remote { get; set; }
            public CancellationTokenSource Cts { get; set; }
            public string AppId { get; set; } = string.Empty;
            public string AppName { get; set; }
            public string Host { get; set; }
            public int TargetPort { get; set; }
            public string Protocol { get; set; } = "TCP";
            public IPAddress[]? ResolvedDirectAddresses { get; set; }
            public int Pid { get; set; } = AssumedKnownPid;
            public RuleAction InitialAction { get; set; }
            public string? InitialProxyId { get; set; }
        }

        public TcpProxyService(TrafficMonitorService trafficMonitor, AppLoggerService? logger = null)
        {
            _trafficMonitor = trafficMonitor;
            _processMonitor = new ProcessMonitorService();
            _logger = logger ?? AppLoggerService.Instance;
            _geoHttpClient = new HttpClient(CreateGeoHttpClientHandler());
            _geoHttpClient.DefaultRequestHeaders.Add("User-Agent", "ProxyControl/1.0");
            _geoHttpClient.Timeout = TimeSpan.FromSeconds(5);
        }

        internal static HttpClientHandler CreateGeoHttpClientHandler() => new()
        {
            UseProxy = false
        };

        public void UpdateConfig(AppConfig config, List<ProxyItem> proxies)
        {
            bool hadActiveConnections = !_activeClients.IsEmpty;
            bool wasSystemProxyEnabled = _isSystemProxyEnabled;

            var newProxies = CloneAndFlattenProxies(proxies);

            var newBlackList = config.BlackListRules?.ToList() ?? new List<TrafficRule>();
            var newWhiteList = config.WhiteListRules?.ToList() ?? new List<TrafficRule>();
            string nextRoutingFingerprint = BuildRoutingFingerprint(config, newProxies, newBlackList, newWhiteList);
            bool routingChanged = !string.Equals(_routingFingerprint, nextRoutingFingerprint, StringComparison.Ordinal);
            bool shouldHardDisconnect = hadActiveConnections && !string.IsNullOrEmpty(_routingFingerprint) && routingChanged;

            var newFastBlackIndex = new FastRuleIndex(newBlackList);
            var newFastWhiteIndex = new FastRuleIndex(newWhiteList);

            // Atomic Updates
            _localProxies = newProxies;
            _localBlackList = newBlackList;
            _localWhiteList = newWhiteList;
            _fastBlackIndex = newFastBlackIndex;
            _fastWhiteIndex = newFastWhiteIndex;

            _blackListProxyId = !string.IsNullOrWhiteSpace(config.DefaultProxyProfileId)
                ? config.DefaultProxyProfileId
                : config.BlackListSelectedProxyId?.ToString();
            _currentMode = config.CurrentMode;
            _isWebRtcBlockingEnabled = config.IsWebRtcBlockingEnabled;
            _isTunMode = config.IsTunMode;
            _isDohEnabled = config.EnableDoh;
            _dnsManagementMode = config.EnableDnsProtection
                ? AppConfig.NormalizeDnsManager(config.DnsManager)
                : ProxyControl.Domain.DnsManagementMode.System;
            _isSystemProxyEnabled = config.IsSystemProxyEnabled;
            UseImmediateRuleReapplyV350 = config.UseImmediateRuleReapplyV350;
            bool portChanged = false;
            if (config.LocalProxyPort is >= 1 and <= 65535 && config.LocalProxyPort != _localPort)
            {
                _localPort = config.LocalProxyPort;
                portChanged = true;
            }
            _routingFingerprint = nextRoutingFingerprint;

            try
            {
                if (_isRunning && portChanged)
                {
                    _logger.Info("Proxy", $"Rebinding local proxy listener to port {_localPort}.");
                    Stop();
                    Start();
                    return;
                }

                if (_isRunning && EnableSystemProxyManagement)
                {
                    if (_isSystemProxyEnabled)
                        SystemProxyHelper.EnforceSystemProxy("127.0.0.1", ListeningPort);
                    else if (wasSystemProxyEnabled)
                        SystemProxyHelper.RestoreSystemProxy();
                }

                if (shouldHardDisconnect)
                {
                    if (IsImmediateReapplyMode)
                    {
                        _logger.Debug("Schedule", "Re-evaluating active sessions due to ImmediateV350 routing/rule change.");
                        ObserveBackgroundEnforcement(EnforceActiveConnectionPoliciesAsync("immediate routing/rule change"), "immediate routing/rule change");
                    }
                    else
                    {
                        _logger.Debug("Schedule", "PendingRestart mode: preserving Direct/Proxy sessions, enforcing immediate Block rules only.");
                        ObserveBackgroundEnforcement(EnforceBlockedActiveConnectionsOnlyAsync("immediate block change"), "immediate block change");
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.Error("Proxy", $"Failed to apply proxy configuration or bind port {_localPort}: {ex.Message}");
            }
        }

        public void SyncProxies(List<ProxyItem> proxies)
        {
            _localProxies = CloneAndFlattenProxies(proxies);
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
            UseTls = p.UseTls,
            UseSsl = p.UseSsl,
            Type = p.Type,
            SubscriptionId = p.SubscriptionId,
            IsPinned = p.IsPinned
        };

        public void UpdatePortOnly(int newPort)
        {
            if (newPort is < 1 or > 65535 || newPort == _localPort) return;
            _localPort = newPort;
            if (_isRunning)
            {
                _logger.Info("Proxy", $"Rebinding local proxy listener to port {_localPort}.");
                Stop();
                Start();
            }
        }

        public void RestartActiveConnections()
        {
            if (!_isRunning) return;
            _logger.Info("Proxy", "Restarting active proxy connections after Apply & Restart.");
            DisconnectAllClients();
        }

        private void DisconnectAllClients()
        {
            foreach (var kvp in _activeClients)
            {
                try
                {
                    kvp.Value.Cts?.Cancel();
                    ForceClose(kvp.Value.Client);
                    ForceClose(kvp.Value.Remote);
                }
                catch (Exception ex) { _logger.Debug("Proxy", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"Client teardown warning: {ex.Message}")); }
            }
            _activeClients.Clear();
        }

        private void ForceClose(TcpClient? client)
        {
            SafeClose(client);
        }

        private static void SafeClose(TcpClient? client)
        {
            if (client == null) return;
            try
            {
                if (client.Connected && client.Client != null)
                {
                    try { client.Client.Shutdown(SocketShutdown.Both); }
                    catch (Exception ex) { System.Diagnostics.Trace.WriteLine($"[Proxy] Socket shutdown skipped: {ex.Message}"); }
                }
                client.Close();
                client.Dispose();
            }
            catch (Exception ex) { System.Diagnostics.Trace.WriteLine($"[Proxy] SafeClose skipped: {ex.Message}"); }
        }

        private void ConfigureTcpClient(TcpClient client)
        {
            try
            {
                client.NoDelay = true;
                client.ReceiveBufferSize = 131072; // 128KB for high network throughput
                client.SendBufferSize = 131072;    // 128KB
                var socket = client.Client;
                if (socket != null)
                {
                    socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
                    socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
                    // Low-level TCP Keep-Alive timer tuning (15s idle, 3s interval, 3 retries)
                    try
                    {
                        socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime, 15);
                        socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveInterval, 3);
                        socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveRetryCount, 3);
                    }
                    catch
                    {
                        // Fallback on platforms/OS that don't support granular keepalive options
                    }
                }
            }
            catch
            {
                // Best-effort tuning only.
            }
        }

        public void Start()
        {
            if (_isRunning) return;
            _processMonitor.Start();
            _isRunning = true;
            try
            {
                _listener = new TcpListener(BindAddress, _localPort);
                _listener.Start();
                _logger.Info("Proxy", $"Proxy started on port {ListeningPort}");

                if (_isSystemProxyEnabled && EnableSystemProxyManagement)
                {
                    SystemProxyHelper.SetSystemProxy(true, "127.0.0.1", ListeningPort);
                }

                Task.Run(() => AcceptClientsLoop());
                StartScheduleEnforcer();
            }
            catch (Exception ex)
            {
                _isRunning = false;
                _logger.Error("Proxy", $"Failed to start proxy: {ex.Message}");
                throw;
            }
        }

        private void StartScheduleEnforcer()
        {
            _scheduleEnforcerCts?.Cancel();
            _scheduleEnforcerCts?.Dispose();
            _scheduleEnforcerCts = new CancellationTokenSource();
            var token = _scheduleEnforcerCts.Token;
            Task.Run(async () =>
            {
                while (_isRunning && !token.IsCancellationRequested)
                {
                    try
                    {
                        await Task.Delay(5000, token); // Check every 5 seconds

                        if (!_isRunning || token.IsCancellationRequested) break;

                        if (_isSystemProxyEnabled && EnableSystemProxyManagement)
                        {
                            SystemProxyHelper.EnforceSystemProxy("127.0.0.1", ListeningPort);
                        }

                        if (IsImmediateReapplyMode)
                        {
                            await EnforceActiveConnectionPoliciesAsync("schedule/rule change", token).ConfigureAwait(false);
                        }
                        else
                        {
                            await EnforceBlockedActiveConnectionsOnlyAsync("schedule/BlockOverlay check", token).ConfigureAwait(false);
                        }
                    }
                    catch (OperationCanceledException) { break; }
                    catch (Exception ex) { _logger.Debug("Proxy", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"ScheduleEnforcer iteration warning: {ex.Message}")); }
                }
            }, token);
        }

        private readonly record struct ProcessIdentity(int Pid, string Name, string Path, ImageSource? Icon = null, string? FailureReason = null);

        private Task EnforceActiveConnectionPoliciesAsync(string reason, CancellationToken token = default) =>
            EnforceActiveConnectionsAsync(reason, blockOnly: false, token);

        private Task EnforceBlockedActiveConnectionsOnlyAsync(string reason, CancellationToken token = default) =>
            EnforceActiveConnectionsAsync(reason, blockOnly: true, token);

        private async Task EnforceActiveConnectionsAsync(string reason, bool blockOnly, CancellationToken token)
        {
            foreach (var kvp in _activeClients)
            {
                var ctx = kvp.Value;
                if (!TryGetActiveConnectionPolicyTarget(ctx, out string appForPolicy, out string host)) continue;

                var decision = await ResolveActionWithReasonAsync(
                    appForPolicy, host, ctx.TargetPort, ctx.Protocol, ctx.Pid, token, ctx.ResolvedDirectAddresses).ConfigureAwait(false);
                bool shouldTerminate = blockOnly
                    ? decision.Action == RuleAction.Block
                    : ShouldTerminateConnection(ctx, (decision.Action, decision.Proxy, decision.BlockDir));
                if (!shouldTerminate) continue;

                string prefix = blockOnly ? "Terminating blocked active connection" : "Terminating active connection";
                _logger.Debug("Schedule", $"{prefix} {ctx.AppName} -> {host} due to {reason}.");
                ctx.Cts?.Cancel();
                ForceClose(ctx.Client);
                ForceClose(ctx.Remote);
            }
        }

        private static bool TryGetActiveConnectionPolicyTarget(ClientContext ctx, out string appForPolicy, out string host)
        {
            appForPolicy = !string.IsNullOrWhiteSpace(ctx.AppId) ? ctx.AppId : ctx.AppName;
            host = ctx.Host;
            return !string.IsNullOrEmpty(appForPolicy) && !string.IsNullOrEmpty(host);
        }

        private static bool ShouldTerminateConnection(ClientContext ctx, (RuleAction Action, ProxyItem? Proxy, BlockDirection BlockDir) decision)
        {
            if (decision.Action == RuleAction.Block) return true;
            if (decision.Action != ctx.InitialAction) return true;
            if (decision.Action == RuleAction.Proxy && decision.Proxy?.Id != ctx.InitialProxyId) return true;
            return false;
        }

        private static string BuildRoutingFingerprint(AppConfig config, List<ProxyItem> proxies, List<TrafficRule> blackRules, List<TrafficRule> whiteRules)
        {
            var sb = new StringBuilder(8192);
            sb.Append("mode=").Append(config.CurrentMode).Append('|');
            sb.Append("main=").Append(config.DefaultProxyProfileId ?? config.BlackListSelectedProxyId?.ToString() ?? "").Append('|');
            sb.Append("webrtc=").Append(config.IsWebRtcBlockingEnabled).Append('|');
            sb.Append("tun=").Append(config.IsTunMode).Append('|');
            sb.Append("proxies=").Append(proxies.Count).Append('|');

            foreach (var p in proxies.OrderBy(p => p.Id, StringComparer.Ordinal))
            {
                sb.Append(p.Id).Append(';')
                  .Append(p.IpAddress).Append(';')
                  .Append(p.Port).Append(';')
                  .Append(p.IsEnabled).Append(';')
                  .Append(p.Type).Append(';')
                  .Append(p.Username ?? "").Append(';')
                  .Append(p.Password ?? "").Append(';')
                  .Append(p.UseTls).Append(';')
                  .Append(p.UseSsl).Append('|');
            }

            AppendRulesFingerprint(sb, "black", blackRules);
            AppendRulesFingerprint(sb, "white", whiteRules);

            return sb.ToString();
        }

        private static void AppendRulesFingerprint(StringBuilder sb, string prefix, List<TrafficRule> rules)
        {
            sb.Append(prefix).Append('=').Append(rules.Count).Append('|');
            for (int i = 0; i < rules.Count; i++)
            {
                var r = rules[i];
                sb.Append(r.IsEnabled).Append(';')
                  .Append(r.Action).Append(';')
                  .Append(r.BlockDirection).Append(';')
                  .Append(r.ProxyId ?? "").Append(';')
                  .Append(r.IsScheduleEnabled).Append(';')
                  .Append(r.ScheduleStart?.Ticks ?? -1).Append(';')
                  .Append(r.ScheduleEnd?.Ticks ?? -1).Append(';');

                if (r.ScheduleDays != null && r.ScheduleDays.Length > 0)
                {
                    for (int d = 0; d < r.ScheduleDays.Length; d++)
                    {
                        sb.Append((int)r.ScheduleDays[d]).Append(',');
                    }
                }

                sb.Append(';');

                if (r.TargetApps != null && r.TargetApps.Count > 0)
                {
                    for (int a = 0; a < r.TargetApps.Count; a++)
                    {
                        sb.Append(r.TargetApps[a]).Append(',');
                    }
                }

                sb.Append(';');

                if (r.TargetHosts != null && r.TargetHosts.Count > 0)
                {
                    for (int h = 0; h < r.TargetHosts.Count; h++)
                    {
                        sb.Append(r.TargetHosts[h]).Append(',');
                    }
                }

                sb.Append('|');
            }
        }

        public void Stop()
        {
            _isRunning = false;
            _scheduleEnforcerCts?.Cancel();
            _processMonitor.Stop();
            DisconnectAllClients();
            try { _listener?.Stop(); }
            catch (Exception ex) { _logger.Debug("Proxy", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"Listener stop warning: {ex.Message}")); }

            if (EnableSystemProxyManagement)
            {
                // Restoration is ownership-aware, so it is always safe and also cleans
                // up a proxy left behind while switching between normal and TUN modes.
                SystemProxyHelper.RestoreSystemProxy();
            }

            _logger.Info("Proxy", "Proxy stopped");
        }

        public void EnforceSystemProxy()
        {
            if (!_isRunning || !EnableSystemProxyManagement) return;

            if (_isSystemProxyEnabled)
            {
                SystemProxyHelper.EnforceSystemProxy("127.0.0.1", ListeningPort);
            }
        }

        private async Task AcceptClientsLoop()
        {
            while (_isRunning)
            {
                bool limiterAcquired = false;
                try
                {
                    await _connectionLimiter.WaitAsync();
                    limiterAcquired = true;

                    var client = await _listener.AcceptTcpClientAsync();
                    limiterAcquired = false; // Ownership transferred to worker task
                    var earlyRemoteEp = client.Client.RemoteEndPoint as IPEndPoint;
                    var earlyLocalEp = client.Client.LocalEndPoint as IPEndPoint;
                    // Start only the socket-table PID lookup on accept; process/icon inspection runs inside the worker task.
                    Task<SystemProxyHelper.PidLookupResult>? earlyPidTask = PidLookupOverride == null
                        ? SystemProxyHelper.ResolvePidByEndpointAsync(earlyRemoteEp, earlyLocalEp).AsTask()
                        : null;
                    _ = Task.Run(async () =>
                    {
                        try
                        {
                            await HandleClientAsync(client, earlyPidTask);
                        }
                        finally
                        {
                            _connectionLimiter.Release();
                        }
                    });
                }
                catch (Exception ex)
                {
                    if (limiterAcquired)
                    {
                        _connectionLimiter.Release();
                    }
                    if (!_isRunning) break;
                    _logger.Warning("Proxy", $"AcceptClientsLoop error: {ex.Message}");
                    await Task.Delay(100);
                }
            }
        }

        private async Task<(byte[] Buffer, int Length, string HeaderStr)> ReadHeaderAsync(NetworkStream stream, CancellationToken token)
        {
            byte[] buffer = ArrayPool<byte>.Shared.Rent(MaxHeaderSize);
            int totalBytesRead = 0;
            int headerEndIndex = -1;
            using var headerTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(token);
            headerTimeoutCts.CancelAfter(TimeSpan.FromSeconds(15));
            CancellationToken readToken = headerTimeoutCts.Token;

            try
            {
                while (totalBytesRead < MaxHeaderSize)
                {
                    int bytesRead = await stream.ReadAsync(buffer, totalBytesRead, buffer.Length - totalBytesRead, readToken);
                    if (bytesRead == 0) break;

                    totalBytesRead += bytesRead;

                    // SOCKS5 Detection - return immediately if first byte is 0x05
                    if (totalBytesRead > 0 && buffer[0] == 0x05)
                    {
                        break;
                    }

                    int searchStart = Math.Max(0, totalBytesRead - bytesRead - 3);
                    headerEndIndex = FindHeaderEnd(buffer, searchStart, totalBytesRead);

                    if (headerEndIndex != -1)
                    {
                        break;
                    }
                }
            }
            catch
            {
                ArrayPool<byte>.Shared.Return(buffer);
                throw;
            }

            if (headerEndIndex != -1 || totalBytesRead > 0)
            {
                string headerStr = Encoding.ASCII.GetString(buffer, 0, totalBytesRead);
                byte[] exactBuffer = new byte[totalBytesRead];
                Buffer.BlockCopy(buffer, 0, exactBuffer, 0, totalBytesRead);
                ArrayPool<byte>.Shared.Return(buffer);
                return (exactBuffer, totalBytesRead, headerStr);
            }

            ArrayPool<byte>.Shared.Return(buffer);
            return (Array.Empty<byte>(), 0, "");
        }

        private int FindHeaderEnd(byte[] buffer, int start, int end)
        {
            for (int i = start; i <= end - 4; i++)
            {
                if (buffer[i] == 13 && buffer[i + 1] == 10 && buffer[i + 2] == 13 && buffer[i + 3] == 10)
                {
                    return i + 4;
                }
            }
            return -1;
        }

        private readonly ConcurrentDictionary<string, (DateTimeOffset ExpiresUtc, IPAddress[] Addresses)> _directDnsFallbackCache =
            new(StringComparer.OrdinalIgnoreCase);

        private async Task<TcpClient> CreateAndConnectTcpAsync(string host, int port, CancellationToken token, IPAddress[]? resolvedAddresses = null)
        {
            if (resolvedAddresses is { Length: > 0 })
            {
                IPAddress[] ordered = OrderAddressesPreferIPv4(resolvedAddresses);
                return await CreateAndConnectTcpCoreAsync(client => client.ConnectAsync(ordered, port, token), token).ConfigureAwait(false);
            }

            if (IPAddress.TryParse(host, out IPAddress? literalIp))
            {
                return await CreateAndConnectTcpCoreAsync(client => client.ConnectAsync(literalIp, port, token), token).ConfigureAwait(false);
            }

            IPAddress[]? resolved = null;
            try
            {
                resolved = DnsLookupOverride != null
                    ? await DnsLookupOverride(host, token).ConfigureAwait(false)
                    : await Dns.GetHostAddressesAsync(host, token).ConfigureAwait(false);
            }
            catch (SocketException)
            {
                // Fail closed: do not fall back to plaintext direct UDP:53 when DNS is managed by ProxyControl, DoH, or TUN mode.
                if (_isDohEnabled || _isTunMode || _dnsManagementMode == ProxyControl.Domain.DnsManagementMode.ProxyControl)
                {
                    throw;
                }

                // System dnscache failed (for example Windows DoH AllowFallbackToUdp=False blocked at WFP);
                // fall back to direct UDP:53 DNS query from ProxyControl.exe (permitted in Normal mode).
                resolved = await ResolveViaDirectUdpDnsAsync(host, token).ConfigureAwait(false);
            }

            if (resolved is { Length: > 0 })
            {
                DnsDomainCorrelationService.RecordHostnameAddresses(host, resolved, isExactForward: true);
                IPAddress[] ordered = OrderAddressesPreferIPv4(resolved);
                return await CreateAndConnectTcpCoreAsync(client => client.ConnectAsync(ordered, port, token), token).ConfigureAwait(false);
            }

            return await CreateAndConnectTcpCoreAsync(client => client.ConnectAsync(host, port, token), token).ConfigureAwait(false);
        }

        private async Task<IPAddress[]> ResolveViaDirectUdpDnsAsync(string host, CancellationToken token)
        {
            string key = host.Trim();
            if (string.IsNullOrEmpty(key)) return Array.Empty<IPAddress>();

            if (_directDnsFallbackCache.TryGetValue(key, out var cached) && DateTimeOffset.UtcNow < cached.ExpiresUtc)
            {
                return cached.Addresses;
            }

            var servers = new List<IPAddress>();
            try
            {
                foreach (var ni in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Loopback
                        || ni.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Tunnel) continue;
                    foreach (IPAddress dnsAddr in ni.GetIPProperties().DnsAddresses)
                    {
                        if (dnsAddr.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(dnsAddr) && !servers.Contains(dnsAddr))
                        {
                            servers.Add(dnsAddr);
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.Debug("DNS", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"NIC DNS enumeration skipped: {ex.Message}"));
            }

            foreach (string fallbackDns in new[] { "1.1.1.1", "8.8.8.8" })
            {
                if (IPAddress.TryParse(fallbackDns, out IPAddress? ip) && !servers.Contains(ip))
                {
                    servers.Add(ip);
                }
            }

            foreach (IPAddress dnsServer in servers.Take(3))
            {
                try
                {
                    IPAddress[] found = await QueryDnsUdpAsync(dnsServer, key, qType: 1, token).ConfigureAwait(false);
                    if (found.Length > 0)
                    {
                        if (_directDnsFallbackCache.Count >= 512)
                        {
                            _directDnsFallbackCache.Clear();
                        }
                        _directDnsFallbackCache[key] = (DateTimeOffset.UtcNow.AddSeconds(20), found);
                        return found;
                    }
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    _logger.Debug("DNS", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"Direct UDP DNS query via {dnsServer} failed for '{key}': {ex.Message}"));
                }
            }

            return Array.Empty<IPAddress>();
        }

        private static async Task<IPAddress[]> QueryDnsUdpAsync(IPAddress dnsServer, string hostname, ushort qType, CancellationToken token)
        {
            byte[] query = BuildDnsUdpQuery(hostname, qType);
            using var udp = new UdpClient(dnsServer.AddressFamily);
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeoutCts.CancelAfter(TimeSpan.FromMilliseconds(1500));

            await udp.SendAsync(query, new IPEndPoint(dnsServer, 53), timeoutCts.Token).ConfigureAwait(false);
            UdpReceiveResult response = await udp.ReceiveAsync(timeoutCts.Token).ConfigureAwait(false);
            return ParseDnsUdpAddresses(response.Buffer);
        }

        private static byte[] BuildDnsUdpQuery(string hostname, ushort qType)
        {
            var ms = new MemoryStream(128);
            ushort txId = (ushort)Random.Shared.Next(1, 65535);
            ms.WriteByte((byte)(txId >> 8));
            ms.WriteByte((byte)(txId & 0xFF));
            ms.Write(new byte[] { 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 });

            foreach (string label in hostname.TrimEnd('.').Split('.', StringSplitOptions.RemoveEmptyEntries))
            {
                byte[] labelBytes = Encoding.ASCII.GetBytes(label);
                ms.WriteByte((byte)Math.Min(63, labelBytes.Length));
                ms.Write(labelBytes, 0, Math.Min(63, labelBytes.Length));
            }
            ms.WriteByte(0);
            ms.WriteByte((byte)(qType >> 8));
            ms.WriteByte((byte)(qType & 0xFF));
            ms.WriteByte(0x00);
            ms.WriteByte(0x01); // IN
            return ms.ToArray();
        }

        private static IPAddress[] ParseDnsUdpAddresses(byte[] packet)
        {
            if (packet == null || packet.Length < 12) return Array.Empty<IPAddress>();
            int qdCount = (packet[4] << 8) | packet[5];
            int anCount = (packet[6] << 8) | packet[7];
            int offset = 12;

            static int SkipName(byte[] buf, int pos)
            {
                while (pos < buf.Length)
                {
                    byte len = buf[pos];
                    if (len == 0) return pos + 1;
                    if ((len & 0xC0) == 0xC0) return pos + 2;
                    pos += 1 + len;
                }
                return buf.Length;
            }

            for (int i = 0; i < qdCount && offset < packet.Length; i++)
            {
                offset = SkipName(packet, offset) + 4;
            }

            var results = new List<IPAddress>();
            for (int i = 0; i < anCount && offset + 10 <= packet.Length; i++)
            {
                offset = SkipName(packet, offset);
                if (offset + 10 > packet.Length) break;
                ushort rrType = (ushort)((packet[offset] << 8) | packet[offset + 1]);
                ushort rdLen = (ushort)((packet[offset + 8] << 8) | packet[offset + 9]);
                offset += 10;
                if (offset + rdLen > packet.Length) break;

                if (rrType == 1 && rdLen == 4)
                {
                    results.Add(new IPAddress(packet.AsSpan(offset, 4)));
                }
                else if (rrType == 28 && rdLen == 16)
                {
                    results.Add(new IPAddress(packet.AsSpan(offset, 16)));
                }
                offset += rdLen;
            }

            return results.ToArray();
        }

        private static IPAddress[] OrderAddressesPreferIPv4(IPAddress[] addresses) =>
            addresses.OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1).ToArray();

        private async Task<TcpClient> CreateAndConnectTcpCoreAsync(Func<TcpClient, ValueTask> connectAction, CancellationToken token)
        {
            TcpClient client = new TcpClient();
            ConfigureTcpClient(client);
            try
            {
                await connectAction(client);
                return client;
            }
            catch (Exception ex) when (ex is SocketException || ex is IOException)
            {
                SafeClose(client);
                if (token.IsCancellationRequested) throw;
                // 2.2 Fast Retry: 1 retry after 250ms
                await Task.Delay(250, token);
                TcpClient retryClient = new TcpClient();
                ConfigureTcpClient(retryClient);
                try
                {
                    await connectAction(retryClient);
                    return retryClient;
                }
                catch
                {
                    SafeClose(retryClient);
                    throw;
                }
            }
            catch
            {
                SafeClose(client);
                throw;
            }
        }

        private async Task<TcpClient> CreateAndConnectSocks5Async(ProxyItem proxy, string targetHost, int targetPort, CancellationToken token)
        {
            TcpClient client = new TcpClient();
            ConfigureTcpClient(client);
            try
            {
                await Socks5Client.ConnectAsync(client, proxy, targetHost, targetPort, token);
                return client;
            }
            catch (Exception ex) when (ex is SocketException || ex is IOException)
            {
                SafeClose(client);
                if (token.IsCancellationRequested) throw;
                // 2.2 Fast Retry: 1 retry after 250ms
                await Task.Delay(250, token);
                TcpClient retryClient = new TcpClient();
                ConfigureTcpClient(retryClient);
                try
                {
                    await Socks5Client.ConnectAsync(retryClient, proxy, targetHost, targetPort, token);
                    return retryClient;
                }
                catch
                {
                    SafeClose(retryClient);
                    throw;
                }
            }
            catch
            {
                SafeClose(client);
                throw;
            }
        }

        private static async Task SendHttpErrorResponseAsync(NetworkStream clientStream, int statusCode, string statusText, string message, CancellationToken token)
        {
            try
            {
                byte[] body = Encoding.UTF8.GetBytes($"{statusCode} {statusText}\r\n\r\n{message}\r\n");
                string responseHeader = $"HTTP/1.1 {statusCode} {statusText}\r\n" +
                                       $"Content-Type: text/plain; charset=utf-8\r\n" +
                                       $"Content-Length: {body.Length}\r\n" +
                                       "Connection: close\r\n\r\n";
                byte[] headerBytes = Encoding.ASCII.GetBytes(responseHeader);
                await clientStream.WriteAsync(headerBytes, 0, headerBytes.Length, token);
                await clientStream.WriteAsync(body, 0, body.Length, token);
                await clientStream.FlushAsync(token);
            }
            catch (Exception ex) { AppLoggerService.Instance.Debug("Proxy", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"WriteErrorResponse skipped: {ex.Message}")); }
        }

        private async Task HandleClientAsync(
            TcpClient client,
            Task<SystemProxyHelper.PidLookupResult>? preStartedPidTask = null)
        {
            Guid connectionId = Guid.NewGuid();
            var ctx = new ClientContext { Client = client, Cts = new CancellationTokenSource(), AppName = "", Host = "" };
            _activeClients.TryAdd(connectionId, ctx);

            ConnectionHistoryItem? historyItem = null;
            NetworkStream? clientStream = null;
            string targetHost = string.Empty;
            int targetPort = 0;
            bool isConnectMethod = false;
            bool tunnelEstablished = false;
            bool tunnelErrorLogged = false;
            string processName = string.Empty;
            string processPath = string.Empty;
            ImageSource? icon = null;
            string? flagUrl = null;
            string? resolvedDomain = null;
            bool isExactForward = false;

            try
            {
                ConfigureTcpClient(client);
                clientStream = client.GetStream();

                var remoteEp = client.Client.RemoteEndPoint as IPEndPoint;
                var localEp = client.Client.LocalEndPoint as IPEndPoint;
                // PID table lookup and icon extraction run concurrently with header I/O without blocking accept loop.
                var identityTask = GetProcessIdentityAsync(remoteEp, localEp, preStartedPidTask);
                var headerData = await ReadHeaderAsync(clientStream, ctx.Cts.Token);
                byte[] buffer = headerData.Buffer;
                int bytesRead = headerData.Length;
                string headerStr = headerData.HeaderStr;
                ProcessIdentity identity = await identityTask;
                int pid = identity.Pid;
                processName = identity.Name;
                processPath = identity.Path;
                icon = identity.Icon;
                string? identityFailureReason = identity.FailureReason;

                if (bytesRead == 0) return;

                if (bytesRead > 0 && buffer[0] == 0x05)
                {
                    // SOCKS5 detected (from TUN/sing-box or local SOCKS5 client)
                    await HandleSocks5ServerAsync(clientStream, buffer, bytesRead, client, identity, ctx, ctx.Cts.Token);
                    return;
                }

                if (!TryGetTargetHost(headerStr, out targetHost, out targetPort, out isConnectMethod))
                {
                    return;
                }

                string appIdForPolicy = GetEffectivePolicyAppId(processName, processPath);
                if (AllowHeaderAppOverride && TryExtractHeaderAppOverride(headerStr, out string headerApp))
                {
                    appIdForPolicy = headerApp;
                    processName = Path.IsPathRooted(headerApp) ? Path.GetFileName(headerApp) : headerApp;
                    if (pid <= 0 && !string.Equals(headerApp, "Unknown", StringComparison.OrdinalIgnoreCase))
                    {
                        // In test harnesses where native socket PID lookup is unavailable (returns 0),
                        // an explicit non-Unknown X-ProxyControl-App header supplies the test process identity.
                        pid = AssumedKnownPid;
                        identityFailureReason = null;
                    }
                    else if (!string.Equals(headerApp, "Unknown", StringComparison.OrdinalIgnoreCase))
                    {
                        identityFailureReason = null;
                    }
                }

                string protocolName = isConnectMethod ? "HTTPS" : "HTTP";
                var decision = await ResolveActionWithReasonAsync(
                    appIdForPolicy,
                    targetHost,
                    targetPort,
                    protocolName,
                    pid,
                    ctx.Cts.Token,
                    identityFailureReason: identityFailureReason);
                ctx.AppId = appIdForPolicy;
                ctx.AppName = processName;
                ctx.Host = targetHost;
                ctx.TargetPort = targetPort;
                ctx.Protocol = protocolName;
                ctx.ResolvedDirectAddresses = decision.ResolvedDirectAddresses;
                ctx.Pid = pid;
                ctx.InitialAction = decision.Action;
                ctx.InitialProxyId = decision.Proxy?.Id;

                string logResult = "Direct";
                string logColor = "#AAAAAA";

                if (decision.Action == RuleAction.Block)
                {
                    if (decision.BlockDir == BlockDirection.Both)
                    {
                        logResult = string.IsNullOrEmpty(decision.ReasonCode) ? "BLOCKED" : $"BLOCKED ({decision.ReasonCode})";
                        logColor = "#FF5555";
                    }
                    else
                    {
                        logResult = $"Block {decision.BlockDir}";
                        logColor = "#FFAA55";
                    }
                }
                else if (decision.Proxy != null)
                {
                    logResult = $"Proxy: {decision.Proxy.Name}";
                    logColor = "#55FF55";
                }

                if (decision.Proxy != null && !string.IsNullOrEmpty(decision.Proxy.CountryCode))
                {
                    flagUrl = $"https://flagcdn.com/w40/{decision.Proxy.CountryCode.ToLower()}.png";
                }
                if (IPAddress.TryParse(targetHost, out _))
                {
                    resolvedDomain = DnsDomainCorrelationService.ResolveDomainOrQueueLookup(targetHost, out isExactForward);
                }
                else
                {
                    if (decision.ResolvedDirectAddresses is { Length: > 0 })
                    {
                        DnsDomainCorrelationService.RecordHostnameAddresses(targetHost, decision.ResolvedDirectAddresses, isExactForward: true);
                    }
                    else
                    {
                        DnsDomainCorrelationService.WarmHostnameInBackground(targetHost);
                    }
                }

                string details = decision.Proxy != null ? $"{decision.Proxy.Name} ({decision.Proxy.Endpoint})" : "";
                historyItem = _trafficMonitor.CreateConnectionItem(processName, icon, targetHost, logResult, details, flagUrl, logColor);
                if (historyItem != null && !string.IsNullOrWhiteSpace(resolvedDomain))
                {
                    historyItem.ResolvedDomain = resolvedDomain;
                }

                void EmitConnectionLog(string resultText, string colorHex, string? blockReasonText)
                {
                    OnConnectionLog?.Invoke(new ConnectionLog
                    {
                        ProcessName = processName,
                        ProcessPath = processPath,
                        Host = targetHost,
                        ResolvedDomain = resolvedDomain,
                        IsExactForwardDomain = isExactForward,
                        Result = resultText,
                        Color = colorHex,
                        AppIcon = icon,
                        CountryFlagUrl = flagUrl,
                        Type = isConnectMethod ? TrafficType.HTTPS : TrafficType.TCP,
                        BlockReason = blockReasonText
                    });
                }

                // Enhanced logging
                _logger.Debug("Proxy", $"[{processName}] → {targetHost}:{targetPort} ({(isConnectMethod ? "HTTPS" : "HTTP")}) = {logResult}");
                if (decision.Proxy != null)
                    _logger.Debug("Proxy", $"  ↳ Routing via {decision.Proxy.Name} [{decision.Proxy.Type}]: {decision.Proxy.Endpoint} ({decision.Proxy.CountryCode ?? "?"})");

                if (decision.Action == RuleAction.Block)
                {
                    EmitConnectionLog(logResult, logColor, decision.Explanation);
                    string reasonText = !string.IsNullOrWhiteSpace(decision.ReasonCode)
                        ? $"Blocked by policy ({decision.ReasonCode}): {decision.Explanation}"
                        : $"Blocked by policy for {targetHost}:{targetPort}.";
                    await SendHttpErrorResponseAsync(clientStream, 403, "Forbidden", reasonText, ctx.Cts.Token).ConfigureAwait(false);
                    return;
                }

                TunnelLogContext? tunnelLogCtx = historyItem != null || !string.IsNullOrEmpty(targetHost)
                    ? new TunnelLogContext(
                        historyItem,
                        processName,
                        processPath,
                        targetHost,
                        targetPort,
                        resolvedDomain,
                        isExactForward,
                        icon,
                        flagUrl,
                        isConnectMethod ? TrafficType.HTTPS : TrafficType.TCP,
                        "Proxy")
                    : null;

                ProxyItem? targetProxy = decision.Proxy;
                TcpClient? remoteServer = null;
                long initialBytesDown = 0;

                try
                {
                    if (targetProxy != null)
                    {
                        if (targetProxy.Type == ProxyType.Socks5)
                        {
                            remoteServer = await CreateAndConnectSocks5Async(targetProxy, targetHost, targetPort, ctx.Cts.Token);
                            ctx.Remote = remoteServer;
                            Stream remoteStream = remoteServer.GetStream();

                            if (isConnectMethod)
                            {
                                byte[] ok = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                                await clientStream.WriteAsync(ok, 0, ok.Length, ctx.Cts.Token);
                                tunnelEstablished = true;
                            }
                            else
                            {
                                if (decision.BlockDir != BlockDirection.Outbound)
                                {
                                    await remoteStream.WriteAsync(buffer, 0, bytesRead, ctx.Cts.Token);
                                    if (historyItem != null)
                                    {
                                        historyItem.BytesUp += bytesRead;
                                        _trafficMonitor.AddLiveTraffic(processName, bytesRead, false);
                                    }
                                }
                                tunnelEstablished = true;
                            }
                            EmitConnectionLog(logResult, logColor, decision.Action == RuleAction.Block ? decision.Explanation : null);
                            tunnelErrorLogged = await BridgeAndRecordFailureAsync(clientStream, remoteStream, tunnelLogCtx, decision.BlockDir, ctx.Cts.Token, initialBytesDown);
                        }
                        else // HTTP Proxy
                        {
                            remoteServer = await CreateAndConnectTcpAsync(targetProxy.IpAddress, targetProxy.Port, ctx.Cts.Token);
                            ctx.Remote = remoteServer;
                            Stream remoteStream = remoteServer.GetStream();

                            SslStream? sslStream = null;
                            try
                            {
                                if (targetProxy.UseTls || targetProxy.UseSsl)
                                {
                                    sslStream = new SslStream(remoteStream, false, ProxyTlsValidator.Validate);
                                    using var tlsCts = CancellationTokenSource.CreateLinkedTokenSource(ctx.Cts.Token);
                                    tlsCts.CancelAfter(TimeSpan.FromSeconds(10));
                                    await sslStream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                                    {
                                        TargetHost = targetProxy.IpAddress
                                    }, tlsCts.Token);
                                    remoteStream = sslStream;
                                }

                                byte[]? leftover = await EstablishHttpConnectTunnelAsync(
                                    remoteStream,
                                    targetHost,
                                    targetPort,
                                    targetProxy.Username,
                                    targetProxy.Password,
                                    ctx.Cts.Token);

                                if (isConnectMethod)
                                {
                                    byte[] ok = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                                    await clientStream.WriteAsync(ok, 0, ok.Length, ctx.Cts.Token);
                                    tunnelEstablished = true;
                                }
                                else
                                {
                                    if (decision.BlockDir != BlockDirection.Outbound)
                                    {
                                        await remoteStream.WriteAsync(buffer, 0, bytesRead, ctx.Cts.Token);
                                        if (historyItem != null)
                                        {
                                            historyItem.BytesUp += bytesRead;
                                            _trafficMonitor.AddLiveTraffic(processName, bytesRead, false);
                                        }
                                    }
                                    tunnelEstablished = true;
                                }

                                if (leftover is { Length: > 0 } && decision.BlockDir != BlockDirection.Inbound)
                                {
                                    await clientStream.WriteAsync(leftover, 0, leftover.Length, ctx.Cts.Token);
                                    initialBytesDown += leftover.Length;
                                    _trafficMonitor.AddLiveTraffic(processName, leftover.Length, true);
                                    if (historyItem != null)
                                    {
                                        historyItem.BytesDown += leftover.Length;
                                    }
                                }

                                EmitConnectionLog(logResult, logColor, decision.Action == RuleAction.Block ? decision.Explanation : null);
                                tunnelErrorLogged = await BridgeAndRecordFailureAsync(clientStream, remoteStream, tunnelLogCtx, decision.BlockDir, ctx.Cts.Token, initialBytesDown);
                            }
                            finally
                            {
                                sslStream?.Dispose();
                            }
                        }
                    }
                    else
                    {
                        remoteServer = await CreateAndConnectTcpAsync(targetHost, targetPort, ctx.Cts.Token, decision.ResolvedDirectAddresses);
                        ctx.Remote = remoteServer;
                        var remoteStream = remoteServer.GetStream();

                        if (isConnectMethod)
                        {
                            byte[] ok = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                            await clientStream.WriteAsync(ok, 0, ok.Length, ctx.Cts.Token);
                            tunnelEstablished = true;
                        }
                        else
                        {
                            if (decision.BlockDir != BlockDirection.Outbound)
                            {
                                await remoteStream.WriteAsync(buffer, 0, bytesRead, ctx.Cts.Token);
                                if (historyItem != null)
                                {
                                    historyItem.BytesUp += bytesRead;
                                    _trafficMonitor.AddLiveTraffic(processName, bytesRead, false);
                                }
                            }
                            tunnelEstablished = true;
                        }
                        EmitConnectionLog(logResult, logColor, decision.Action == RuleAction.Block ? decision.Explanation : null);
                        if (clientStream != null)
                        {
                            tunnelErrorLogged = await BridgeAndRecordFailureAsync(clientStream, remoteStream, tunnelLogCtx, decision.BlockDir, ctx.Cts.Token, initialBytesDown);
                        }
                    }
                }
                catch (Exception connectEx) when (!tunnelEstablished)
                {
                    int statusCode = (connectEx is TimeoutException || (connectEx is OperationCanceledException && ctx.Cts.IsCancellationRequested))
                        ? 504
                        : 502;
                    string failedResult = $"Failed ({statusCode}): {connectEx.Message}";
                    if (historyItem != null)
                    {
                        historyItem.Status = $"Failed ({statusCode})";
                        historyItem.Color = "#FF5555";
                        historyItem.Details = connectEx.Message;
                    }
                    EmitConnectionLog(failedResult, "#FF5555", connectEx.Message);
                    throw;
                }
            }
            catch (Exception ex)
            {
                if (tunnelEstablished)
                {
                    if (!tunnelErrorLogged)
                    {
                        var ctxForLog = new TunnelLogContext(
                            historyItem,
                            processName,
                            processPath,
                            targetHost,
                            targetPort,
                            resolvedDomain,
                            isExactForward,
                            icon,
                            flagUrl,
                            isConnectMethod ? TrafficType.HTTPS : TrafficType.TCP,
                            "Proxy");
                        RecordTunnelFailure(ctxForLog, new TunnelFailure("Failed (Tunnel Error)", ex.Message));
                    }
                }
                else
                {
                    if (!string.IsNullOrEmpty(targetHost))
                    {
                        _logger.Warning("Proxy", $"Connection to {targetHost}:{targetPort} failed: {ex.Message}");
                    }
                    if (clientStream != null)
                    {
                        // 2.1 Send HTTP 504 / 502 Bad Gateway response to client
                        if (ex is TimeoutException || (ex is OperationCanceledException && ctx.Cts.IsCancellationRequested))
                        {
                            await SendHttpErrorResponseAsync(clientStream, 504, "Gateway Timeout", $"ProxyControl: Gateway Timeout while connecting to {targetHost}:{targetPort}.", CancellationToken.None);
                        }
                        else
                        {
                            await SendHttpErrorResponseAsync(clientStream, 502, "Bad Gateway", $"ProxyControl: Bad Gateway ({ex.Message}) while connecting to {targetHost}:{targetPort}.", CancellationToken.None);
                        }
                    }
                }
            }
            finally
            {
                if (historyItem != null) _trafficMonitor.CompleteConnection(historyItem);
                _activeClients.TryRemove(connectionId, out _);
                SafeClose(client);
                SafeClose(ctx.Remote);
                ctx.Cts?.Dispose();
            }
        }

        private ProxyControl.Domain.ProcessIdentityResult ResolveProcessIdentityDetailed(int pid)
        {
            if (pid <= 0)
            {
                return new ProxyControl.Domain.ProcessIdentityResult("Unknown", string.Empty, $"InvalidOrZeroPid(pid={pid})");
            }

            if (ProcessIdentityOverride != null)
            {
                var overridden = ProcessIdentityOverride(pid);
                string name = string.IsNullOrWhiteSpace(overridden.Name) ? "Unknown" : overridden.Name.Trim();
                string path = string.IsNullOrWhiteSpace(overridden.Path) ? string.Empty : overridden.Path.Trim();
                string? reason = string.Equals(name, "Unknown", StringComparison.OrdinalIgnoreCase)
                    ? $"ProcessIdentityOverrideReturnedUnknown(pid={pid})"
                    : null;
                return new ProxyControl.Domain.ProcessIdentityResult(name, path, reason);
            }

            return _processMonitor.ResolveProcessIdentityDetailed(pid);
        }

        private static string GetEffectivePolicyAppId(string processName, string processPath) =>
            !string.IsNullOrWhiteSpace(processPath) ? processPath : processName;

        private async Task<ProcessIdentity> GetProcessIdentityAsync(
            IPEndPoint? clientRemoteEndPoint,
            IPEndPoint? proxyLocalEndPoint,
            Task<SystemProxyHelper.PidLookupResult>? preStartedPidTask = null)
        {
            int clientPort = clientRemoteEndPoint?.Port ?? 0;
            int pid;
            string? pidFailureReason = null;
            if (PidLookupOverride != null)
            {
                pid = await PidLookupOverride(clientPort).ConfigureAwait(false);
                if (pid <= 0)
                {
                    pidFailureReason = $"PidLookupOverrideReturnedZero(port={clientPort})";
                }
            }
            else
            {
                SystemProxyHelper.PidLookupResult pidRes = preStartedPidTask != null
                    ? await preStartedPidTask.ConfigureAwait(false)
                    : await SystemProxyHelper.ResolvePidByEndpointAsync(clientRemoteEndPoint, proxyLocalEndPoint).ConfigureAwait(false);
                pid = pidRes.Pid;
                pidFailureReason = pidRes.FailureReason;
            }

            ProxyControl.Domain.ProcessIdentityResult procIdentity = ResolveProcessIdentityDetailed(pid);
            string? failureReason = pid <= 0 ? (pidFailureReason ?? procIdentity.FailureReason) : procIdentity.FailureReason;

            ImageSource? icon = null;
            try
            {
                icon = !string.IsNullOrEmpty(procIdentity.FullPath)
                    ? IconHelper.GetIconByPath(procIdentity.FullPath, procIdentity.Name)
                    : IconHelper.GetIconByProcessName(procIdentity.Name);
            }
            catch (Exception ex) { _logger.Debug("Proxy", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"Icon lookup skipped for '{procIdentity.Name}': {ex.Message}")); }
            return new ProcessIdentity(pid, procIdentity.Name, procIdentity.FullPath, icon, failureReason);
        }

        private readonly record struct CopyOutcome(long BytesCopied, Exception? Error, bool IsDestinationError, bool WasCanceled);
        private readonly record struct TunnelFailure(string Status, string Reason);
        private readonly record struct TunnelLogContext(
            ConnectionHistoryItem? HistoryItem,
            string ProcessName,
            string ProcessPath,
            string TargetHost,
            int TargetPort,
            string? ResolvedDomain,
            bool IsExactForward,
            ImageSource? Icon,
            string? FlagUrl,
            TrafficType TrafficType,
            string LogSource);

        private async Task<bool> BridgeAndRecordFailureAsync(
            NetworkStream clientStream,
            Stream remoteStream,
            TunnelLogContext? tunnelLogCtx,
            BlockDirection blockDir,
            CancellationToken token,
            long initialBytesDown = 0)
        {
            string processName = tunnelLogCtx?.ProcessName ?? string.Empty;
            ConnectionHistoryItem? historyItem = tunnelLogCtx?.HistoryItem;
            TunnelFailure? failure = await BridgeStreams(clientStream, remoteStream, processName, historyItem, blockDir, token, initialBytesDown);
            if (failure is { } f && tunnelLogCtx is { } ctx)
            {
                RecordTunnelFailure(ctx, f);
                return true;
            }
            return false;
        }

        private void RecordTunnelFailure(TunnelLogContext ctx, TunnelFailure failure)
        {
            if (ctx.HistoryItem != null)
            {
                ctx.HistoryItem.Status = failure.Status;
                ctx.HistoryItem.Color = "#FF5555";
                ctx.HistoryItem.Details = failure.Reason;
            }
            _logger.Warning(ctx.LogSource, ProxyControl.Diagnostics.SecretSanitizer.Sanitize(
                $"Tunnel to {ctx.TargetHost}:{ctx.TargetPort} failed after establishment ({failure.Status}): {failure.Reason}"));
            OnConnectionLog?.Invoke(new ConnectionLog
            {
                Time = DateTime.Now.ToString("HH:mm:ss"),
                ProcessName = ctx.ProcessName,
                ProcessPath = ctx.ProcessPath,
                Host = ctx.TargetHost,
                ResolvedDomain = ctx.ResolvedDomain,
                IsExactForwardDomain = ctx.IsExactForward,
                Result = $"Failed: {failure.Reason}",
                Color = "#FF5555",
                AppIcon = ctx.Icon,
                CountryFlagUrl = ctx.FlagUrl,
                Type = ctx.TrafficType,
                BlockReason = failure.Reason
            });
        }

        private sealed class BridgeWatchdogEntry
        {
            public long LastActivityTicks;
            public readonly long IdleTimeoutMs;
            public readonly CancellationTokenSource Cts;
            public int TimedOut;

            public BridgeWatchdogEntry(long initialActivityTicks, long idleTimeoutMs, CancellationTokenSource cts)
            {
                LastActivityTicks = initialActivityTicks;
                IdleTimeoutMs = idleTimeoutMs;
                Cts = cts;
            }
        }

        private static readonly ConcurrentDictionary<long, BridgeWatchdogEntry> ActiveBridgeWatchdogs = new();
        private static readonly object BridgeWatchdogTimerSync = new();
        private static readonly TimeSpan BridgeWatchdogScanInterval = TimeSpan.FromSeconds(1);
        private static Timer? _sharedBridgeWatchdogTimer;
        private static long _nextBridgeWatchdogId;

        private static long RegisterBridgeWatchdog(BridgeWatchdogEntry entry)
        {
            long id = Interlocked.Increment(ref _nextBridgeWatchdogId);
            ActiveBridgeWatchdogs[id] = entry;
            lock (BridgeWatchdogTimerSync)
            {
                _sharedBridgeWatchdogTimer ??= new Timer(
                    ScanBridgeWatchdogs,
                    null,
                    Timeout.InfiniteTimeSpan,
                    Timeout.InfiniteTimeSpan);
                if (ActiveBridgeWatchdogs.Count == 1)
                {
                    _sharedBridgeWatchdogTimer.Change(BridgeWatchdogScanInterval, BridgeWatchdogScanInterval);
                }
            }
            return id;
        }

        private static void UnregisterBridgeWatchdog(long id)
        {
            ActiveBridgeWatchdogs.TryRemove(id, out _);
            if (ActiveBridgeWatchdogs.IsEmpty)
            {
                lock (BridgeWatchdogTimerSync)
                {
                    if (ActiveBridgeWatchdogs.IsEmpty)
                    {
                        _sharedBridgeWatchdogTimer?.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
                    }
                }
            }
        }

        private static void ScanBridgeWatchdogs(object? state)
        {
            long now = Environment.TickCount64;
            foreach (var kvp in ActiveBridgeWatchdogs)
            {
                BridgeWatchdogEntry entry = kvp.Value;
                long elapsedMs = now - Interlocked.Read(ref entry.LastActivityTicks);
                if (elapsedMs >= entry.IdleTimeoutMs)
                {
                    if (Interlocked.Exchange(ref entry.TimedOut, 1) == 0)
                    {
                        try
                        {
                            entry.Cts.Cancel();
                        }
                        catch (ObjectDisposedException)
                        {
                        }
                    }
                    UnregisterBridgeWatchdog(kvp.Key);
                }
            }
        }

        private async Task<TunnelFailure?> BridgeStreams(
            NetworkStream clientStream,
            Stream remoteStream,
            string processName,
            ConnectionHistoryItem? historyItem,
            BlockDirection blockDir,
            CancellationToken token,
            long initialBytesDown = 0,
            TimeSpan? idleTimeout = null)
        {
            TimeSpan effectiveIdleTimeout = idleTimeout ?? DefaultBridgeIdleTimeout;
            using var bridgeCts = CancellationTokenSource.CreateLinkedTokenSource(token);
            CancellationToken bridgeToken = bridgeCts.Token;

            long lastActivityTicks = Environment.TickCount64;
            long idleTimeoutMs = (long)Math.Max(1, effectiveIdleTimeout.TotalMilliseconds);

            BridgeWatchdogEntry? watchdogEntry = null;
            long watchdogId = 0;
            Action? onActivity = null;
            if (effectiveIdleTimeout > TimeSpan.Zero && effectiveIdleTimeout != Timeout.InfiniteTimeSpan)
            {
                watchdogEntry = new BridgeWatchdogEntry(lastActivityTicks, idleTimeoutMs, bridgeCts);
                watchdogId = RegisterBridgeWatchdog(watchdogEntry);
                onActivity = () => Interlocked.Exchange(ref watchdogEntry.LastActivityTicks, Environment.TickCount64);
            }

            try
            {
                var uploadTask = (blockDir == BlockDirection.Outbound)
                    ? DiscardAsync(clientStream, bridgeToken, onActivity)
                    : CopyAndTrackAsync(clientStream, remoteStream, processName, isDownload: false, historyItem, bridgeToken, onActivity);

                var downloadTask = (blockDir == BlockDirection.Inbound)
                    ? DiscardAsync(remoteStream, bridgeToken, onActivity)
                    : CopyAndTrackAsync(remoteStream, clientStream, processName, isDownload: true, historyItem, bridgeToken, onActivity);

                Task<CopyOutcome> completed = await Task.WhenAny(uploadTask, downloadTask);
                bridgeCts.Cancel();
                CopyOutcome outcome = await completed;

                Task losingTask = ReferenceEquals(completed, uploadTask) ? downloadTask : uploadTask;
                try
                {
                    await losingTask.WaitAsync(TimeSpan.FromSeconds(2));
                }
                catch
                {
                    // Best-effort cancellation drain; socket close below will unblock any stuck read.
                }

                bool timedOut = watchdogEntry != null && Volatile.Read(ref watchdogEntry.TimedOut) != 0;
                if (token.IsCancellationRequested || timedOut || outcome.WasCanceled)
                {
                    return null;
                }

                if (ReferenceEquals(completed, downloadTask) && blockDir != BlockDirection.Inbound)
                {
                    if (outcome.Error != null && !outcome.IsDestinationError)
                    {
                        return new TunnelFailure("Failed (Upstream Error)", $"Upstream read error: {outcome.Error.Message}");
                    }
                    if (outcome.Error == null && outcome.BytesCopied == 0 && initialBytesDown == 0)
                    {
                        return new TunnelFailure("Failed (Empty Response)", "Upstream closed connection with 0 bytes received after tunnel was established.");
                    }
                }
                else if (ReferenceEquals(completed, uploadTask) && blockDir != BlockDirection.Outbound)
                {
                    if (outcome.Error != null && outcome.IsDestinationError)
                    {
                        return new TunnelFailure("Failed (Upstream Error)", $"Upstream write error: {outcome.Error.Message}");
                    }
                }

                return null;
            }
            finally
            {
                if (watchdogEntry != null)
                {
                    UnregisterBridgeWatchdog(watchdogId);
                }
            }
        }

        private async Task<CopyOutcome> DiscardAsync(Stream source, CancellationToken token, Action? onActivity = null)
        {
            byte[] buffer = ArrayPool<byte>.Shared.Rent(1024);
            try
            {
                while (await source.ReadAsync(buffer.AsMemory(), token) > 0)
                {
                    onActivity?.Invoke();
                }
                return new CopyOutcome(0, Error: null, IsDestinationError: false, WasCanceled: false);
            }
            catch (Exception ex)
            {
                _logger.Debug("Proxy", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"DiscardAsync stream read ended: {ex.Message}"));
                return new CopyOutcome(0, Error: ex, IsDestinationError: false, WasCanceled: token.IsCancellationRequested);
            }
            finally { ArrayPool<byte>.Shared.Return(buffer); }
        }

        private async Task<CopyOutcome> CopyAndTrackAsync(Stream source, Stream destination, string processName, bool isDownload, ConnectionHistoryItem? historyItem, CancellationToken token, Action? onActivity = null)
        {
            byte[] buffer = ArrayPool<byte>.Shared.Rent(BufferSize);
            long bytesAccumulated = 0;
            long totalBytesCopied = 0;
            bool writingDestination = false;
            // Traffic accounting must not contend on a concurrent dictionary for
            // every network buffer at high throughput.
            const long BatchSize = 1024 * 1024;

            try
            {
                int bytesRead;
                while (true)
                {
                    writingDestination = false;
                    bytesRead = await source.ReadAsync(buffer.AsMemory(0, BufferSize), token);
                    if (bytesRead <= 0) break;
                    onActivity?.Invoke();

                    writingDestination = true;
                    await destination.WriteAsync(buffer.AsMemory(0, bytesRead), token);
                    onActivity?.Invoke();

                    bytesAccumulated += bytesRead;
                    totalBytesCopied += bytesRead;

                    if (bytesAccumulated >= BatchSize)
                    {
                        _trafficMonitor.AddLiveTraffic(processName, bytesAccumulated, isDownload);
                        if (historyItem != null)
                        {
                            if (isDownload) historyItem.BytesDown += bytesAccumulated;
                            else historyItem.BytesUp += bytesAccumulated;
                        }
                        bytesAccumulated = 0;
                    }
                }

                return new CopyOutcome(totalBytesCopied, Error: null, IsDestinationError: false, WasCanceled: false);
            }
            catch (Exception ex)
            {
                return new CopyOutcome(totalBytesCopied, Error: ex, IsDestinationError: writingDestination, WasCanceled: token.IsCancellationRequested);
            }
            finally
            {
                if (bytesAccumulated > 0)
                {
                    _trafficMonitor.AddLiveTraffic(processName, bytesAccumulated, isDownload);
                    if (historyItem != null)
                    {
                        if (isDownload) historyItem.BytesDown += bytesAccumulated;
                        else historyItem.BytesUp += bytesAccumulated;
                    }
                }
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }
        private bool TryGetTargetHost(string header, out string host, out int port, out bool isConnect)
        {
            host = "";
            port = 80;
            isConnect = false;
            try
            {
                using (var reader = new StringReader(header))
                {
                    string line = reader.ReadLine();
                    if (string.IsNullOrEmpty(line)) return false;
                    var parts = line.Split(' ');
                    if (parts.Length < 2) return false;
                    string method = parts[0];
                    string url = parts[1];

                    if (method.Equals("CONNECT", StringComparison.OrdinalIgnoreCase))
                    {
                        isConnect = true;
                        return TryParseHostAndPort(url, 443, out host, out port);
                    }
                    else
                    {
                        if (Uri.TryCreate(url, UriKind.Absolute, out Uri uri) && !string.IsNullOrWhiteSpace(uri.DnsSafeHost))
                        {
                            host = uri.DnsSafeHost;
                            port = uri.Port;
                        }
                        else
                        {
                            string headerLine;
                            while ((headerLine = reader.ReadLine()) != null)
                            {
                                if (headerLine.StartsWith("Host:", StringComparison.OrdinalIgnoreCase))
                                {
                                    var val = headerLine.Substring(5).Trim();
                                    return TryParseHostAndPort(val, 80, out host, out port);
                                }
                                if (string.IsNullOrEmpty(headerLine)) break;
                            }
                        }
                    }
                }
                return !string.IsNullOrEmpty(host);
            }
            catch
            {
                return false;
            }
        }

        private static bool TryParseHostAndPort(string authority, int defaultPort, out string host, out int port)
        {
            host = string.Empty;
            port = defaultPort;
            if (string.IsNullOrWhiteSpace(authority)) return false;

            string trimmed = authority.Trim();
            if (trimmed.StartsWith("[", StringComparison.Ordinal))
            {
                int close = trimmed.IndexOf(']');
                if (close <= 1) return false;

                string inner = trimmed.Substring(1, close - 1);
                if (!IPAddress.TryParse(inner, out _)) return false;

                if (close + 1 == trimmed.Length)
                {
                    host = inner;
                    port = defaultPort;
                    return true;
                }

                if (trimmed[close + 1] != ':') return false;
                if (!int.TryParse(trimmed.Substring(close + 2), out int parsedV6Port) || parsedV6Port < 1 || parsedV6Port > 65535)
                {
                    return false;
                }

                host = inner;
                port = parsedV6Port;
                return true;
            }

            if (IPAddress.TryParse(trimmed, out IPAddress? bareIp) && bareIp.AddressFamily == AddressFamily.InterNetworkV6)
            {
                host = trimmed;
                port = defaultPort;
                return true;
            }

            int colon = trimmed.IndexOf(':');
            if (colon >= 0)
            {
                if (colon == 0 || trimmed.IndexOf(':', colon + 1) >= 0) return false;
                if (!int.TryParse(trimmed.Substring(colon + 1), out int parsedPort) || parsedPort < 1 || parsedPort > 65535)
                {
                    return false;
                }

                host = trimmed.Substring(0, colon);
                port = parsedPort;
                return !string.IsNullOrWhiteSpace(host);
            }

            host = trimmed;
            port = defaultPort;
            return true;
        }

        private (RuleAction Action, ProxyItem? Proxy, BlockDirection BlockDir, string? ReasonCode, string? Explanation)? TryResolveWebRtcAction(string host)
        {
            if (!_isWebRtcBlockingEnabled || !IsStunServer(host))
            {
                return null;
            }

            var webRtcProxy = GetMainProxy();
            if (webRtcProxy != null)
            {
                return (RuleAction.Proxy, webRtcProxy, BlockDirection.Both, "WebRtcSpoof", "Routed STUN/TURN via proxy.");
            }

            _logger.Warning("WebRTC", $"Blocked STUN/TURN server: {host} (No Active Proxy)");
            return (RuleAction.Block, null, BlockDirection.Both, "WebRtcBlocked", "Blocked STUN/TURN server without active proxy.");
        }

        private async Task<(RuleAction Action, ProxyItem? Proxy, BlockDirection BlockDir, string? ReasonCode, string? Explanation, IPAddress[]? ResolvedDirectAddresses)> ResolveActionWithReasonAsync(
            string app,
            string host,
            int port,
            string protocol,
            int pid = AssumedKnownPid,
            CancellationToken token = default,
            IPAddress[]? cachedLanAddresses = null,
            string? identityFailureReason = null)
        {
            // Coordinator-driven policy evaluation MUST run BEFORE WebRTC STUN/TURN handling so that
            // blocked or unknown-PID apps cannot bypass Default Deny / UnknownPidFailClosed via STUN/TURN.
            if (_coordinator != null && _coordinator.HasActivePolicy)
            {
                if (_coordinator.ActiveProtectionMode is FirewallMode.Normal or FirewallMode.BlockAll
                    && (pid <= 0 || string.IsNullOrWhiteSpace(app) || string.Equals(app, "Unknown", StringComparison.OrdinalIgnoreCase)))
                {
                    const string reasonCode = "UnknownPidFailClosed";
                    string cause = !string.IsNullOrWhiteSpace(identityFailureReason)
                        ? identityFailureReason!
                        : $"UnknownAppIdentity(pid={pid},app={(string.IsNullOrWhiteSpace(app) ? "<empty>" : app)})";
                    string explanation = $"Connection blocked in Default Deny mode because process PID or name could not be determined (fail-closed). Cause: {cause}.";
                    _logger.Warning("Firewall", $"UnknownPidFailClosed for {host}:{port} ({protocol}): {cause}");
                    _ = _coordinator.RecordBlockedEventAsync(new BlockedConnectionEventDto
                    {
                        TimestampUtc = DateTimeOffset.UtcNow,
                        AppId = string.IsNullOrWhiteSpace(app) ? "Unknown" : app,
                        Destination = host,
                        Port = port,
                        Protocol = protocol,
                        Transport = "Proxy",
                        ReasonCode = reasonCode,
                        Explanation = explanation
                    });
                    return (RuleAction.Block, null, BlockDirection.Both, reasonCode, explanation, null);
                }

                string zone = ClassifyNetworkZone(host);
                CoordinatorSimulationResultDto sim = _coordinator.EvaluateConnection(new PolicySimulateRequestDto
                {
                    AppId = app,
                    Destination = host,
                    Zone = zone,
                    ViaLocalProxyEndpoint = true
                });

                IPAddress[]? resolvedLanAddresses = null;
                string? lanDnsFailureDetail = null;
                if (sim.IsLanOnly
                    && string.Equals(sim.ReasonCode, "LanOnlyInternetBlocked", StringComparison.Ordinal)
                    && !string.IsNullOrWhiteSpace(host)
                    && !string.Equals(host.Trim(), "*", StringComparison.Ordinal)
                    && !IPAddress.TryParse(host.Trim(), out _))
                {
                    IPAddress[] resolved = cachedLanAddresses
                        ?? await ResolveHostAddressesForLanOnlyAsync(host.Trim(), token).ConfigureAwait(false);
                    if (resolved.Length > 0 && resolved.All(IsAllowedLanOrLoopbackAddress))
                    {
                        resolvedLanAddresses = resolved;
                        string resolvedZone = resolved.All(IsLoopbackAddress) ? "Loopback" : "Lan";
                        sim = _coordinator.EvaluateConnection(new PolicySimulateRequestDto
                        {
                            AppId = app,
                            Destination = host,
                            Zone = resolvedZone,
                            ViaLocalProxyEndpoint = true
                        });

                        if (!string.Equals(sim.Action, "Block", StringComparison.OrdinalIgnoreCase))
                        {
                            foreach (IPAddress resolvedIp in resolved)
                            {
                                IPAddress normalizedIp = resolvedIp.IsIPv4MappedToIPv6 ? resolvedIp.MapToIPv4() : resolvedIp;
                                string ipZone = IsLoopbackAddress(normalizedIp) ? "Loopback" : "Lan";
                                string ipStr = normalizedIp.ToString();
                                CoordinatorSimulationResultDto ipSim = _coordinator.EvaluateConnection(new PolicySimulateRequestDto
                                {
                                    AppId = app,
                                    Destination = ipStr,
                                    Zone = ipZone,
                                    ViaLocalProxyEndpoint = true
                                });

                                if (string.Equals(ipSim.Action, "Block", StringComparison.OrdinalIgnoreCase))
                                {
                                    sim = ipSim;
                                    lanDnsFailureDetail = $"Resolved LAN IP '{ipStr}' for '{host}' is blocked by policy ({ipSim.ReasonCode}): {ipSim.Explanation}";
                                    break;
                                }
                            }
                        }
                    }
                    else
                    {
                        lanDnsFailureDetail = resolved.Length == 0
                            ? $"DNS resolution for '{host}' returned no addresses (fail-closed)."
                            : $"DNS resolution for '{host}' returned non-LAN address '{resolved.First(ip => !IsAllowedLanOrLoopbackAddress(ip))}' (fail-closed).";
                    }
                }

                if (string.Equals(sim.Action, "Block", StringComparison.OrdinalIgnoreCase))
                {
                    string explanation = lanDnsFailureDetail ?? sim.Explanation;
                    _ = _coordinator.RecordBlockedEventAsync(new BlockedConnectionEventDto
                    {
                        TimestampUtc = DateTimeOffset.UtcNow,
                        AppId = app,
                        Destination = host,
                        Port = port,
                        Protocol = protocol,
                        Transport = sim.EffectiveTransport,
                        ReasonCode = sim.ReasonCode,
                        Explanation = explanation
                    });
                    return (RuleAction.Block, null, BlockDirection.Both, sim.ReasonCode, explanation, null);
                }

                if (string.Equals(sim.Action, "Proxy", StringComparison.OrdinalIgnoreCase) && !sim.IsLanOnly)
                {
                    int? coreSocksPort = _coordinator.GetActiveCoreSocksPort();
                    ProxyItem? targetProxy = null;
                    if (coreSocksPort is >= 1 and <= 65535)
                    {
                        string? corePassword = _coordinator.GetActiveCoreAuthPassword();
                        targetProxy = new ProxyItem
                        {
                            Id = sim.ProfileId ?? "active-core",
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
                        targetProxy = _localProxies.FirstOrDefault(p =>
                            p.IsEnabled && !p.IsSubscription && string.Equals(p.Id, sim.ProfileId, StringComparison.OrdinalIgnoreCase));
                    }

                    // Fail-closed: NEVER fall back to Direct if active core is not running or profile is missing!
                    if (targetProxy == null)
                    {
                        _ = _coordinator.RecordBlockedEventAsync(new BlockedConnectionEventDto
                        {
                            TimestampUtc = DateTimeOffset.UtcNow,
                            AppId = app,
                            Destination = host,
                            Port = port,
                            Protocol = protocol,
                            Transport = sim.EffectiveTransport,
                            ReasonCode = "MissingOrDisabledProxyProfile",
                            Explanation = $"Active core is not running or proxy profile '{sim.ProfileId}' is unavailable; hidden Direct fallback is forbidden."
                        });
                        return (RuleAction.Block, null, BlockDirection.Both, "MissingOrDisabledProxyProfile", "Active core not running or proxy profile unavailable (fail-closed).", null);
                    }

                    return (RuleAction.Proxy, targetProxy, BlockDirection.Both, sim.ReasonCode, sim.Explanation, null);
                }

                if (IsInternalProxyLoopbackPortTarget(host, port, resolvedLanAddresses))
                {
                    const string reasonCode = "LoopbackInternalPortBlocked";
                    const string explanation = "Blocked Direct connection to ProxyControl/core internal loopback port.";
                    _ = _coordinator.RecordBlockedEventAsync(new BlockedConnectionEventDto
                    {
                        TimestampUtc = DateTimeOffset.UtcNow,
                        AppId = app,
                        Destination = host,
                        Port = port,
                        Protocol = protocol,
                        Transport = sim.EffectiveTransport,
                        ReasonCode = reasonCode,
                        Explanation = explanation
                    });
                    return (RuleAction.Block, null, BlockDirection.Both, reasonCode, explanation, null);
                }

                // For allowed Direct connections, still protect against WebRTC STUN/TURN IP leaks (unless LAN-only Direct).
                if (!sim.IsLanOnly && TryResolveWebRtcAction(host) is { } directWebRtcDecision)
                {
                    if (directWebRtcDecision.Action == RuleAction.Block)
                    {
                        RecordTcpProxyFirewallBlock(app, host, port, protocol, sim.EffectiveTransport, directWebRtcDecision.ReasonCode, directWebRtcDecision.Explanation);
                    }
                    return (directWebRtcDecision.Action, directWebRtcDecision.Proxy, directWebRtcDecision.BlockDir, directWebRtcDecision.ReasonCode, directWebRtcDecision.Explanation, null);
                }

                return (RuleAction.Direct, null, BlockDirection.Both, sim.ReasonCode, sim.Explanation, resolvedLanAddresses);
            }

            // WebRTC Protection (legacy mode without coordinator): Spoof/Block STUN/TURN servers to prevent IP leaks
            if (TryResolveWebRtcAction(host) is { } legacyWebRtcDecision)
            {
                if (legacyWebRtcDecision.Action == RuleAction.Block)
                {
                    RecordTcpProxyFirewallBlock(app, host, port, protocol, "Proxy", legacyWebRtcDecision.ReasonCode, legacyWebRtcDecision.Explanation);
                }
                return (legacyWebRtcDecision.Action, legacyWebRtcDecision.Proxy, legacyWebRtcDecision.BlockDir, legacyWebRtcDecision.ReasonCode, legacyWebRtcDecision.Explanation, null);
            }

            var mainProxy = GetMainProxy();

            if (_currentMode == RuleMode.BlackList)
            {
                if (app.Contains("sing-box", StringComparison.OrdinalIgnoreCase) || app.Contains("System/TUN", StringComparison.OrdinalIgnoreCase))
                {
                    if (mainProxy != null) return (RuleAction.Proxy, mainProxy, BlockDirection.Both, null, null, null);
                }

                if (_fastBlackIndex.Match(app, host, DateTime.Now, out var matchedRule))
                {
                    var d = GetRuleDecision(matchedRule!, mainProxy);
                    if (d.Item1 == RuleAction.Block)
                    {
                        RecordTcpProxyFirewallBlock(app, host, port, protocol, "Proxy", "RuleBlock", $"Blocked by BlackList rule '{matchedRule!.Id}'.");
                    }
                    return (d.Item1, d.Item2, d.Item3, null, null, null);
                }

                if (mainProxy != null) return (RuleAction.Proxy, mainProxy, BlockDirection.Both, null, null, null);
                RecordTcpProxyFirewallBlock(app, host, port, protocol, "Proxy", "MissingOrDisabledProxyProfile", "BlackList mode has no enabled proxy; Direct fallback is forbidden (fail-closed).");
                return (RuleAction.Block, null, BlockDirection.Both, "MissingOrDisabledProxyProfile", "BlackList mode has no enabled proxy; Direct fallback is forbidden (fail-closed).", null);
            }
            else
            {
                if (app.Contains("sing-box", StringComparison.OrdinalIgnoreCase) || app.Contains("System/TUN", StringComparison.OrdinalIgnoreCase))
                {
                    if (mainProxy != null) return (RuleAction.Proxy, mainProxy, BlockDirection.Both, null, null, null);
                }

                if (_fastWhiteIndex.Match(app, host, DateTime.Now, out var matchedRule))
                {
                    var d = GetRuleDecision(matchedRule!, mainProxy);
                    if (d.Item1 == RuleAction.Block)
                    {
                        RecordTcpProxyFirewallBlock(app, host, port, protocol, "Proxy", "RuleBlock", $"Blocked by WhiteList rule '{matchedRule!.Id}'.");
                    }
                    return (d.Item1, d.Item2, d.Item3, null, null, null);
                }

                return (RuleAction.Direct, null, BlockDirection.Both, null, null, null);
            }
        }

        private void RecordTcpProxyFirewallBlock(
            string app,
            string host,
            int port,
            string protocol,
            string transport,
            string? reasonCode,
            string? explanation)
        {
            if (_coordinator == null || !_coordinator.HasActivePolicy || _coordinator.ActiveProtectionMode == FirewallMode.Disabled)
            {
                return;
            }

            _logger.RecordFirewallBlockedEvent(new BlockedConnectionEventDto
            {
                TimestampUtc = DateTimeOffset.UtcNow,
                AppId = string.IsNullOrWhiteSpace(app) ? "Unknown" : app,
                Destination = host,
                Port = port,
                Protocol = protocol,
                Transport = string.IsNullOrWhiteSpace(transport) ? "Proxy" : transport,
                Direction = "Outbound",
                ReasonCode = reasonCode ?? "Blocked",
                Explanation = explanation ?? string.Empty
            });
        }

        private async Task<IPAddress[]> ResolveHostAddressesForLanOnlyAsync(string host, CancellationToken token)
        {
            if (string.IsNullOrWhiteSpace(host))
            {
                return Array.Empty<IPAddress>();
            }

            try
            {
                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(token);
                timeoutCts.CancelAfter(TimeSpan.FromMilliseconds(2500));

                IPAddress[]? addresses = DnsLookupOverride != null
                    ? await DnsLookupOverride(host, timeoutCts.Token).ConfigureAwait(false)
                    : await Dns.GetHostAddressesAsync(host, timeoutCts.Token).ConfigureAwait(false);

                return addresses ?? Array.Empty<IPAddress>();
            }
            catch (OperationCanceledException) when (!token.IsCancellationRequested)
            {
                _logger.Warning("Proxy", $"DNS resolution timed out for LAN-only host '{host}' (fail-closed).");
                return Array.Empty<IPAddress>();
            }
            catch (OperationCanceledException)
            {
                return Array.Empty<IPAddress>();
            }
            catch (Exception ex)
            {
                _logger.Warning("Proxy", $"DNS resolution failed for LAN-only host '{host}': {ex.Message} (fail-closed).");
                return Array.Empty<IPAddress>();
            }
        }

        private bool IsInternalProxyLoopbackPortTarget(string host, int port, IPAddress[]? resolvedAddresses)
        {
            if (port <= 0) return false;

            int? corePort = _coordinator?.GetActiveCoreSocksPort();
            bool isInternalPort = port == ListeningPort || (corePort is >= 1 and <= 65535 && port == corePort.Value);
            if (!isInternalPort) return false;

            if (string.Equals(host?.Trim(), "localhost", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (IPAddress.TryParse(host?.Trim(), out IPAddress? literalIp) && IsLoopbackAddress(literalIp))
            {
                return true;
            }

            return resolvedAddresses is { Length: > 0 } && resolvedAddresses.Any(IsLoopbackAddress);
        }

        private static bool IsLoopbackAddress(IPAddress ip)
        {
            IPAddress normalized = ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
            return IPAddress.IsLoopback(normalized);
        }

        private static bool IsAllowedLanOrLoopbackAddress(IPAddress ip) =>
            IsLoopbackAddress(ip) || WfpFilterPlanCompiler.IsLanAddress(ip);

        private static bool TryExtractHeaderAppOverride(string headerStr, out string appName)
        {
            appName = string.Empty;
            using var reader = new StringReader(headerStr);
            string? line;
            while ((line = reader.ReadLine()) != null)
            {
                if (line.StartsWith("X-ProxyControl-App:", StringComparison.OrdinalIgnoreCase))
                {
                    string val = line.Substring("X-ProxyControl-App:".Length).Trim();
                    if (!string.IsNullOrWhiteSpace(val))
                    {
                        appName = val;
                        return true;
                    }
                }
            }
            return false;
        }

        public static string ClassifyNetworkZone(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return "Internet";
            if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)) return "Loopback";

            if (IPAddress.TryParse(host, out IPAddress? ip))
            {
                IPAddress normalized = ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
                if (IPAddress.IsLoopback(normalized)) return "Loopback";
                if (WfpFilterPlanCompiler.IsLanAddress(ip))
                {
                    return "Lan";
                }
            }

            return "Internet";
        }

        private static bool IsSelectableRuleProxy(ProxyItem p) =>
            !p.IsSubscription && p.IsEnabled && (string.IsNullOrEmpty(p.SubscriptionId) || p.IsPinned);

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



        private (RuleAction, ProxyItem?, BlockDirection) GetRuleDecision(TrafficRule rule, ProxyItem? mainProxy)
        {
            if (rule.Action == RuleAction.Block) return (RuleAction.Block, null, rule.BlockDirection);

            if (rule.Action == RuleAction.Direct) return (RuleAction.Direct, null, BlockDirection.Both);

            if (rule.ProxyId != null)
            {
                var p = _localProxies.FirstOrDefault(x => x.Id.Equals(rule.ProxyId, StringComparison.OrdinalIgnoreCase));
                if (p != null && IsSelectableRuleProxy(p))
                    return (RuleAction.Proxy, p, BlockDirection.Both);

                // Fail-closed: specific proxy is missing, disabled, or unpinned (never fall back to Direct or another proxy)
                return (RuleAction.Block, null, BlockDirection.Both);
            }

            if (mainProxy != null)
                return (RuleAction.Proxy, mainProxy, BlockDirection.Both);

            return (RuleAction.Block, null, BlockDirection.Both);
        }

        private bool IsWebRtcServer(string host)
        {
            /*
            return StunServers.Contains(host);
            */
            return false;
        }
        // Regex compiled for performance if needed, but simple string checks are fast enough if ordered correctly.
        private bool IsStunServer(string host)
        {
            // Quick check: most hosts are NOT stun
            if (host.Length < 4) return false;

            // Check for common STUN/TURN patterns
            // Use IndexOf with StringComparison.OrdinalIgnoreCase for better performance than ToLowerInvariant() + allocations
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



        public async Task<(bool IsSuccess, string CountryCode, long Ping, double Speed, string SslError)> CheckProxy(
            ProxyItem proxy,
            bool measureSpeed = true)
        {
            if (string.IsNullOrEmpty(proxy.IpAddress) || proxy.Port == 0) return (false, "", 0, 0, "Invalid IP/Port");

            bool connectionSuccess = false;
            long ping = await MeasureTcpConnectPingAsync(proxy.IpAddress, proxy.Port);
            string sslError = "None";

            if (proxy.Type == ProxyType.Socks5)
            {
                try
                {
                    using (var verifyCts = new CancellationTokenSource(TimeSpan.FromSeconds(10)))
                    {
                        connectionSuccess = await VerifySocks5ProxyAsync(proxy, verifyCts.Token);
                    }

                    if (!connectionSuccess)
                    {
                        sslError = "SOCKS5 check failed: invalid or empty upstream response.";
                    }
                }
                catch (Exception ex)
                {
                    connectionSuccess = false;
                    sslError = ex.Message;
                }
            }
            else
            {
                try
                {
                    using var handler = CreateHttpProxyHandler(proxy);
                    using var client = new HttpClient(handler)
                    {
                        Timeout = TimeSpan.FromSeconds(10)
                    };
                    var checkUrl = string.IsNullOrWhiteSpace(ProxyCheckUrl) ? "https://www.google.com/generate_204" : ProxyCheckUrl.Trim();
                    var sw = Stopwatch.StartNew();
                    using var response = await client.GetAsync(checkUrl);
                    sw.Stop();
                    connectionSuccess = response.IsSuccessStatusCode;
                    if (connectionSuccess && sw.ElapsedMilliseconds > 0)
                    {
                        ping = sw.ElapsedMilliseconds;
                    }
                }
                catch (Exception ex)
                {
                    connectionSuccess = false;
                    if (sslError == "None") sslError = ex.Message;
                }
            }

            double speedMBps = connectionSuccess && measureSpeed
                ? await MeasureProxySpeedAsync(proxy)
                : 0;

            string country = "";
            if (IPAddress.TryParse(proxy.IpAddress, out IPAddress? parsedGeoIp))
            {
                try
                {
                    string encodedIp = Uri.EscapeDataString(parsedGeoIp.ToString());
                    using var geoResponse = await _geoHttpClient.GetAsync($"https://ipwho.is/{encodedIp}");
                    if (geoResponse.IsSuccessStatusCode)
                    {
                        var json = await geoResponse.Content.ReadAsStringAsync();
                        using var doc = JsonDocument.Parse(json);
                        if (doc.RootElement.TryGetProperty("success", out var successProp) && successProp.GetBoolean()
                            && doc.RootElement.TryGetProperty("country_code", out var ccProp))
                        {
                            country = ccProp.GetString() ?? "";
                        }
                    }
                }
                catch (Exception ex) { _logger.Debug("GeoIP", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"GeoIP lookup failed for proxy '{proxy.IpAddress}': {ex.Message}")); }
            }

            return (connectionSuccess, country, ping, speedMBps, sslError);
        }

        public async Task<double> MeasureProxySpeedAsync(ProxyItem proxy)
        {
            if (string.IsNullOrEmpty(proxy.IpAddress) || proxy.Port == 0)
                return 0;

            try
            {
                using var speedCts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
                if (proxy.Type == ProxyType.Socks5)
                    return await MeasureSocks5SpeedMBpsAsync(proxy, speedCts.Token);

                using var handler = CreateHttpProxyHandler(proxy);
                using var client = new HttpClient(handler)
                {
                    Timeout = TimeSpan.FromSeconds(20)
                };
                return await MeasureHttpProxySpeedMBpsAsync(client, speedCts.Token);
            }
            catch
            {
                return 0;
            }
        }

        private static HttpClientHandler CreateHttpProxyHandler(ProxyItem proxy)
        {
            string scheme = proxy.UseTls || proxy.UseSsl ? "https" : "http";
            var webProxy = new WebProxy($"{scheme}://{proxy.IpAddress}:{proxy.Port}");
            if (!string.IsNullOrEmpty(proxy.Username))
                webProxy.Credentials = new NetworkCredential(proxy.Username, proxy.Password);

            var handler = new HttpClientHandler
            {
                Proxy = webProxy,
                UseProxy = true
            };

            if (proxy.UseTls || proxy.UseSsl)
            {
                handler.ServerCertificateCustomValidationCallback =
                    (message, cert, chain, errors) => ProxyTlsValidator.Validate(message, cert, chain, errors);
            }

            return handler;
        }

        private async Task<long> MeasureTcpConnectPingAsync(string host, int port, int attempts = 3, int timeoutMs = 2500)
        {
            var samples = new List<long>(attempts);

            IPAddress? targetAddress = null;
            bool useResolvedAddress = false;

            if (IPAddress.TryParse(host, out var parsedAddress))
            {
                targetAddress = parsedAddress;
                useResolvedAddress = true;
            }
            else
            {
                try
                {
                    var addresses = await Dns.GetHostAddressesAsync(host);
                    targetAddress = addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
                        ?? addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetworkV6);
                    useResolvedAddress = targetAddress != null;
                }
                catch
                {
                    // Fallback to host-based connect if DNS resolve fails here.
                }
            }

            for (int i = 0; i < attempts; i++)
            {
                using var client = new TcpClient();
                ConfigureTcpClient(client);
                var sw = Stopwatch.StartNew();

                try
                {
                    using var cts = new CancellationTokenSource(timeoutMs);
                    if (useResolvedAddress && targetAddress != null)
                    {
                        await client.ConnectAsync(targetAddress, port, cts.Token);
                    }
                    else
                    {
                        await client.ConnectAsync(host, port, cts.Token);
                    }

                    sw.Stop();
                    samples.Add(Math.Max(1, sw.ElapsedMilliseconds));
                }
                catch
                {
                    // Ignore single sample failures, keep measuring.
                }

                if (i < attempts - 1)
                {
                    await Task.Delay(60);
                }
            }

            if (samples.Count == 0) return 0;
            samples.Sort();
            return samples[samples.Count / 2];
        }

        private async Task<bool> VerifySocks5ProxyAsync(ProxyItem proxy, CancellationToken token)
        {
            foreach (var target in Socks5VerificationTargets)
            {
                token.ThrowIfCancellationRequested();

                try
                {
                    using var client = new TcpClient();
                    ConfigureTcpClient(client);
                    await Socks5Client.ConnectAsync(client, proxy, target.Host, target.Port, token);

                    var stream = client.GetStream();
                    byte[] request = Encoding.ASCII.GetBytes(
                        $"GET {target.Path} HTTP/1.1\r\nHost: {target.Host}\r\nConnection: close\r\nUser-Agent: ProxyControl/1.0\r\nAccept: */*\r\n\r\n");

                    await stream.WriteAsync(request, 0, request.Length, token);

                    byte[] responseBuffer = new byte[1024];
                    int read = await stream.ReadAsync(responseBuffer, 0, responseBuffer.Length, token);
                    if (read <= 0) continue;

                    string response = Encoding.ASCII.GetString(responseBuffer, 0, read);
                    if (response.StartsWith("HTTP/1.1 2", StringComparison.OrdinalIgnoreCase)
                        || response.StartsWith("HTTP/1.0 2", StringComparison.OrdinalIgnoreCase)
                        || response.StartsWith("HTTP/1.1 3", StringComparison.OrdinalIgnoreCase)
                        || response.StartsWith("HTTP/1.0 3", StringComparison.OrdinalIgnoreCase))
                    {
                        return true;
                    }
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch
                {
                    // Try next probe endpoint.
                }
            }

            return false;
        }

        private async Task<double> MeasureSocks5SpeedMBpsAsync(ProxyItem proxy, CancellationToken token)
        {
            foreach (var target in Socks5SpeedTargets)
            {
                token.ThrowIfCancellationRequested();

                try
                {
                    var sample = await TryMeasureSocks5SpeedSampleAsync(proxy, target.Host, target.Port, target.Path, token);
                    if (sample.BytesRead < SpeedProbeMinBytes || sample.Seconds <= 0) continue;

                    double megabytesPerSecond = sample.BytesRead / 1_000_000d / sample.Seconds;
                    if (megabytesPerSecond > 0) return Math.Round(megabytesPerSecond, 2);
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch
                {
                    // Try next speed endpoint.
                }
            }

            return 0;
        }

        private async Task<double> MeasureHttpProxySpeedMBpsAsync(
            HttpClient client,
            CancellationToken token)
        {
            var targets = new List<string>();
            if (!string.IsNullOrWhiteSpace(ProxySpeedTestUrl))
            {
                targets.Add(ProxySpeedTestUrl.Trim());
            }
            targets.AddRange(HttpSpeedTargets);

            foreach (string target in targets)
            {
                token.ThrowIfCancellationRequested();

                try
                {
                    using var targetCts = CancellationTokenSource.CreateLinkedTokenSource(token);
                    targetCts.CancelAfter(TimeSpan.FromSeconds(12));
                    using HttpResponseMessage response = await client.GetAsync(
                        target,
                        HttpCompletionOption.ResponseHeadersRead,
                        targetCts.Token);
                    if (!response.IsSuccessStatusCode)
                        continue;

                    await using Stream stream = await response.Content.ReadAsStreamAsync(targetCts.Token);
                    var sample = await MeasureBodySpeedSampleAsync(stream, targetCts.Token);
                    if (sample.BytesRead < SpeedProbeMinBytes || sample.Seconds <= 0)
                        continue;

                    double megabytesPerSecond = sample.BytesRead / 1_000_000d / sample.Seconds;
                    if (megabytesPerSecond > 0)
                        return Math.Round(megabytesPerSecond, 2);
                }
                catch (OperationCanceledException)
                {
                    if (token.IsCancellationRequested)
                        throw;

                    // This endpoint timed out; try the next one within the overall timeout.
                }
                catch
                {
                    // Try the next Tele2 anycast endpoint.
                }
            }

            return 0;
        }

        private static async Task<(long BytesRead, double Seconds)> MeasureBodySpeedSampleAsync(
            Stream stream,
            CancellationToken token)
        {
            byte[] buffer = ArrayPool<byte>.Shared.Rent(64 * 1024);
            long bytesReadTotal = 0;
            var stopwatch = Stopwatch.StartNew();

            try
            {
                while (bytesReadTotal < SpeedProbeMaxBytes)
                {
                    int requested = (int)Math.Min(buffer.Length, SpeedProbeMaxBytes - bytesReadTotal);
                    int read = await stream.ReadAsync(buffer.AsMemory(0, requested), token);
                    if (read <= 0)
                        break;

                    bytesReadTotal += read;
                    if (bytesReadTotal >= SpeedProbeMinBytes &&
                        stopwatch.Elapsed >= SpeedProbeDuration)
                        break;
                }
            }
            finally
            {
                stopwatch.Stop();
                ArrayPool<byte>.Shared.Return(buffer);
            }

            return (bytesReadTotal, stopwatch.Elapsed.TotalSeconds);
        }

        private async Task<(long BytesRead, double Seconds)> TryMeasureSocks5SpeedSampleAsync(
            ProxyItem proxy,
            string host,
            int port,
            string path,
            CancellationToken token)
        {
            using var client = new TcpClient();
            ConfigureTcpClient(client);
            await Socks5Client.ConnectAsync(client, proxy, host, port, token);

            var stream = client.GetStream();
            byte[] request = Encoding.ASCII.GetBytes(
                $"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: ProxyControl/1.0\r\nAccept: */*\r\n\r\n");

            await stream.WriteAsync(request, 0, request.Length, token);

            byte[] buffer = ArrayPool<byte>.Shared.Rent(64 * 1024);
            long bytesReadTotal = 0;
            var stopwatch = new Stopwatch();
            using var headerBuffer = new MemoryStream(MaxHeaderSize);
            bool headersComplete = false;

            try
            {
                while (true)
                {
                    int read = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), token);
                    if (read <= 0) break;

                    if (!headersComplete)
                    {
                        if (headerBuffer.Length + read > MaxHeaderSize)
                            return (0, 0);

                        headerBuffer.Write(buffer, 0, read);
                        byte[] received = headerBuffer.GetBuffer();
                        int receivedLength = (int)headerBuffer.Length;
                        int headerEnd = FindHttpHeaderEnd(received, receivedLength);
                        if (headerEnd < 0)
                            continue;

                        string statusLine = Encoding.ASCII.GetString(received, 0, Math.Min(headerEnd, 64));
                        if (!statusLine.StartsWith("HTTP/1.1 2", StringComparison.OrdinalIgnoreCase) &&
                            !statusLine.StartsWith("HTTP/1.0 2", StringComparison.OrdinalIgnoreCase))
                            return (0, 0);

                        headersComplete = true;
                        stopwatch.Start();
                    }
                    else
                    {
                        bytesReadTotal += read;
                    }

                    if (bytesReadTotal >= SpeedProbeMaxBytes ||
                        (bytesReadTotal >= SpeedProbeMinBytes && stopwatch.Elapsed >= SpeedProbeDuration))
                        break;
                }
            }
            finally
            {
                stopwatch.Stop();
                ArrayPool<byte>.Shared.Return(buffer);
            }

            return (Math.Min(bytesReadTotal, SpeedProbeMaxBytes), stopwatch.Elapsed.TotalSeconds);
        }

        private static int FindHttpHeaderEnd(byte[] data, int length)
        {
            for (int i = 3; i < length; i++)
            {
                if (data[i - 3] == '\r' && data[i - 2] == '\n' &&
                    data[i - 1] == '\r' && data[i] == '\n')
                    return i + 1;
            }

            return -1;
        }

        // --- SOCKS5 Server Logic ---

        private async Task HandleSocks5ServerAsync(NetworkStream stream, byte[] initialBuffer, int initialLength, TcpClient client, ProcessIdentity processIdentity, ClientContext ctx, CancellationToken token)
        {
            if (initialLength <= 0) return;

            byte[] buffered = new byte[initialLength];
            Buffer.BlockCopy(initialBuffer, 0, buffered, 0, initialLength);
            int bufferedOffset = 0;

            // 1. Greeting (VER | NMETHODS | METHODS)
            if (buffered.Length < 2)
            {
                byte[] expanded = new byte[2];
                Buffer.BlockCopy(buffered, 0, expanded, 0, buffered.Length);
                int missing = 2 - buffered.Length;
                int totalRead = 0;
                while (totalRead < missing)
                {
                    int read = await stream.ReadAsync(expanded, buffered.Length + totalRead, missing - totalRead, token);
                    if (read == 0) return;
                    totalRead += read;
                }
                buffered = expanded;
            }

            if (buffered[0] != 0x05) return;
            int nMethods = buffered[1];
            if (nMethods <= 0)
            {
                byte[] fail = { 0x05, 0xFF };
                await stream.WriteAsync(fail, 0, fail.Length, token);
                return;
            }

            bufferedOffset = 2;
            int handshakeLen = 2 + nMethods;
            if (buffered.Length < handshakeLen)
            {
                byte[] expanded = new byte[handshakeLen];
                Buffer.BlockCopy(buffered, 0, expanded, 0, buffered.Length);
                int missing = handshakeLen - buffered.Length;
                int totalRead = 0;
                while (totalRead < missing)
                {
                    int read = await stream.ReadAsync(expanded, buffered.Length + totalRead, missing - totalRead, token);
                    if (read == 0) return;
                    totalRead += read;
                }
                buffered = expanded;
            }

            bool supportsNoAuth = false;
            for (int i = 2; i < handshakeLen; i++)
            {
                if (buffered[i] == 0x00)
                {
                    supportsNoAuth = true;
                    break;
                }
            }

            if (!supportsNoAuth)
            {
                byte[] fail = { 0x05, 0xFF };
                await stream.WriteAsync(fail, 0, fail.Length, token);
                return;
            }

            bufferedOffset = handshakeLen;
            byte[] greetingResp = { 0x05, 0x00 };
            await stream.WriteAsync(greetingResp, 0, greetingResp.Length, token);

            // 2. Request
            byte[] reqHeader = new byte[4];
            var reqHeaderRead = await FillFromBufferedOrStreamAsync(stream, buffered, bufferedOffset, reqHeader, 0, 4, token);
            bufferedOffset = reqHeaderRead.BufferedOffset;
            if (reqHeaderRead.TotalRead < 4) return;

            byte ver = reqHeader[0];
            byte cmd = reqHeader[1];
            byte atyp = reqHeader[3];
            if (ver != 0x05) return;

            string targetHost;
            int targetPort;

            if (atyp == 0x01) // IPv4
            {
                byte[] addrPort = new byte[6];
                var addrRead = await FillFromBufferedOrStreamAsync(stream, buffered, bufferedOffset, addrPort, 0, addrPort.Length, token);
                bufferedOffset = addrRead.BufferedOffset;
                if (addrRead.TotalRead < addrPort.Length) return;
                targetHost = new IPAddress(addrPort.AsSpan(0, 4).ToArray()).ToString();
                targetPort = (addrPort[4] << 8) | addrPort[5];
            }
            else if (atyp == 0x03) // Domain
            {
                byte[] lenBuf = new byte[1];
                var lenRead = await FillFromBufferedOrStreamAsync(stream, buffered, bufferedOffset, lenBuf, 0, 1, token);
                bufferedOffset = lenRead.BufferedOffset;
                if (lenRead.TotalRead < 1) return;
                int len = lenBuf[0];
                if (len <= 0) return;

                byte[] hostPort = new byte[len + 2];
                var hostPortRead = await FillFromBufferedOrStreamAsync(stream, buffered, bufferedOffset, hostPort, 0, hostPort.Length, token);
                bufferedOffset = hostPortRead.BufferedOffset;
                if (hostPortRead.TotalRead < hostPort.Length) return;
                targetHost = Encoding.ASCII.GetString(hostPort, 0, len);
                targetPort = (hostPort[len] << 8) | hostPort[len + 1];
            }
            else if (atyp == 0x04) // IPv6
            {
                byte[] addrPort = new byte[18];
                var addrRead = await FillFromBufferedOrStreamAsync(stream, buffered, bufferedOffset, addrPort, 0, addrPort.Length, token);
                bufferedOffset = addrRead.BufferedOffset;
                if (addrRead.TotalRead < addrPort.Length) return;
                targetHost = new IPAddress(addrPort.AsSpan(0, 16).ToArray()).ToString();
                targetPort = (addrPort[16] << 8) | addrPort[17];
            }
            else
            {
                byte[] rep = { 0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }; // Address type not supported
                await stream.WriteAsync(rep, 0, rep.Length, token);
                return;
            }

            _logger.Debug("Socks5", $"Request: {targetHost}:{targetPort} (CMD: {cmd})");

            if (cmd == 0x01) // CONNECT
            {
                await HandleSocks5Connect(stream, targetHost, targetPort, processIdentity, client, ctx, token);
            }
            else if (cmd == 0x03) // UDP ASSOCIATE
            {
                IPAddress? controlClientIp = (client.Client.RemoteEndPoint as IPEndPoint)?.Address;
                await HandleSocks5UdpAssociate(stream, processIdentity, controlClientIp, token);
            }
            else
            {
                byte[] rep = { 0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
                await stream.WriteAsync(rep, 0, rep.Length, token);
            }
        }

        private static async Task<(int TotalRead, int BufferedOffset)> FillFromBufferedOrStreamAsync(NetworkStream stream, byte[] buffered, int bufferedOffset, byte[] destination, int destinationOffset, int count, CancellationToken token)
        {
            int total = 0;

            if (bufferedOffset < buffered.Length)
            {
                int available = Math.Min(count, buffered.Length - bufferedOffset);
                Buffer.BlockCopy(buffered, bufferedOffset, destination, destinationOffset, available);
                bufferedOffset += available;
                total += available;
            }

            while (total < count)
            {
                int read = await stream.ReadAsync(destination, destinationOffset + total, count - total, token);
                if (read == 0) break;
                total += read;
            }

            return (total, bufferedOffset);
        }

        private static IPAddress? TryParseTargetIpForPidLookup(string targetHost) =>
            IPAddress.TryParse(targetHost, out var parsedIp) ? parsedIp : null;

        private async Task HandleSocks5Connect(NetworkStream stream, string targetHost, int targetPort, ProcessIdentity processIdentity, TcpClient client, ClientContext ctx, CancellationToken token)
        {
            int pid = processIdentity.Pid;
            string processName = processIdentity.Name;
            string processPath = processIdentity.Path;
            string? identityFailureReason = processIdentity.FailureReason;
            bool isStrictDefaultDeny = _coordinator != null
                && _coordinator.HasActivePolicy
                && _coordinator.ActiveProtectionMode is FirewallMode.Normal or FirewallMode.BlockAll;
            bool isUnknownProcess = pid <= 0
                || string.IsNullOrWhiteSpace(processName)
                || string.Equals(processName, "Unknown", StringComparison.OrdinalIgnoreCase);

            // For active TUN traffic, processName might be "sing-box" or unknown
            if (isUnknownProcess || processName.Contains("sing-box", StringComparison.OrdinalIgnoreCase))
            {
                bool resolvedFromTable = false;
                // Try to resolve the real process by looking at the destination in the TCP table
                if (!string.IsNullOrEmpty(targetHost) && targetPort > 0)
                {
                    IPAddress? ip = TryParseTargetIpForPidLookup(targetHost);

                    if (ip != null)
                    {
                        SystemProxyHelper.PidLookupResult destRes = SystemProxyHelper.ResolvePidByDestAddress(ip, targetPort);
                        if (destRes.Pid > 0)
                        {
                            pid = destRes.Pid;
                            ProxyControl.Domain.ProcessIdentityResult destProc = ResolveProcessIdentityDetailed(destRes.Pid);
                            processName = destProc.Name;
                            processPath = destProc.FullPath;
                            identityFailureReason = destProc.FailureReason;
                            resolvedFromTable = true;
                            System.Diagnostics.Debug.WriteLine($"TUN Resolved: {targetHost}:{targetPort} -> PID {destRes.Pid} ({processName})");
                        }
                        else if (isUnknownProcess && !string.IsNullOrWhiteSpace(destRes.FailureReason))
                        {
                            identityFailureReason = string.IsNullOrWhiteSpace(identityFailureReason)
                                ? destRes.FailureReason
                                : $"{identityFailureReason};{destRes.FailureReason}";
                        }
                    }
                    else if (isUnknownProcess)
                    {
                        string nonIpReason = $"TunDestHostNotIp({targetHost}:{targetPort})";
                        identityFailureReason = string.IsNullOrWhiteSpace(identityFailureReason)
                            ? nonIpReason
                            : $"{identityFailureReason};{nonIpReason}";
                    }
                }

                // Never mask an unknown process as "System/TUN" in Normal/BlockAll modes (must trigger UnknownPidFailClosed).
                if (!resolvedFromTable && !(isStrictDefaultDeny && isUnknownProcess))
                {
                    processName = "System/TUN";
                    processPath = string.Empty;
                }
            }

            string appIdForPolicy = GetEffectivePolicyAppId(processName, processPath);
            var decision = await ResolveActionWithReasonAsync(
                appIdForPolicy,
                targetHost,
                targetPort,
                "SOCKS5",
                pid,
                token,
                identityFailureReason: identityFailureReason);
            ConnectionHistoryItem? historyItem = null;
            ctx.AppId = appIdForPolicy;
            ctx.AppName = processName;
            ctx.Host = targetHost;
            ctx.TargetPort = targetPort;
            ctx.Protocol = "SOCKS5";
            ctx.ResolvedDirectAddresses = decision.ResolvedDirectAddresses;
            ctx.Pid = pid;
            ctx.InitialAction = decision.Action;
            ctx.InitialProxyId = decision.Proxy?.Id;

            string logResult = "SOCKS5 Direct";
            string logColor = "#AAAAAA";

            if (decision.Action == RuleAction.Block)
            {
                logResult = string.IsNullOrEmpty(decision.ReasonCode) ? "BLOCKED" : $"BLOCKED ({decision.ReasonCode})";
                logColor = "#FF5555";
            }
            else if (decision.Proxy != null)
            {
                logResult = $"Proxy: {decision.Proxy.Name}"; logColor = "#55FF55";
            }

            string? flagUrl = null;
            if (decision.Proxy != null && !string.IsNullOrEmpty(decision.Proxy.CountryCode))
                flagUrl = $"https://flagcdn.com/w40/{decision.Proxy.CountryCode.ToLower()}.png";

            string? socksResolvedDomain = null;
            bool socksExactForward = false;
            if (IPAddress.TryParse(targetHost, out _))
            {
                socksResolvedDomain = DnsDomainCorrelationService.ResolveDomainOrQueueLookup(targetHost, out socksExactForward);
            }
            else
            {
                if (decision.ResolvedDirectAddresses is { Length: > 0 })
                {
                    DnsDomainCorrelationService.RecordHostnameAddresses(targetHost, decision.ResolvedDirectAddresses, isExactForward: true);
                }
                else
                {
                    DnsDomainCorrelationService.WarmHostnameInBackground(targetHost);
                }
            }

            string details = decision.Proxy != null ? $"{decision.Proxy.Name} ({decision.Proxy.Endpoint})" : "";
            historyItem = _trafficMonitor.CreateConnectionItem(processName, null, targetHost, decision.Action == RuleAction.Block ? logResult : decision.Action.ToString(), details, flagUrl, logColor);
            if (historyItem != null && !string.IsNullOrWhiteSpace(socksResolvedDomain))
            {
                historyItem.ResolvedDomain = socksResolvedDomain;
            }

            OnConnectionLog?.Invoke(new ConnectionLog
            {
                Time = DateTime.Now.ToString("HH:mm:ss"),
                ProcessName = processName,
                ProcessPath = processPath,
                Host = targetHost,
                ResolvedDomain = socksResolvedDomain,
                IsExactForwardDomain = socksExactForward,
                Result = decision.Action == RuleAction.Block ? logResult : decision.Action.ToString(),
                Color = logColor,
                CountryFlagUrl = flagUrl,
                Type = TrafficType.TCP,
                BlockReason = decision.Action == RuleAction.Block ? decision.Explanation : null
            });

            if (decision.Action == RuleAction.Block)
            {
                byte[] rep = { 0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }; // 0x02 = Not allowed
                await stream.WriteAsync(rep, 0, rep.Length, token);
                return;
            }

            // Establish Upstream Connection FIRST
            TcpClient? remote = null;
            Stream? remoteStream = null;
            bool tunnelEstablished = false;
            bool tunnelErrorLogged = false;
            long initialBytesDown = 0;
            var tunnelLogCtx = new TunnelLogContext(
                historyItem,
                processName,
                processPath,
                targetHost,
                targetPort,
                socksResolvedDomain,
                socksExactForward,
                Icon: null,
                flagUrl,
                TrafficType.TCP,
                "Socks5");

            try
            {
                if (decision.Proxy != null)
                {
                    if (decision.Proxy.Type == ProxyType.Socks5)
                    {
                        remote = await CreateAndConnectSocks5Async(decision.Proxy, targetHost, targetPort, token);
                        ctx.Remote = remote;
                        remoteStream = remote.GetStream();

                        // Upstream ready -> Send success to SOCKS5 client
                        byte[] successRep = { 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
                        await stream.WriteAsync(successRep, 0, successRep.Length, token);
                        tunnelEstablished = true;

                        tunnelErrorLogged = await BridgeAndRecordFailureAsync(stream, remoteStream, tunnelLogCtx, decision.BlockDir, token, initialBytesDown);
                    }
                    else
                    {
                        // HTTP Proxy Upstream
                        remote = await CreateAndConnectTcpAsync(decision.Proxy.IpAddress, decision.Proxy.Port, token);
                        ctx.Remote = remote;
                        remoteStream = remote.GetStream();

                        SslStream? ssl = null;
                        try
                        {
                            if (decision.Proxy.UseTls || decision.Proxy.UseSsl)
                            {
                                ssl = new SslStream(remoteStream, false, ProxyTlsValidator.Validate);
                                using var tlsCts = CancellationTokenSource.CreateLinkedTokenSource(token);
                                tlsCts.CancelAfter(TimeSpan.FromSeconds(10));
                                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                                {
                                    TargetHost = decision.Proxy.IpAddress
                                }, tlsCts.Token);
                                remoteStream = ssl;
                            }

                            // Perform HTTP CONNECT Handshake
                            byte[]? leftover = await EstablishHttpConnectTunnelAsync(remoteStream, targetHost, targetPort, decision.Proxy.Username, decision.Proxy.Password, token);

                            // If we reached here, upstream is ready. Send Success to Client.
                            byte[] successRep = { 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
                            await stream.WriteAsync(successRep, 0, successRep.Length, token);
                            tunnelEstablished = true;

                            if (leftover != null && leftover.Length > 0)
                            {
                                await stream.WriteAsync(leftover, 0, leftover.Length, token);
                                initialBytesDown += leftover.Length;
                            }

                            if (remoteStream != null)
                            {
                                tunnelErrorLogged = await BridgeAndRecordFailureAsync(stream, remoteStream, tunnelLogCtx, decision.BlockDir, token, initialBytesDown);
                            }
                        }
                        finally
                        {
                            ssl?.Dispose();
                        }
                    }
                }
                else
                {
                    // Direct Connection
                    remote = await CreateAndConnectTcpAsync(targetHost, targetPort, token, decision.ResolvedDirectAddresses);
                    ctx.Remote = remote;
                    remoteStream = remote.GetStream();

                    // If we reached here, upstream is ready. Send Success to Client.
                    byte[] successRep = { 0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
                    await stream.WriteAsync(successRep, 0, successRep.Length, token);
                    tunnelEstablished = true;

                    if (remoteStream != null)
                    {
                        tunnelErrorLogged = await BridgeAndRecordFailureAsync(stream, remoteStream, tunnelLogCtx, decision.BlockDir, token, initialBytesDown);
                    }
                }
            }
            catch (Exception ex)
            {
                if (tunnelEstablished)
                {
                    if (!tunnelErrorLogged)
                    {
                        RecordTunnelFailure(tunnelLogCtx, new TunnelFailure("Failed (Tunnel Error)", ex.Message));
                    }
                }
                else
                {
                    _logger.Error("Socks5", $"Upstream failed: {ex.Message}");
                    if (historyItem != null)
                    {
                        historyItem.Status = "Failed";
                        historyItem.Color = "#FF5555";
                        historyItem.Details = ex.Message;
                    }
                    OnConnectionLog?.Invoke(new ConnectionLog
                    {
                        Time = DateTime.Now.ToString("HH:mm:ss"),
                        ProcessName = processName,
                        ProcessPath = processPath,
                        Host = targetHost,
                        Result = $"Failed: {ex.Message}",
                        Color = "#FF5555",
                        CountryFlagUrl = flagUrl,
                        Type = TrafficType.TCP,
                        BlockReason = ex.Message
                    });
                    // Send specific SOCKS5 error code
                    try
                    {
                        byte repCode = (ex is TimeoutException || (ex is OperationCanceledException && token.IsCancellationRequested))
                            ? (byte)0x04 // Host unreachable / timeout
                            : (ex is SocketException se && se.SocketErrorCode == SocketError.ConnectionRefused)
                                ? (byte)0x05 // Connection refused
                                : (byte)0x01; // General SOCKS failure
                        byte[] failRep = { 0x05, repCode, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
                        await stream.WriteAsync(failRep, 0, failRep.Length, token);
                    }
                    catch (Exception repEx) { _logger.Debug("Socks5", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"SOCKS5 error reply write skipped: {repEx.Message}")); }
                }

                SafeClose(remote);
            }
            finally
            {
                if (historyItem != null) _trafficMonitor.CompleteConnection(historyItem);
                SafeClose(remote);
            }
        }

        private sealed class Socks5UdpRelaySession : IDisposable
        {
            private readonly AppLoggerService _logger;
            public TcpClient ControlClient { get; }
            public UdpClient UdpClient { get; }
            public IPEndPoint RelayEndpoint { get; }
            public Task ReceiveTask { get; }

            public Socks5UdpRelaySession(TcpClient controlClient, UdpClient udpClient, IPEndPoint relayEndpoint, Task receiveTask, AppLoggerService logger)
            {
                ControlClient = controlClient;
                UdpClient = udpClient;
                RelayEndpoint = relayEndpoint;
                ReceiveTask = receiveTask;
                _logger = logger;
            }

            public void Dispose()
            {
                SafeClose(ControlClient);
                try
                {
                    UdpClient.Dispose();
                }
                catch (Exception ex)
                {
                    _logger.Debug("Socks5", $"Proxy UDP relay socket dispose failed: {ex.Message}");
                }
            }
        }

        private bool TryAcquireUdpLogSlot(int pid, string targetHost, int targetPort, DateTimeOffset now)
        {
            string normalizedHost = (targetHost ?? string.Empty).Trim().ToLowerInvariant();
            var key = (pid, normalizedHost, targetPort);

            lock (_udpLogThrottleSync)
            {
                if (_udpLogThrottle.TryGetValue(key, out DateTimeOffset lastLogged)
                    && (now - lastLogged) < UdpLogThrottleWindow)
                {
                    return false;
                }

                _udpLogThrottle[key] = now;
                if (_udpLogThrottle.Count > 2048)
                {
                    var expired = new List<(int Pid, string Host, int Port)>();
                    foreach (var kvp in _udpLogThrottle)
                    {
                        if ((now - kvp.Value) >= UdpLogThrottleWindow)
                        {
                            expired.Add(kvp.Key);
                        }
                    }
                    foreach (var k in expired)
                    {
                        _udpLogThrottle.Remove(k);
                    }
                }

                return true;
            }
        }

        private void RecordUdpSessionEvent(
            int pid,
            string processName,
            string processPath,
            string targetHost,
            int targetPort,
            (RuleAction Action, ProxyItem? Proxy, BlockDirection BlockDir, string? ReasonCode, string? Explanation, IPAddress[]? ResolvedDirectAddresses) decision,
            string? blockReasonOverride = null)
        {
            DateTimeOffset now = UtcNowProviderForTest();
            if (!TryAcquireUdpLogSlot(pid, targetHost, targetPort, now))
            {
                return;
            }

            bool isBlocked = decision.Action == RuleAction.Block || !string.IsNullOrEmpty(blockReasonOverride);
            string logResult;
            string logColor;
            string details = string.Empty;
            string? flagUrl = null;
            string blockReason = string.Empty;

            if (isBlocked)
            {
                string reason = !string.IsNullOrEmpty(blockReasonOverride) ? blockReasonOverride! : (decision.ReasonCode ?? string.Empty);
                logResult = string.IsNullOrEmpty(reason) ? "BLOCKED" : $"BLOCKED ({reason})";
                logColor = "#FF5555";
                blockReason = !string.IsNullOrEmpty(blockReasonOverride) ? blockReasonOverride! : (decision.Explanation ?? string.Empty);
            }
            else if (decision.Action == RuleAction.Proxy)
            {
                logResult = decision.Proxy != null ? $"Proxy: {decision.Proxy.Name}" : "Proxied";
                logColor = "#55FF55";
                details = decision.Proxy != null ? $"{decision.Proxy.Name} ({decision.Proxy.Endpoint})" : string.Empty;
                if (decision.Proxy != null && !string.IsNullOrEmpty(decision.Proxy.CountryCode))
                {
                    flagUrl = $"https://flagcdn.com/w40/{decision.Proxy.CountryCode.ToLower()}.png";
                }
            }
            else
            {
                logResult = "Direct";
                logColor = "#AAAAAA";
            }

            string? resolvedDomain = null;
            bool isExactForward = false;
            if (!string.IsNullOrWhiteSpace(targetHost) && targetHost != "*")
            {
                if (IPAddress.TryParse(targetHost, out _))
                {
                    resolvedDomain = DnsDomainCorrelationService.ResolveDomainOrQueueLookup(targetHost, out isExactForward);
                }
                else if (decision.ResolvedDirectAddresses is { Length: > 0 })
                {
                    DnsDomainCorrelationService.RecordHostnameAddresses(targetHost, decision.ResolvedDirectAddresses, isExactForward: true);
                }
                else
                {
                    DnsDomainCorrelationService.WarmHostnameInBackground(targetHost);
                }
            }

            string hostDisplay = targetPort > 0
                ? WfpPathAndEndpointHelper.FormatEndpoint(targetHost, targetPort)
                : targetHost;

            var historyItem = _trafficMonitor.CreateConnectionItem(
                processName,
                null,
                hostDisplay,
                logResult,
                details,
                flagUrl,
                logColor,
                TrafficType.UDP,
                processPath);
            if (historyItem != null)
            {
                if (!string.IsNullOrWhiteSpace(resolvedDomain))
                {
                    historyItem.ResolvedDomain = resolvedDomain;
                }
                _trafficMonitor.CompleteConnection(historyItem);
            }

            OnConnectionLog?.Invoke(new ConnectionLog
            {
                TimestampUtc = now,
                Time = now.ToLocalTime().ToString("HH:mm:ss"),
                ProcessName = processName,
                ProcessPath = processPath,
                Host = hostDisplay,
                ResolvedDomain = resolvedDomain,
                IsExactForwardDomain = isExactForward,
                Result = logResult,
                Color = logColor,
                CountryFlagUrl = flagUrl,
                Type = TrafficType.UDP,
                Direction = TrafficDirection.Outbound,
                BlockReason = blockReason
            });
        }

        private static bool AreIpAddressesEqual(IPAddress a, IPAddress b)
        {
            IPAddress normA = a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a;
            IPAddress normB = b.IsIPv4MappedToIPv6 ? b.MapToIPv4() : b;
            return normA.Equals(normB);
        }

        private async Task HandleSocks5UdpAssociate(NetworkStream stream, ProcessIdentity processIdentity, IPAddress? controlClientIp, CancellationToken token)
        {
            int pid = processIdentity.Pid;
            string processName = processIdentity.Name;
            string processPath = processIdentity.Path;
            IPEndPoint? latestClientEndpoint = null;
            string appIdForPolicy = GetEffectivePolicyAppId(processName, processPath);

            // Map: Destination (Host:Port) -> Direct UdpClient
            var directUdpClients = new ConcurrentDictionary<string, UdpClient>();
            // Map: Proxy relay key -> upstream SOCKS5 UDP relay session (supports per-host Proxy rules & subscription/core profiles)
            var proxyRelays = new ConcurrentDictionary<string, Socks5UdpRelaySession>(StringComparer.Ordinal);
            using var relayInitGate = new SemaphoreSlim(1, 1);

            try
            {
                // Evaluate global UDP rule before opening relay socket or returning 0x00
                var decision = await ResolveActionWithReasonAsync(appIdForPolicy, "*", 0, "UDP", pid, token, identityFailureReason: processIdentity.FailureReason);
                if (decision.Action == RuleAction.Block && !string.Equals(decision.ReasonCode, "LanOnlyInternetBlocked", StringComparison.Ordinal))
                {
                    RecordUdpSessionEvent(pid, processName, processPath, "*", 0, decision);
                    byte[] blockRep = { 0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0 }; // 0x02 = Not allowed by ruleset
                    await stream.WriteAsync(blockRep, 0, blockRep.Length, token);
                    return;
                }

                using var udpSessionCts = CancellationTokenSource.CreateLinkedTokenSource(token);
                CancellationToken sessionToken = udpSessionCts.Token;

                using (var localUdp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
                {
                    int assignedPort = ((IPEndPoint)localUdp.Client.LocalEndPoint!).Port;

                    // Get local IP for the reply (use loopback for local clients)
                    var localIp = IPAddress.Loopback;
                    byte[] ipBytes = localIp.GetAddressBytes();

                    byte[] portBytes = BitConverter.GetBytes((ushort)assignedPort);
                    if (BitConverter.IsLittleEndian) Array.Reverse(portBytes);

                    async Task<Socks5UdpRelaySession> GetOrCreateRelayAsync(ProxyItem targetProxy)
                    {
                        string relayKey = Socks5Client.BuildRelaySessionKey(targetProxy);
                        if (proxyRelays.TryGetValue(relayKey, out var existing))
                        {
                            return existing;
                        }

                        await relayInitGate.WaitAsync(sessionToken).ConfigureAwait(false);
                        try
                        {
                            if (proxyRelays.TryGetValue(relayKey, out existing))
                            {
                                return existing;
                            }

                            var udpAssocResult = await Socks5Client.UdpAssociateAsync(targetProxy, sessionToken).ConfigureAwait(false);
                            TcpClient controlClient = udpAssocResult.ControlClient;
                            IPEndPoint relayEp = udpAssocResult.UdpRelay;

                            var relayUdp = new UdpClient();
                            try
                            {
                                relayUdp.Connect(relayEp);
                                Task recvTask = ReceiveFromProxyLoop(relayUdp, localUdp, () => latestClientEndpoint, processName, sessionToken);
                                var created = new Socks5UdpRelaySession(controlClient, relayUdp, relayEp, recvTask, _logger);
                                proxyRelays[relayKey] = created;

                                _trafficMonitor.CreateConnectionItem(processName, null, "UDP Relay", "Proxied",
                                    $"via {targetProxy.Name} ({targetProxy.IpAddress}:{relayEp.Port})", null, "#55FF55");
                                return created;
                            }
                            catch
                            {
                                relayUdp.Dispose();
                                SafeClose(controlClient);
                                throw;
                            }
                        }
                        finally
                        {
                            relayInitGate.Release();
                        }
                    }

                    ProxyItem? initialProxy = decision.Proxy;
                    if (initialProxy == null && _coordinator == null && _currentMode == RuleMode.BlackList && !string.IsNullOrEmpty(_blackListProxyId))
                    {
                        initialProxy = GetMainProxy();
                    }

                    if (initialProxy != null && initialProxy.Type == ProxyType.Socks5)
                    {
                        try
                        {
                            await GetOrCreateRelayAsync(initialProxy).ConfigureAwait(false);
                        }
                        catch (Exception ex)
                        {
                            _logger.Error("Socks5", $"Failed to establish UDP proxy: {ex.Message}");
                            _trafficMonitor.CreateConnectionItem(processName, null, "UDP Relay", "Failed",
                               $"Proxy Error: {ex.Message}", null, "#FF5555");
                            byte[] fail = { 0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
                            await stream.WriteAsync(fail, 0, fail.Length, sessionToken);
                            return;
                        }
                    }

                    // Send UDP ASSOCIATE success reply only after we are actually ready.
                    byte[] rep = new byte[10];
                    rep[0] = 0x05; // VER
                    rep[1] = 0x00; // SUCCESS
                    rep[2] = 0x00; // RSV
                    rep[3] = 0x01; // ATYP = IPv4
                    Buffer.BlockCopy(ipBytes, 0, rep, 4, 4);
                    Buffer.BlockCopy(portBytes, 0, rep, 8, 2);
                    await stream.WriteAsync(rep, 0, rep.Length, sessionToken);

                    // Background Task: Handle UDP Packets from Client
                    var udpLoopTask = Task.Run(async () =>
                    {
                        try
                        {
                            while (!sessionToken.IsCancellationRequested)
                            {
                                var result = await localUdp.ReceiveAsync(sessionToken);
                                if (controlClientIp != null && !AreIpAddressesEqual(result.RemoteEndPoint.Address, controlClientIp))
                                {
                                    continue;
                                }
                                latestClientEndpoint = result.RemoteEndPoint;

                                // Parse SOCKS5 UDP header
                                var (targetHost, targetPort, payload) = ParseUdpPacket(result.Buffer);
                                if (payload.Length == 0 || string.IsNullOrEmpty(targetHost)) continue;

                                _trafficMonitor.AddLiveTraffic(processName, payload.Length, false);

                                // Check specific rule for this target
                                var specificDecision = await ResolveActionWithReasonAsync(appIdForPolicy, targetHost, targetPort, "UDP", pid, sessionToken, identityFailureReason: processIdentity.FailureReason);
                                if (specificDecision.Action == RuleAction.Block)
                                {
                                    RecordUdpSessionEvent(pid, processName, processPath, targetHost, targetPort, specificDecision);
                                    continue;
                                }

                                if (specificDecision.Action == RuleAction.Proxy)
                                {
                                    if (specificDecision.Proxy != null && specificDecision.Proxy.Type == ProxyType.Socks5)
                                    {
                                        try
                                        {
                                            var relay = await GetOrCreateRelayAsync(specificDecision.Proxy).ConfigureAwait(false);
                                            await relay.UdpClient.SendAsync(result.Buffer, result.Buffer.Length);
                                            RecordUdpSessionEvent(pid, processName, processPath, targetHost, targetPort, specificDecision);
                                        }
                                        catch (OperationCanceledException) when (sessionToken.IsCancellationRequested)
                                        {
                                            break;
                                        }
                                        catch (Exception ex)
                                        {
                                            _logger.Warning("Socks5", $"Dropped UDP packet for {targetHost}:{targetPort} ({processName}): SOCKS5 UDP relay error ({ex.Message}) (fail-closed).");
                                        }
                                    }
                                    else
                                    {
                                        // Fail-closed: drop packet when Proxy is required but SOCKS5 UDP relay is unavailable
                                        _logger.Warning("Socks5", $"Dropped UDP packet for {targetHost}:{targetPort} ({processName}): Proxy required but SOCKS5 UDP relay is unavailable (fail-closed).");
                                        RecordUdpSessionEvent(pid, processName, processPath, targetHost, targetPort, specificDecision, blockReasonOverride: "UdpRelayUnavailable");
                                        continue;
                                    }
                                }
                                else
                                {
                                    // Direct Connection
                                    string key = $"{targetHost}:{targetPort}";
                                    if (!directUdpClients.TryGetValue(key, out var directClient))
                                    {
                                        directClient = new UdpClient();
                                        try
                                        {
                                            IPAddress? targetIp = specificDecision.ResolvedDirectAddresses is { Length: > 0 }
                                                ? OrderAddressesPreferIPv4(specificDecision.ResolvedDirectAddresses)[0]
                                                : null;
                                            if (targetIp == null && !IPAddress.TryParse(targetHost, out targetIp))
                                            {
                                                IPAddress[]? addresses = DnsLookupOverride != null
                                                    ? await DnsLookupOverride(targetHost, sessionToken).ConfigureAwait(false)
                                                    : await Dns.GetHostAddressesAsync(targetHost, sessionToken).ConfigureAwait(false);
                                                if (addresses == null || addresses.Length == 0)
                                                {
                                                    _logger.Warning("Socks5", $"Dropped UDP packet for {targetHost}:{targetPort} ({processName}): DNS resolution returned no addresses (fail-closed).");
                                                    directClient.Dispose();
                                                    continue;
                                                }
                                                targetIp = OrderAddressesPreferIPv4(addresses)[0];
                                            }
                                            if (targetIp == null || IsInternalProxyLoopbackPortTarget(targetHost, targetPort, new[] { targetIp }))
                                            {
                                                _logger.Warning("Socks5", $"Dropped UDP packet for {targetHost}:{targetPort} ({processName}): invalid or internal target (fail-closed).");
                                                directClient.Dispose();
                                                continue;
                                            }

                                            directClient.Connect(targetIp, targetPort);
                                            directUdpClients[key] = directClient;

                                            // Response Loop for Direct
                                            _ = ReceiveDirectUdpLoop(directClient, localUdp, () => latestClientEndpoint, targetHost, targetPort, processName, sessionToken);
                                        }
                                        catch
                                        {
                                            directClient.Dispose();
                                            continue;
                                        }
                                    }
                                    await directClient.SendAsync(payload, payload.Length);
                                    RecordUdpSessionEvent(pid, processName, processPath, targetHost, targetPort, specificDecision);
                                }
                            }
                        }
                        catch (OperationCanceledException) { }
                        catch (ObjectDisposedException) { }
                        catch (Exception ex)
                        {
                            _logger.Debug("Socks5", $"UDP relay loop ended: {ex.Message}");
                        }
                    }, sessionToken);

                    // TCP Keep-Alive Loop: closing the TCP control connection terminates the UDP relay
                    try
                    {
                        byte[] buf = new byte[1024];
                        while (true)
                        {
                            int read = await stream.ReadAsync(buf, 0, buf.Length, sessionToken);
                            if (read == 0) break;
                        }
                    }
                    catch (Exception ex) when (ex is IOException || ex is ObjectDisposedException || ex is OperationCanceledException)
                    {
                        // Normal TCP control stream closure
                    }
                    finally
                    {
                        udpSessionCts.Cancel();
                    }

                    try { await udpLoopTask; }
                    catch (OperationCanceledException) { /* Expected on control stream close */ }
                    catch (Exception ex) { _logger.Debug("Socks5", $"UDP loop teardown: {ex.Message}"); }

                    foreach (var relay in proxyRelays.Values)
                    {
                        try { await relay.ReceiveTask; }
                        catch (OperationCanceledException) { /* Expected on control stream close */ }
                        catch (Exception ex) { _logger.Debug("Socks5", $"Proxy UDP loop teardown: {ex.Message}"); }
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.Error("Socks5", $"UDP Associate failed: {ex.Message}");
            }
            finally
            {
                foreach (var relay in proxyRelays.Values)
                {
                    try { relay.Dispose(); }
                    catch (Exception ex) { _logger.Debug("Socks5", $"Proxy UDP relay dispose failed: {ex.Message}"); }
                }

                foreach (var c in directUdpClients.Values)
                {
                    try { c.Dispose(); }
                    catch (Exception ex) { _logger.Debug("Socks5", $"Direct UDP client dispose failed: {ex.Message}"); }
                }
            }
        }

        private (string Host, int Port, byte[] Payload) ParseUdpPacket(byte[] packet)
        {
            if (packet.Length < 7) return ("", 0, Array.Empty<byte>());
            if (packet[0] != 0x00 || packet[1] != 0x00) return ("", 0, Array.Empty<byte>());
            if (packet[2] != 0x00) return ("", 0, Array.Empty<byte>()); // Fragmentation is unsupported

            int offset = 3;
            byte atyp = packet[offset++];
            string host = "";
            if (atyp == 0x01) { if (packet.Length < offset + 4 + 2) return ("", 0, Array.Empty<byte>()); host = new IPAddress(packet[offset..(offset + 4)]).ToString(); offset += 4; }
            else if (atyp == 0x03) { byte len = packet[offset++]; if (packet.Length < offset + len + 2) return ("", 0, Array.Empty<byte>()); host = Encoding.ASCII.GetString(packet, offset, len); offset += len; }
            else if (atyp == 0x04) { if (packet.Length < offset + 16 + 2) return ("", 0, Array.Empty<byte>()); host = new IPAddress(packet[offset..(offset + 16)]).ToString(); offset += 16; }
            else return ("", 0, Array.Empty<byte>());

            if (packet.Length < offset + 2) return ("", 0, Array.Empty<byte>());
            int port = (packet[offset] << 8) | packet[offset + 1];
            offset += 2;
            if (packet.Length < offset) return ("", 0, Array.Empty<byte>());
            byte[] payload = new byte[packet.Length - offset];
            if (payload.Length > 0) Buffer.BlockCopy(packet, offset, payload, 0, payload.Length);
            return (host, port, payload);
        }

        private async Task ReceiveFromProxyLoop(UdpClient proxyUdp, UdpClient localUdp, Func<IPEndPoint?> getClientEndpoint,
            string processName, CancellationToken token)
        {
            try
            {
                while (!token.IsCancellationRequested)
                {
                    var result = await proxyUdp.ReceiveAsync(token);
                    var clientEndpoint = getClientEndpoint();
                    if (clientEndpoint == null) continue;

                    // Forward response back to client (packet already has SOCKS5 header from proxy)
                    await localUdp.SendAsync(result.Buffer, result.Buffer.Length, clientEndpoint);

                    // Log download traffic (extract payload size)
                    var (_, _, payload) = ParseUdpPacket(result.Buffer);
                    _trafficMonitor.AddLiveTraffic(processName, payload.Length, true);
                }
            }
            catch (Exception ex) { _logger.Debug("Socks5", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"ReceiveProxyUdpLoop ended: {ex.Message}")); }
        }

        private async Task ReceiveDirectUdpLoop(UdpClient directClient, UdpClient localUdp, Func<IPEndPoint?> getClientEndpoint,
            string originalHost, int originalPort, string processName, CancellationToken token)
        {
            try
            {
                while (!token.IsCancellationRequested)
                {
                    var result = await directClient.ReceiveAsync(token);
                    var clientEndpoint = getClientEndpoint();
                    if (clientEndpoint == null) continue;

                    // Wrap response in SOCKS5 UDP header for client
                    byte[] wrappedPacket = Socks5Client.PackUdp(result.Buffer, originalHost, originalPort);
                    await localUdp.SendAsync(wrappedPacket, wrappedPacket.Length, clientEndpoint);

                    _trafficMonitor.AddLiveTraffic(processName, result.Buffer.Length, true);
                }
            }
            catch (Exception ex) { _logger.Debug("Socks5", ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"ReceiveDirectUdpLoop ended: {ex.Message}")); }
        }

        private async Task<byte[]?> EstablishHttpConnectTunnelAsync(Stream stream, string targetHost, int targetPort, string? user, string? pass, CancellationToken token)
        {
            string formattedEndpoint = WfpPathAndEndpointHelper.FormatEndpoint(targetHost, targetPort);
            var sb = new StringBuilder();
            sb.Append($"CONNECT {formattedEndpoint} HTTP/1.1\r\n");
            sb.Append($"Host: {formattedEndpoint}\r\n");

            if (!string.IsNullOrEmpty(user))
            {
                string creds = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{user}:{pass}"));
                sb.Append($"Proxy-Authorization: Basic {creds}\r\n");
            }
            sb.Append("\r\n");

            byte[] req = Encoding.ASCII.GetBytes(sb.ToString());
            await stream.WriteAsync(req.AsMemory(), token);
            await stream.FlushAsync(token);

            // Read Response Headers in chunks using ArrayPool buffer
            byte[] buffer = ArrayPool<byte>.Shared.Rent(4096);
            int totalRead = 0;
            const int maxHeaderBytes = 81920;

            try
            {
                while (true)
                {
                    if (totalRead >= buffer.Length)
                    {
                        if (totalRead >= maxHeaderBytes)
                            throw new IOException("Proxy response headers too large.");

                        byte[] newBuffer = ArrayPool<byte>.Shared.Rent(buffer.Length * 2);
                        Buffer.BlockCopy(buffer, 0, newBuffer, 0, totalRead);
                        ArrayPool<byte>.Shared.Return(buffer);
                        buffer = newBuffer;
                    }

                    int bytesRead = await stream.ReadAsync(buffer.AsMemory(totalRead, buffer.Length - totalRead), token);
                    if (bytesRead == 0)
                        throw new IOException("Proxy closed connection unexpectedly during handshake.");

                    int scanStart = Math.Max(0, totalRead - 3);
                    totalRead += bytesRead;

                    // Search for "\r\n\r\n" or "\n\n"
                    int headerEnd = -1;
                    for (int i = scanStart; i <= totalRead - 2; i++)
                    {
                        if (i <= totalRead - 4 &&
                            buffer[i] == '\r' && buffer[i + 1] == '\n' &&
                            buffer[i + 2] == '\r' && buffer[i + 3] == '\n')
                        {
                            headerEnd = i + 4;
                            break;
                        }
                        if (buffer[i] == '\n' && buffer[i + 1] == '\n')
                        {
                            headerEnd = i + 2;
                            break;
                        }
                    }

                    if (headerEnd >= 0)
                    {
                        string headerText = Encoding.ASCII.GetString(buffer, 0, headerEnd);
                        string statusLine = headerText.Split('\n')[0].Trim();

                        if (!IsHttp200StatusLine(statusLine))
                        {
                            throw new IOException($"Proxy handshake failed: {statusLine}");
                        }

                        int leftoverCount = totalRead - headerEnd;
                        if (leftoverCount > 0)
                        {
                            byte[] leftover = new byte[leftoverCount];
                            Buffer.BlockCopy(buffer, headerEnd, leftover, 0, leftoverCount);
                            return leftover;
                        }

                        return null;
                    }

                    if (totalRead > maxHeaderBytes)
                        throw new IOException("Proxy response headers too large.");
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }
        }

        private static bool IsHttp200StatusLine(string statusLine)
        {
            if (string.IsNullOrWhiteSpace(statusLine) || !statusLine.StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            string[] parts = statusLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            return parts.Length >= 2 && string.Equals(parts[1], "200", StringComparison.Ordinal);
        }
    }
}
