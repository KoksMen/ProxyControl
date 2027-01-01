using Microsoft.Win32;
using ProxyControl.Contracts;
using ProxyControl.Diagnostics;
using ProxyControl.Domain;
using ProxyControl.Models;
using ProxyControl.Services;
using ProxyControl.Helpers;
using System;
using System.Collections.Generic;
using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;

namespace ProxyControl.ViewModels
{
    public class MainViewModel : INotifyPropertyChanged
    {
        private readonly INetworkCoordinator _networkCoordinator;
        public SubscriptionsViewModel SubscriptionsVm { get; }
        public RulesNextViewModel RulesNextVm { get; }

        internal bool TryMatchFastRule(string app, string host, out TrafficRule? rule) =>
            (IsBlackListMode ? _proxyService.CurrentFastBlackIndex : _proxyService.CurrentFastWhiteIndex)
                .Match(app, host, DateTime.Now, out rule);
        public FirewallMonitorViewModel FirewallMonitorVm { get; }
        private readonly TcpProxyService _proxyService;
        private readonly DnsProxyService _dnsProxyService;
        private readonly TunService _tunService;
        private readonly SettingsService _settingsService;
        private readonly ILifecycleSystemOperations _lifecycleOps;
        private readonly IProcessCatalogService _processCatalog;
        private readonly AppLoggerService _appLogger;
        private readonly GithubUpdateService _updateService;
        private readonly TrafficMonitorService _trafficMonitorService;
        private readonly SiteIconCacheService _siteIconCacheService;
        private bool _hasPendingRestart;



        private AppConfig _config;
        // private CancellationTokenSource _enforceCts; // Unused in TUN mode
        private CancellationTokenSource? _saveDebounceCts;
        private CancellationTokenSource? _dohStatusRefreshCts;
        private bool _suppressSave = false;
        private string _dohSaveStatus = GetLocalizedString("MainVm_DohSaved", "Saved");
        private string _dohTransportStatus = string.Empty;
        private string _primaryDnsStatus = "Unknown";
        private string _primaryDnsStatusDetails = GetLocalizedString("MainVm_NotChecked", "Not checked");
        private string _fallbackDnsStatus = "Unknown";
        private string _fallbackDnsStatusDetails = GetLocalizedString("MainVm_NotChecked", "Not checked");
        private bool _isDnsCheckInProgress;
        private readonly ConcurrentQueue<ConnectionLog> _pendingConnectionLogs = new();
        private int _pendingConnectionLogCount;
        private readonly DispatcherTimer _uiBatchTimer;
        private readonly DispatcherTimer? _expiredRulesTimer;
        private const int DefaultUiBatchIntervalMs = 275;
        private const int MaxPendingConnectionLogs = 10000;
        private const int MaxVisibleConnectionLogs = 2500;
        private readonly DeduplicatingEventBuffer<ConnectionLog, LogDuplicateKey> _logsBuffer = new(
            MaxVisibleConnectionLogs,
            l => l.ProcessName,
            LogDuplicateKey.From,
            LogDuplicateKeyComparer.Instance,
            l => l.CloneForAggregation(),
            MergeConnectionLogs);
        private IReadOnlyList<ConnectionLog> _latestWfpLogsSnapshot = Array.Empty<ConnectionLog>();
        private readonly HashSet<string> _hiddenProcessSet = new(StringComparer.OrdinalIgnoreCase);
        private bool _isHiddenLogsPopupOpen;
        private bool _isHiddenActivityPopupOpen;
        private readonly bool _skipStartupSideEffects;
        private readonly CancellationTokenSource _startupCts = new();
        private CancellationTokenSource? _fwPollCts;
        private CancellationTokenSource? _ruleIconsCts;
        private volatile bool _isUiUpdatesPaused;
        private readonly List<ConnectionLog> _pausedLogsBuffer = new();
        private IReadOnlyList<ConnectionLog>? _pendingWfpLogsSnapshot;
        private IReadOnlyList<ConnectionLog>? _pendingPausedWfpLogs;
        private string _lastWfpSnapshotFingerprint = string.Empty;
        private long _lastCoreLogSequence;
        private readonly object _coreLogDedupSync = new();
        private readonly HashSet<string> _seenCoreLogFallbackKeys = new(StringComparer.Ordinal);
        private readonly Queue<string> _seenCoreLogFallbackOrder = new();
        private const int MaxSeenCoreLogFallbackKeys = 4096;
        private long _logsDataVersion;
        private long _lastRebuiltLogsVersion = -1;
        private bool _hasRebuiltLogsDisplay;
        private bool _lastRebuiltHideDuplicates;
        internal int LogsRebuildCountForTest { get; private set; }
        private IReadOnlyList<RuleGroupInfo>? _cachedRuleGroups;
        private IReadOnlyList<AppRuleInfo>? _cachedSelectedGroupApps;
        private IReadOnlyList<TrafficRule>? _cachedSelectedGroupRules;
        private IReadOnlyList<string>? _cachedExistingGroups;

        private void InvalidateRuleProjectionCaches()
        {
            _cachedRuleGroups = null;
            _cachedSelectedGroupApps = null;
            _cachedSelectedGroupRules = null;
            _cachedExistingGroups = null;
        }

        private readonly SemaphoreSlim _siteIconConcurrency = new(4, 4);
        private readonly CancellationTokenSource _connectionIconCts = new();
        private readonly Channel<ConnectionIconRequest> _connectionIconQueue =
            Channel.CreateBounded<ConnectionIconRequest>(new BoundedChannelOptions(256)
            {
                SingleReader = true,
                SingleWriter = false,
                FullMode = BoundedChannelFullMode.DropOldest
            });
        private readonly List<TrafficRule> _temporaryBlackListRules = new();
        private readonly List<TrafficRule> _temporaryWhiteListRules = new();

        private sealed record ConnectionIconRequest(
            string Host,
            Action<ImageSource?> Assign);

        private enum LogTransportKind
        {
            Proxy,
            Tun,
            Wfp
        }

        private readonly record struct LogDuplicateKey(
            string ProcessName,
            string Host,
            LogTransportKind TransportKind,
            TrafficType Type,
            TrafficDirection Direction,
            string Result)
        {
            public static LogDuplicateKey From(ConnectionLog log)
            {
                string result = (log.Result ?? string.Empty).Trim();
                bool isTun = !log.IsWfpBlocked && (
                    string.Equals(result, "TUN", StringComparison.OrdinalIgnoreCase)
                    || result.StartsWith("TUN ", StringComparison.OrdinalIgnoreCase)
                    || result.StartsWith("TUN:", StringComparison.OrdinalIgnoreCase)
                    || result.Contains(" TUN ", StringComparison.OrdinalIgnoreCase)
                    || result.Contains("(TUN)", StringComparison.OrdinalIgnoreCase)
                    || result.Contains("[TUN]", StringComparison.OrdinalIgnoreCase));
                LogTransportKind transport = log.IsWfpBlocked
                    ? LogTransportKind.Wfp
                    : isTun
                        ? LogTransportKind.Tun
                        : LogTransportKind.Proxy;

                return new LogDuplicateKey(
                    (log.ProcessName ?? string.Empty).Trim(),
                    (log.Host ?? string.Empty).Trim(),
                    transport,
                    log.Type,
                    log.Direction,
                    result);
            }
        }

        private sealed class LogDuplicateKeyComparer : IEqualityComparer<LogDuplicateKey>
        {
            public static readonly LogDuplicateKeyComparer Instance = new();

            public bool Equals(LogDuplicateKey x, LogDuplicateKey y) =>
                x.Type == y.Type
                && x.TransportKind == y.TransportKind
                && x.Direction == y.Direction
                && string.Equals(x.ProcessName, y.ProcessName, StringComparison.OrdinalIgnoreCase)
                && string.Equals(x.Host, y.Host, StringComparison.OrdinalIgnoreCase)
                && string.Equals(x.Result, y.Result, StringComparison.OrdinalIgnoreCase);

            public int GetHashCode(LogDuplicateKey obj)
            {
                var hc = new HashCode();
                hc.Add(obj.ProcessName, StringComparer.OrdinalIgnoreCase);
                hc.Add(obj.Host, StringComparer.OrdinalIgnoreCase);
                hc.Add(obj.TransportKind);
                hc.Add(obj.Type);
                hc.Add(obj.Direction);
                hc.Add(obj.Result, StringComparer.OrdinalIgnoreCase);
                return hc.ToHashCode();
            }
        }

        public string DohSaveStatus
        {
            get => _dohSaveStatus;
            private set
            {
                if (_dohSaveStatus != value)
                {
                    _dohSaveStatus = value;
                    OnPropertyChanged();
                }
            }
        }

        // TUN Mode (WebRTC/UDP bypass)
        private bool _isTunMode;
        private CancellationTokenSource? _tunRefreshCts;

        public IEnumerable<ProxyRoutingMode> RoutingModes => Enum.GetValues(typeof(ProxyRoutingMode)).Cast<ProxyRoutingMode>();

        public ProxyRoutingMode RoutingMode
        {
            get => _config.RoutingMode ?? GetLegacyRoutingMode();
            set
            {
                if (RoutingMode == value) return;
                // TUN and Mixed modes are allowed even without an active proxy (traffic falls back to Direct).
                _tunRefreshCts?.Cancel();
                _config.RoutingMode = value;
                SynchronizeLegacyRoutingFlags(value);
                if (!UseImmediateRuleReapplyV350)
                {
                    HasPendingRestart = true;
                }
                OnPropertyChanged();
                OnPropertyChanged(nameof(IsTunMode));
                OnPropertyChanged(nameof(IsSystemProxyEnabled));
                OnPropertyChanged(nameof(IsSystemProxyMode));
                OnPropertyChanged(nameof(IsTunOnlyMode));
                OnPropertyChanged(nameof(IsMixedMode));
                OnPropertyChanged(nameof(TunModeStatus));
                RequestSaveSettings();
                if (UseImmediateRuleReapplyV350)
                {
                    _ = ToggleTunModeAsync();
                }
                else
                {
                    UpdatePendingRoutingStatus();
                }
            }
        }

        public bool IsSystemProxyEnabled => UsesSystemProxy(RoutingMode);
        public bool IsSystemProxyMode
        {
            get => RoutingMode == ProxyRoutingMode.SystemProxy;
            set { if (value) RoutingMode = ProxyRoutingMode.SystemProxy; }
        }

        public bool IsTunOnlyMode
        {
            get => RoutingMode == ProxyRoutingMode.Tun;
            set { if (value) RoutingMode = ProxyRoutingMode.Tun; }
        }

        public bool IsMixedMode
        {
            get => RoutingMode == ProxyRoutingMode.Mixed;
            set { if (value) RoutingMode = ProxyRoutingMode.Mixed; }
        }

        private CoreEngineKind _activeCoreEngine = CoreEngineKind.SingBox;

        public CoreEngineKind ActiveCoreEngine
        {
            get => _activeCoreEngine;
            set
            {
                if (_activeCoreEngine == value) return;
                _activeCoreEngine = value;
                OnPropertyChanged(nameof(ActiveCoreEngine));
                OnPropertyChanged(nameof(IsSingBoxCoreSelected));
                OnPropertyChanged(nameof(IsXrayCoreSelected));
                OnPropertyChanged(nameof(ActiveDnsEngineLabel));
                ApplyConfig();
                SaveSettingsNow();
            }
        }

        public bool IsSingBoxCoreSelected
        {
            get => _activeCoreEngine == CoreEngineKind.SingBox;
            set { if (value) ActiveCoreEngine = CoreEngineKind.SingBox; }
        }

        public bool IsXrayCoreSelected
        {
            get => _activeCoreEngine == CoreEngineKind.Xray;
            set { if (value) ActiveCoreEngine = CoreEngineKind.Xray; }
        }

        public bool IsTunMode
        {
            get => _isTunMode;
            set
            {
                if (_isTunMode != value)
                {
                    RoutingMode = value
                        ? (IsSystemProxyEnabled ? ProxyRoutingMode.Mixed : ProxyRoutingMode.Tun)
                        : ProxyRoutingMode.SystemProxy;
                }
            }
        }

        private ProxyRoutingMode GetLegacyRoutingMode()
        {
            return _config.IsTunMode
                ? (_config.IsSystemProxyEnabled ? ProxyRoutingMode.Mixed : ProxyRoutingMode.Tun)
                : ProxyRoutingMode.SystemProxy;
        }

        private static bool UsesTun(ProxyRoutingMode mode) => mode is ProxyRoutingMode.Tun or ProxyRoutingMode.Mixed;
        private static bool UsesSystemProxy(ProxyRoutingMode mode) => mode is ProxyRoutingMode.SystemProxy or ProxyRoutingMode.Mixed;

        private void SynchronizeLegacyRoutingFlags(ProxyRoutingMode mode)
        {
            _isTunMode = UsesTun(mode);
            _config.IsTunMode = _isTunMode;
            _config.IsSystemProxyEnabled = UsesSystemProxy(mode);
        }

        private void NormalizeRoutingMode()
        {
            var mode = _config.RoutingMode ?? GetLegacyRoutingMode();
            _config.RoutingMode = mode;
            SynchronizeLegacyRoutingFlags(mode);
        }

        public bool CanEnableTunMode => true;
        private string? _lastCoreError;

        public string TunModeStatus
        {
            get
            {
                if (!string.IsNullOrWhiteSpace(_lastCoreError))
                {
                    return GetLocalizedString("CoreErrorStatus", "Core error");
                }

                if (!IsProxyRunning)
                {
                    return GetLocalizedString("OffStatus", "Off");
                }

                if (!UseImmediateRuleReapplyV350 && HasPendingRestart && RoutingMode != _activePolicyRoutingMode)
                {
                    return GetLocalizedString("PendingApplyStatus", "Pending apply");
                }

                string coreLabel = _activeCoreEngine == CoreEngineKind.Xray ? "Xray" : "sing-box";
                return RoutingMode switch
                {
                    ProxyRoutingMode.SystemProxy => $"{GetLocalizedString("SystemProxyStatus", "System proxy")} ({coreLabel})",
                    ProxyRoutingMode.Tun => _isTunMode ? $"TUN ({coreLabel})" : GetLocalizedString("TunOffStatus", "TUN off"),
                    ProxyRoutingMode.Mixed => _isTunMode ? $"Mixed ({coreLabel})" : GetLocalizedString("MixedStartingStatus", "Mixed starting"),
                    _ => GetLocalizedString("OffStatus", "Off")
                };
            }
        }

        public IEnumerable<RuleAction> ActionTypes => Enum.GetValues(typeof(RuleAction)).Cast<RuleAction>();
        public IEnumerable<BlockDirection> BlockDirectionTypes => Enum.GetValues(typeof(BlockDirection)).Cast<BlockDirection>();

        private string _currentView = "Rules";
        private bool _logsDisplayDirty;
        private bool _pauseHiddenTabUiUpdates;

        public string CurrentView
        {
            get => _currentView;
            set
            {
                if (_currentView == value) return;
                _currentView = value;
                OnPropertyChanged();
                UpdateEffectiveUiPauseState();
            }
        }

        private bool _isLogsLoading;
        public bool IsLogsLoading
        {
            get => _isLogsLoading;
            private set
            {
                if (_isLogsLoading == value) return;
                _isLogsLoading = value;
                OnPropertyChanged();
            }
        }

        private bool _isMonitorLoading;
        public bool IsMonitorLoading
        {
            get => _isMonitorLoading;
            private set
            {
                if (_isMonitorLoading == value) return;
                _isMonitorLoading = value;
                OnPropertyChanged();
            }
        }

        public Task NavigateToViewAsync(string view)
        {
            if (string.Equals(view, "FirewallMonitor", StringComparison.Ordinal))
            {
                _ = RefreshWfpBlockedEventsAsync();
                _ = FirewallMonitorVm.LoadActiveRulesAsync();
                _ = PollLiveOsConnectionsAsync();
                EnqueueVisibleMonitorEventSiteIcons();
            }

            if (_currentView == view)
                return Task.CompletedTask;

            IsLogsLoading = false;
            IsMonitorLoading = false;
            CurrentView = view;
            return Task.CompletedTask;
        }

        public Task LoadLogsAsync() => NavigateToViewAsync("Logs");

        private string _currentVersion = ProxyControl.Contracts.AppVersionInfo.GetAssemblyVersion(typeof(MainViewModel).Assembly);
        public string CurrentVersion
        {
            get => _currentVersion;
            set { _currentVersion = value; OnPropertyChanged(); }
        }





        public ICommand SavePresetCommand { get; }
        public ICommand LoadPresetCommand { get; }
        public ICommand DeletePresetCommand { get; }
        public ICommand CreateEmptyPresetCommand { get; }
        public ICommand SaveProfileCommand { get; }
        public ICommand LoadProfileCommand { get; }
        public ICommand DeleteProfileCommand { get; }
        public ICommand CreateEmptyProfileCommand { get; }

        public ICommand NavigateCommand { get; }

        private ProxyItem? _tunProxy;
        public ProxyItem? TunProxy
        {
            get
            {
                if (_tunProxy != null) return _tunProxy;
                if (!string.IsNullOrWhiteSpace(_config?.TunProxyId))
                {
                    return AvailableRuleProxies.FirstOrDefault(p =>
                        string.Equals(p.Id, _config.TunProxyId, StringComparison.OrdinalIgnoreCase));
                }
                return null;
            }
            set
            {
                if (value != null && !CanSelectAsDefaultProxy(value))
                {
                    return;
                }
                if (_tunProxy != value)
                {
                    _tunProxy = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(CanEnableTunMode)); // Notify dependency
                    if (_config != null && _tunProxy != null)
                    {
                        _config.TunProxyId = _tunProxy.Id;
                        RequestSaveSettings();
                    }

                    RefreshTunIfRunning();
                }
            }
        }

        public ObservableCollection<ProxyItem> Proxies { get; set; } = new ObservableCollection<ProxyItem>();
        public ObservableCollection<TrafficRule> RulesList { get; set; } = new ObservableCollection<TrafficRule>();
        public ObservableCollection<ConnectionLog> Logs { get; set; } = new BatchObservableCollection<ConnectionLog>();
        public int UiBatchIntervalMs => (int)_uiBatchTimer.Interval.TotalMilliseconds;
        public bool IsUiUpdatesPaused => _isUiUpdatesPaused;
        public bool IsMonitorUiUpdatesPaused => _trafficMonitorService.IsUiRedrawPaused;
        public ObservableCollection<ActiveProcessInfo> ActiveProcesses { get; } = new();
        public ICollectionView ActiveProcessesView { get; private set; } = null!;
        private readonly ObservableCollection<ConnectionHistoryItem> _emptyMonitorConnections = new ObservableCollection<ConnectionHistoryItem>();

        public IReadOnlyList<string> LogTypeFilters { get; } = new[] { "All", "TCP", "UDP", "DNS", "HTTPS", "WebSocket" };
        public IReadOnlyList<string> LogResultFilters { get; } = new[] { "All", "Proxy", "Direct", "Blocked" };
        public IReadOnlyList<string> LogDirectionFilters => WfpPathAndEndpointHelper.TrafficDirectionFilterOptions;

        private bool _showWfpBlockedOnly;
        public bool ShowWfpBlockedOnly
        {
            get => _showWfpBlockedOnly;
            set
            {
                if (_showWfpBlockedOnly == value) return;
                _showWfpBlockedOnly = value;
                OnPropertyChanged();
                RefreshConnectionLogFilters();
                if (value)
                {
                    _ = RefreshWfpBlockedEventsAsync();
                }
            }
        }

        private string _logSearchText = "";
        public string LogSearchText
        {
            get => _logSearchText;
            set { _logSearchText = value; OnPropertyChanged(); ScheduleConnectionLogFilterRefresh(); }
        }

        private string _logTypeFilter = "All";
        public string LogTypeFilter
        {
            get => _logTypeFilter;
            set { _logTypeFilter = value; OnPropertyChanged(); RefreshConnectionLogFilters(); }
        }

        private string _logResultFilter = "All";
        public string LogResultFilter
        {
            get => _logResultFilter;
            set { _logResultFilter = value; OnPropertyChanged(); RefreshConnectionLogFilters(); }
        }

        private string _logDirectionFilter = "All";
        public string LogDirectionFilter
        {
            get => _logDirectionFilter;
            set
            {
                string normalized = WfpPathAndEndpointHelper.NormalizeDirectionFilter(value);
                if (string.Equals(_logDirectionFilter, normalized, StringComparison.Ordinal)) return;
                _logDirectionFilter = normalized;
                OnPropertyChanged();
                RefreshConnectionLogFilters();
            }
        }

        private string _logProcessFilter = "";
        public string LogProcessFilter
        {
            get => _logProcessFilter;
            set { _logProcessFilter = value; OnPropertyChanged(); ScheduleConnectionLogFilterRefresh(); }
        }

        private string _logHostFilter = "";
        public string LogHostFilter
        {
            get => _logHostFilter;
            set { _logHostFilter = value; OnPropertyChanged(); ScheduleConnectionLogFilterRefresh(); }
        }

        private string _logResultTextFilter = "";
        public string LogResultTextFilter
        {
            get => _logResultTextFilter;
            set { _logResultTextFilter = value; OnPropertyChanged(); ScheduleConnectionLogFilterRefresh(); }
        }

        private string _logCountryFilter = "";
        public string LogCountryFilter
        {
            get => _logCountryFilter;
            set { _logCountryFilter = value; OnPropertyChanged(); ScheduleConnectionLogFilterRefresh(); }
        }

        private string _monitorSearchText = "";
        public string MonitorSearchText
        {
            get => _monitorSearchText;
            set { _monitorSearchText = value; OnPropertyChanged(); ScheduleConnectionLogFilterRefresh(); }
        }

        private string _monitorTypeFilter = "All";
        public string MonitorTypeFilter
        {
            get => _monitorTypeFilter;
            set { _monitorTypeFilter = value; OnPropertyChanged(); RefreshConnectionLogFilters(); }
        }

        private string _monitorResultFilter = "All";
        public string MonitorResultFilter
        {
            get => _monitorResultFilter;
            set { _monitorResultFilter = value; OnPropertyChanged(); RefreshConnectionLogFilters(); }
        }

        private string _monitorHostFilter = "";
        private string _monitorProcessFilter = "";
        public string MonitorProcessFilter
        {
            get => _monitorProcessFilter;
            set { _monitorProcessFilter = value; OnPropertyChanged(); ScheduleConnectionLogFilterRefresh(); }
        }

        public string MonitorHostFilter
        {
            get => _monitorHostFilter;
            set { _monitorHostFilter = value; OnPropertyChanged(); ScheduleConnectionLogFilterRefresh(); }
        }

        private string _monitorStatusFilter = "";
        public string MonitorStatusFilter
        {
            get => _monitorStatusFilter;
            set { _monitorStatusFilter = value; OnPropertyChanged(); ScheduleConnectionLogFilterRefresh(); }
        }

        private string _monitorDetailsFilter = "";
        public string MonitorDetailsFilter
        {
            get => _monitorDetailsFilter;
            set { _monitorDetailsFilter = value; OnPropertyChanged(); ScheduleConnectionLogFilterRefresh(); }
        }

        private string _monitorCountryFilter = "";
        public string MonitorCountryFilter
        {
            get => _monitorCountryFilter;
            set { _monitorCountryFilter = value; OnPropertyChanged(); ScheduleConnectionLogFilterRefresh(); }
        }

        private ConnectionLog? _selectedLog;
        public ConnectionLog? SelectedLog
        {
            get => _selectedLog;
            set { _selectedLog = value; OnPropertyChanged(); }
        }

        private CancellationTokenSource? _logFilterDebounceCts;
        private long _queuedConnectionIconCount;
        private readonly System.Runtime.CompilerServices.ConditionalWeakTable<ConnectionLog, object> _queuedConnectionIconLogs = new();
        internal int LogFilterDebounceDelayMs { get; set; } = 250;
        internal int ConnectionLogFilterRefreshCount { get; private set; }
        internal long QueuedConnectionIconCount => Interlocked.Read(ref _queuedConnectionIconCount);

        public ObservableCollection<RulePreset> Presets { get; set; } = new ObservableCollection<RulePreset>();
        private RulePreset? _selectedPreset;
        public RulePreset? SelectedPreset
        {
            get => _selectedPreset;
            set { _selectedPreset = value; OnPropertyChanged(); }
        }
        private string _presetName = "My Preset";
        public string PresetName
        {
            get => _presetName;
            set { _presetName = value; OnPropertyChanged(); }
        }

        public string PrimaryDnsStatus
        {
            get => _primaryDnsStatus;
            private set { if (_primaryDnsStatus != value) { _primaryDnsStatus = value; OnPropertyChanged(); } }
        }

        public string PrimaryDnsStatusDetails
        {
            get => _primaryDnsStatusDetails;
            private set { if (_primaryDnsStatusDetails != value) { _primaryDnsStatusDetails = value; OnPropertyChanged(); } }
        }

        public string FallbackDnsStatus
        {
            get => _fallbackDnsStatus;
            private set { if (_fallbackDnsStatus != value) { _fallbackDnsStatus = value; OnPropertyChanged(); } }
        }

        public string FallbackDnsStatusDetails
        {
            get => _fallbackDnsStatusDetails;
            private set { if (_fallbackDnsStatusDetails != value) { _fallbackDnsStatusDetails = value; OnPropertyChanged(); } }
        }

        public bool IsDnsCheckInProgress
        {
            get => _isDnsCheckInProgress;
            private set { if (_isDnsCheckInProgress != value) { _isDnsCheckInProgress = value; OnPropertyChanged(); } }
        }

        public ObservableCollection<AppProfile> Profiles { get; } = new();

        private AppProfile? _selectedProfile;
        public AppProfile? SelectedProfile
        {
            get => _selectedProfile;
            set
            {
                _selectedProfile = value;
                if (value != null && !string.IsNullOrWhiteSpace(value.Name))
                {
                    _profileName = value.Name;
                    OnPropertyChanged(nameof(ProfileName));
                }
                OnPropertyChanged();
                OnPropertyChanged(nameof(HasSelectedProfile));
            }
        }

        public bool HasSelectedProfile => SelectedProfile != null;

        private string _profileName = "My Profile";
        public string ProfileName
        {
            get => _profileName;
            set { _profileName = value; OnPropertyChanged(); }
        }

        private string? _activeProfileId;
        public string ActiveProfileName => Profiles.FirstOrDefault(p => p.Id == _activeProfileId)?.Name ?? "No active profile";
        public bool HasActiveProfile => !string.IsNullOrEmpty(_activeProfileId) && Profiles.Any(p => p.Id == _activeProfileId);

        public string ProxyCheckUrl
        {
            get => string.IsNullOrWhiteSpace(_config.ProxyCheckUrl) ? "https://www.google.com/generate_204" : _config.ProxyCheckUrl;
            set
            {
                _config.ProxyCheckUrl = string.IsNullOrWhiteSpace(value) ? "https://www.google.com/generate_204" : value.Trim();
                if (_proxyService != null) _proxyService.ProxyCheckUrl = _config.ProxyCheckUrl;
                OnPropertyChanged();
                RequestSaveSettings();
            }
        }

        public string ProxySpeedTestUrl
        {
            get => string.IsNullOrWhiteSpace(_config.ProxySpeedTestUrl) ? "https://speed.cloudflare.com/__down?bytes=10000000" : _config.ProxySpeedTestUrl;
            set
            {
                _config.ProxySpeedTestUrl = string.IsNullOrWhiteSpace(value) ? "https://speed.cloudflare.com/__down?bytes=10000000" : value.Trim();
                if (_proxyService != null) _proxyService.ProxySpeedTestUrl = _config.ProxySpeedTestUrl;
                OnPropertyChanged();
                RequestSaveSettings();
            }
        }

        public int LocalProxyPort
        {
            get => _config.LocalProxyPort is >= 1 and <= 65535 ? _config.LocalProxyPort : 8000;
            set
            {
                int normalized = value is >= 1 and <= 65535 ? value : 8000;
                if (_config.LocalProxyPort == normalized) return;
                _config.LocalProxyPort = normalized;
                _networkCoordinator.LocalProxyPort = normalized;
                OnPropertyChanged();
                ApplyConfig();
                RequestSaveSettings();
            }
        }

        public bool UseImmediateRuleReapplyV350
        {
            get => _config.UseImmediateRuleReapplyV350;
            set
            {
                if (_config.UseImmediateRuleReapplyV350 == value) return;
                _config.UseImmediateRuleReapplyV350 = value;
                _networkCoordinator.RuleApplicationMode = value
                    ? RuleApplicationMode.ImmediateV350
                    : RuleApplicationMode.PendingRestart;
                if (_proxyService != null) _proxyService.UseImmediateRuleReapplyV350 = value;
                OnPropertyChanged();
                ApplyConfig();
                RequestSaveSettings();
            }
        }

        public bool HasPendingRestart
        {
            get => _hasPendingRestart;
            private set
            {
                if (_hasPendingRestart == value) return;
                _hasPendingRestart = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(TunModeStatus));
            }
        }

        public ICommand ApplyPendingRestartCommand { get; }

        private bool _isApplyingRestart;
        public bool IsApplyingRestart
        {
            get => _isApplyingRestart;
            private set
            {
                RunOnUiThreadIfAvailable(() =>
                {
                    if (_isApplyingRestart == value) return;
                    _isApplyingRestart = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(CanRestartProxy));
                    (ApplyPendingRestartCommand as RelayCommand)?.RaiseCanExecuteChanged();
                });
            }
        }
        public bool CanRestartProxy => !IsApplyingRestart;
        public string RestartProxyLabel => GetLocalizedString("RestartProxyButton", "🔄 Restart Proxy");
        public string RestartProxyTooltip => GetLocalizedString("RestartProxyTooltip", "Apply routing changes and restart the proxy core (КПП 2)");

        private static readonly System.Resources.ResourceManager StringsRes =
            new("ProxyControl.Resources.Strings", typeof(MainViewModel).Assembly);

        private static string GetLocalizedString(string key, string fallback) =>
            StringsRes.GetString(key, System.Globalization.CultureInfo.CurrentUICulture) ?? fallback;

        public string LocalProxyPortLabel => GetLocalizedString("LocalProxyPortLabel", "Local Proxy Port");
        public string LocalProxyPortTooltip => GetLocalizedString("LocalProxyPortTooltip", "Local HTTP/SOCKS5 proxy listening port (default 8000)");
        public string ImmediateReapplyOptionLabel => GetLocalizedString("ImmediateReapplyOption", "Immediate reapply (v3.5.0 mode, drops active connections)");
        public string ImmediateReapplyTooltip => GetLocalizedString("ImmediateReapplyTooltip", "Unchecked (default): Direct/Proxy changes wait for PendingRestart while BlockOverlay applies immediately.");
        public string PendingRestartBannerText => GetLocalizedString("PendingRestartBanner", "Pending tunnel restart to apply routing changes");
        public string ApplyAndRestartLabel => GetLocalizedString("ApplyAndRestart", "Apply & Restart Tunnel");

        // Grid-based rules UI - Groups as cards
        public IEnumerable<RuleGroupInfo> RuleGroups
        {
            get
            {
                if (_cachedRuleGroups != null)
                {
                    return _cachedRuleGroups;
                }

                try
                {
                    if (RulesList == null || RulesList.Count == 0)
                    {
                        _cachedRuleGroups = Array.Empty<RuleGroupInfo>();
                        return _cachedRuleGroups;
                    }

                    var source = RulesList.AsEnumerable();
                    if (!string.IsNullOrWhiteSpace(_searchText))
                    {
                        var s = _searchText.ToLower();
                        source = source.Where(r =>
                            (r.GroupName?.ToLower().Contains(s) == true) ||
                            (r.TargetApps?.Any(a => a.ToLower().Contains(s)) == true) ||
                            (r.TargetHosts?.Any(h => h.ToLower().Contains(s)) == true)
                        );
                    }

                    _cachedRuleGroups = source.GroupBy(r => r.GroupName ?? "General")
                        .Select(g =>
                        {
                            var rules = g.ToList();
                            return new RuleGroupInfo
                            {
                                GroupName = g.Key,
                                RuleCount = rules.Count,
                                AppCount = rules.SelectMany(r => r.TargetApps ?? new List<string>()).Distinct().Count(),
                                Rules = rules,
                                IsScopeEnabled = rules.Any(r => r.IsEnabled)
                            };
                        })
                        .OrderBy(g => g.GroupName)
                        .ToList();
                    return _cachedRuleGroups;
                }
                catch (Exception ex)
                {
                    AppLoggerService.Instance.Error("Groups", $"RuleGroups getter error: {ex.Message}");
                    return Enumerable.Empty<RuleGroupInfo>();
                }
            }
        }

        // Confirmation Modal Logic
        private bool _isConfirmModalVisible;
        public bool IsConfirmModalVisible
        {
            get => _isConfirmModalVisible;
            set { _isConfirmModalVisible = value; OnPropertyChanged(); }
        }

        private string _confirmMessage;
        public string ConfirmMessage
        {
            get => _confirmMessage;
            set { _confirmMessage = value; OnPropertyChanged(); }
        }

        private string _confirmTitle = "Confirmation";
        public string ConfirmTitle
        {
            get => _confirmTitle;
            set { _confirmTitle = value; OnPropertyChanged(); }
        }

        private bool _isModalCancelVisible = true;
        public bool IsModalCancelVisible
        {
            get => _isModalCancelVisible;
            set { _isModalCancelVisible = value; OnPropertyChanged(); }
        }

        private Action? _pendingConfirmAction;
        private TaskCompletionSource<bool>? _pendingConfirmTcs;

        public ICommand CloseConfirmModalCommand { get; }
        public ICommand ConfirmActionCommand { get; }

        private void RunOnUiThread(Action action)
        {
            var dispatcher = Application.Current?.Dispatcher;
            if (dispatcher == null || dispatcher.CheckAccess())
            {
                action();
                return;
            }
            dispatcher.BeginInvoke(action);
        }

        private IEnumerable<string?> GetKnownSubscriptionUrls(params string?[] extraUrls)
        {
            foreach (var url in extraUrls)
            {
                if (!string.IsNullOrWhiteSpace(url)) yield return url;
            }

            if (!string.IsNullOrWhiteSpace(_proxyModalSubscriptionUrl))
            {
                yield return _proxyModalSubscriptionUrl;
            }

            if (!string.IsNullOrWhiteSpace(_editingProxyItem?.SubscriptionUrl))
            {
                yield return _editingProxyItem.SubscriptionUrl;
            }

            foreach (var p in Proxies)
            {
                if (p.IsSubscription && !string.IsNullOrWhiteSpace(p.SubscriptionUrl))
                {
                    yield return p.SubscriptionUrl;
                }
            }

            if (SubscriptionsVm != null)
            {
                foreach (var s in SubscriptionsVm.Subscriptions)
                {
                    if (!string.IsNullOrWhiteSpace(s.Url)) yield return s.Url;
                }
            }
        }

        private void ReportSanitizedError(string logSource, string localizedFormatKey, string fallbackFormat, Exception ex, bool notifyUser = true)
        {
            string safe = SecretSanitizer.Sanitize(ex.Message, GetKnownSubscriptionUrls());
            string message = string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                GetLocalizedString(localizedFormatKey, fallbackFormat),
                safe);
            ReportSanitizedErrorMessage(logSource, message, notifyUser);
        }

        private void ReportSanitizedErrorMessage(string logSource, string message, bool notifyUser = true)
        {
            string safe = SecretSanitizer.Sanitize(message, GetKnownSubscriptionUrls());
            AppLoggerService.Instance.Error(logSource, safe);
            if (notifyUser)
            {
                RunOnUiThread(() => ShowMessage(GetLocalizedString("MainVm_ErrorTitle", "Error"), safe));
            }
        }

        private void ReportSettingsSaveFailure(string formatKey, string fallbackFormat, string? errorMessage)
        {
            string message = string.IsNullOrWhiteSpace(errorMessage)
                ? GetLocalizedString("MainVm_SettingsSaveFailedGeneric", "Settings could not be written to disk.")
                : string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    GetLocalizedString(formatKey, fallbackFormat),
                    SecretSanitizer.Sanitize(errorMessage));
            ReportSanitizedErrorMessage("Settings", message);
        }

        private bool EnsureUniqueProxyName(string candidateName, ProxyItem? excludeItem = null)
        {
            if (!Proxies.Any(p => !ReferenceEquals(p, excludeItem) && p.Name.Equals(candidateName, StringComparison.OrdinalIgnoreCase)))
                return true;

            ShowMessage(
                GetLocalizedString("MainVm_DuplicateProxyTitle", "Duplicate Proxy Name"),
                GetLocalizedString("MainVm_DuplicateProxyMessage", "Proxy names must be unique."));
            return false;
        }

        private async Task RunBackgroundSafeAsync(Func<Task> action, string logSource, string? userErrorFormatKey = null, string? fallbackFormat = null)
        {
            try
            {
                await action();
            }
            catch (OperationCanceledException)
            {
                // Expected cancellation when superseded or shutting down.
            }
            catch (Exception ex)
            {
                ReportSanitizedError(logSource, userErrorFormatKey ?? "{0}", fallbackFormat ?? "{0}", ex, notifyUser: userErrorFormatKey != null);
            }
        }

        private static void TryCopyToClipboard(string text, string context)
        {
            try
            {
                Clipboard.SetText(text);
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Warning("Clipboard", SecretSanitizer.Sanitize($"Failed to copy {context} to clipboard: {ex.Message}"));
            }
        }

        private bool _isActivePolicyTun;
        private ProxyRoutingMode _activePolicyRoutingMode = ProxyRoutingMode.SystemProxy;
        private readonly UiPolicySynchronizer _uiPolicySynchronizer = new();

        internal static string BuildExpandedRuleKey(string? app, string? pattern) =>
            UiPolicySynchronizer.BuildExpandedRuleKey(app, pattern);

        internal string ResolveFullAppPathForRule(string? rawToken, string? explicitPath = null)
        {
            string explicitTrimmed = (explicitPath ?? string.Empty).Trim();
            if (!string.IsNullOrWhiteSpace(explicitTrimmed)
                && Path.IsPathRooted(explicitTrimmed))
            {
                return NormalizeModalAppToken(explicitTrimmed);
            }

            string trimmed = (rawToken ?? string.Empty).Trim();
            if (string.IsNullOrEmpty(trimmed)
                || trimmed == "*"
                || string.Equals(trimmed, "System", StringComparison.OrdinalIgnoreCase)
                || string.Equals(trimmed, "Unknown", StringComparison.OrdinalIgnoreCase))
            {
                return trimmed;
            }

            if (Path.IsPathRooted(trimmed)
                || trimmed.Contains(Path.DirectorySeparatorChar)
                || trimmed.Contains(Path.AltDirectorySeparatorChar))
            {
                return NormalizeModalAppToken(trimmed);
            }

            string? resolved = FirewallMonitorViewModel.ResolveProcessPath(trimmed, explicitPath);
            if (!string.IsNullOrWhiteSpace(resolved) && Path.IsPathRooted(resolved))
            {
                return NormalizeModalAppToken(resolved);
            }

            // Fallback: match against existing FireWall rules that already store a full .exe path.
            string targetFileName = trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                ? trimmed
                : trimmed + ".exe";
            if (_config?.FirewallRules != null)
            {
                foreach (var fw in _config.FirewallRules)
                {
                    if (string.IsNullOrWhiteSpace(fw?.ScopeId) || !Path.IsPathRooted(fw.ScopeId))
                        continue;
                    string fwFile = Path.GetFileName(fw.ScopeId);
                    if (string.Equals(fwFile, trimmed, StringComparison.OrdinalIgnoreCase)
                        || string.Equals(fwFile, targetFileName, StringComparison.OrdinalIgnoreCase))
                    {
                        return NormalizeModalAppToken(fw.ScopeId);
                    }
                }
            }

            return trimmed;
        }

        internal static string NormalizeModalAppToken(string? rawToken)
        {
            string trimmed = (rawToken ?? string.Empty).Trim();
            if (string.IsNullOrEmpty(trimmed) || trimmed == "*")
                return trimmed;

            if (Path.IsPathRooted(trimmed)
                || trimmed.Contains(Path.DirectorySeparatorChar)
                || trimmed.Contains(Path.AltDirectorySeparatorChar))
            {
                return AppPathMatcher.NormalizeFullPath(trimmed) ?? trimmed;
            }

            return trimmed;
        }

        private static string? TryResolveShortcutTargetExe(string shortcutPath)
        {
            try
            {
                var shellType = Type.GetTypeFromProgID("WScript.Shell");
                if (shellType == null) return null;
                dynamic shell = Activator.CreateInstance(shellType)!;
                var shortcut = shell.CreateShortcut(shortcutPath);
                string targetPath = shortcut.TargetPath;
                if (!string.IsNullOrEmpty(targetPath) && targetPath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                {
                    return AppPathMatcher.NormalizeFullPath(targetPath) ?? targetPath;
                }
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Debug("Shortcut", SecretSanitizer.Sanitize($"Shortcut parsing skipped: {ex.Message}"));
            }
            return null;
        }

        public void ShowMessage(string title, string message)
        {
            _pendingConfirmTcs?.TrySetResult(false);
            _pendingConfirmTcs = null;
            ConfirmTitle = title;
            ConfirmMessage = message;
            IsModalCancelVisible = false;
            _pendingConfirmAction = null;
            IsConfirmModalVisible = true;
        }

        public void ShowConfirmation(string title, string message, Action onConfirm)
        {
            _pendingConfirmTcs?.TrySetResult(false);
            _pendingConfirmTcs = null;
            ConfirmTitle = title;
            ConfirmMessage = message;
            IsModalCancelVisible = true;
            _pendingConfirmAction = onConfirm;
            IsConfirmModalVisible = true;
        }

        internal Task<bool> ShowConfirmationAsync(string title, string message)
        {
            _pendingConfirmTcs?.TrySetResult(false);
            var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            _pendingConfirmTcs = tcs;

            void OpenModal()
            {
                ConfirmTitle = title;
                ConfirmMessage = message;
                IsModalCancelVisible = true;
                _pendingConfirmAction = () =>
                {
                    if (ReferenceEquals(_pendingConfirmTcs, tcs))
                    {
                        _pendingConfirmTcs = null;
                    }
                    tcs.TrySetResult(true);
                };
                IsConfirmModalVisible = true;
            }

            RunOnUiThreadIfAvailable(OpenModal);
            return tcs.Task;
        }

        // Exit WFP Modal Logic
        private bool _isExitPromptModalVisible;
        public bool IsExitPromptModalVisible
        {
            get => _isExitPromptModalVisible;
            set { _isExitPromptModalVisible = value; OnPropertyChanged(); }
        }

        private bool _isExitWfpCleanupWarningMode;
        public bool IsExitWfpCleanupWarningMode
        {
            get => _isExitWfpCleanupWarningMode;
            set { _isExitWfpCleanupWarningMode = value; OnPropertyChanged(); }
        }

        private bool _exitPromptDontAskAgain;
        public bool ExitPromptDontAskAgain
        {
            get => _exitPromptDontAskAgain;
            set { _exitPromptDontAskAgain = value; OnPropertyChanged(); }
        }

        private string _exitPromptErrorDetails = string.Empty;
        public string ExitPromptErrorDetails
        {
            get => _exitPromptErrorDetails;
            set { _exitPromptErrorDetails = value; OnPropertyChanged(); }
        }

        private TaskCompletionSource<ExitWfpPromptResult>? _exitWfpPromptTcs;
        private TaskCompletionSource<bool>? _exitCleanupFailurePromptTcs;
        private bool _isExitInProgress;

        internal Task<ExitWfpPromptResult> ShowWfpExitPromptOverlayAsync(CancellationToken cancellationToken = default)
        {
            IsExitWfpCleanupWarningMode = false;
            ExitPromptErrorDetails = string.Empty;
            ExitPromptDontAskAgain = false;
            return ShowExitOverlayCoreAsync(
                tcs => _exitWfpPromptTcs = tcs,
                () => _exitWfpPromptTcs,
                () => _exitWfpPromptTcs = null,
                new ExitWfpPromptResult(ExitWfpChoice.CancelExit),
                cancellationToken);
        }

        internal Task<bool> ShowWfpCleanupFailurePromptOverlayAsync(string sanitizedError, CancellationToken cancellationToken = default)
        {
            IsExitWfpCleanupWarningMode = true;
            ExitPromptErrorDetails = SecretSanitizer.Sanitize(sanitizedError ?? string.Empty);
            ExitPromptDontAskAgain = false;
            return ShowExitOverlayCoreAsync(
                tcs => _exitCleanupFailurePromptTcs = tcs,
                () => _exitCleanupFailurePromptTcs,
                () => _exitCleanupFailurePromptTcs = null,
                false,
                cancellationToken);
        }

        private Task<T> ShowExitOverlayCoreAsync<T>(
            Action<TaskCompletionSource<T>> setTcs,
            Func<TaskCompletionSource<T>?> getTcs,
            Action clearTcs,
            T cancelResult,
            CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            CancelPendingExitPrompts();

            var tcs = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
            setTcs(tcs);
            IsExitPromptModalVisible = true;

            if (cancellationToken.CanBeCanceled)
            {
                var reg = cancellationToken.Register(() =>
                {
                    if (tcs.TrySetResult(cancelResult))
                    {
                        RunOnUiThread(() =>
                        {
                            if (ReferenceEquals(getTcs(), tcs))
                            {
                                clearTcs();
                                IsExitPromptModalVisible = false;
                            }
                        });
                    }
                });
                _ = tcs.Task.ContinueWith(_ => reg.Dispose(), TaskScheduler.Default);
            }

            return tcs.Task;
        }

        private void CompleteExitWfpPrompt(ExitWfpChoice choice)
        {
            bool dontAskAgain = choice != ExitWfpChoice.CancelExit && ExitPromptDontAskAgain;
            IsExitPromptModalVisible = false;
            var tcs = _exitWfpPromptTcs;
            _exitWfpPromptTcs = null;
            tcs?.TrySetResult(new ExitWfpPromptResult(choice, dontAskAgain));
        }

        private void CompleteExitCleanupFailurePrompt(bool proceedExit)
        {
            IsExitPromptModalVisible = false;
            var tcs = _exitCleanupFailurePromptTcs;
            _exitCleanupFailurePromptTcs = null;
            tcs?.TrySetResult(proceedExit);
        }

        private void CancelPendingExitPrompts()
        {
            IsExitPromptModalVisible = false;
            var wfpTcs = _exitWfpPromptTcs;
            _exitWfpPromptTcs = null;
            wfpTcs?.TrySetResult(new ExitWfpPromptResult(ExitWfpChoice.CancelExit));

            var failureTcs = _exitCleanupFailurePromptTcs;
            _exitCleanupFailurePromptTcs = null;
            failureTcs?.TrySetResult(false);
        }

        // Update Found Modal Logic
        private bool _isUpdateFoundModalVisible;
        public bool IsUpdateFoundModalVisible
        {
            get => _isUpdateFoundModalVisible;
            set { _isUpdateFoundModalVisible = value; OnPropertyChanged(); }
        }

        private UpdateReleaseInfo? _pendingUpdateInfo;
        public UpdateReleaseInfo? PendingUpdateInfo
        {
            get => _pendingUpdateInfo;
            set { _pendingUpdateInfo = value; OnPropertyChanged(); }
        }

        public ObservableCollection<ChangelogEntry> UpdateChangelogEntries { get; } = new();

        public ICommand ConfirmUpdateCommand { get; }
        public ICommand DismissUpdateFoundModalCommand { get; }

        // What's New Modal Logic
        private bool _isWhatsNewModalVisible;
        public bool IsWhatsNewModalVisible
        {
            get => _isWhatsNewModalVisible;
            set { _isWhatsNewModalVisible = value; OnPropertyChanged(); }
        }

        private string _whatsNewVersion = ProxyControl.Contracts.AppVersionInfo.GetAssemblyVersion(typeof(MainViewModel).Assembly);
        public string WhatsNewVersion
        {
            get => _whatsNewVersion;
            set { _whatsNewVersion = value; OnPropertyChanged(); }
        }

        public ObservableCollection<ChangelogCategory> WhatsNewCategories { get; } = new();

        public ICommand OpenWhatsNewModalCommand { get; }
        public ICommand CloseWhatsNewModalCommand { get; }

        public string HeaderDownloadSpeedText => $"⬇️ {TrafficMonitorService.FormatSpeed(_trafficMonitorService.TotalCurrentDownloadSpeed)}";
        public string HeaderUploadSpeedText => $"⬆️ {TrafficMonitorService.FormatSpeed(_trafficMonitorService.TotalCurrentUploadSpeed)}";
        public string HeaderActiveConnectionsText => string.Format(
            System.Globalization.CultureInfo.CurrentUICulture,
            GetLocalizedString("MainVm_ActiveConnectionsFormat", "⚡ {0} conn"),
            _trafficMonitorService.TotalActiveConnections);

        // Group/App Management Commands
        public ICommand EditGroupCommand { get; }
        public ICommand RemoveGroupCommand { get; }
        public ICommand EditAppCommand { get; }
        public ICommand RemoveAppCommand { get; }
        public ICommand ToggleGroupRulesCommand { get; }
        public ICommand ToggleAppRulesCommand { get; }
        public ICommand AddRuleToGroupCommand { get; }
        public ICommand AddRuleToAppCommand { get; }
        public ICommand CopyTextCommand { get; }

        // Batch Edit State
        private bool _isBatchEditMode;
        private string _batchEditTarget = "";
        private string _batchEditValue = "";

        private bool _isRenameGroupMode;
        public bool IsRenameGroupMode
        {
            get => _isRenameGroupMode;
            set { _isRenameGroupMode = value; OnPropertyChanged(); }
        }  // GroupName or AppName



        private string? _selectedGroupName;
        public string? SelectedGroupName
        {
            get => _selectedGroupName;
            set
            {
                try
                {
                    _selectedGroupName = value;
                    _selectedRule = null;
                    _cachedSelectedGroupApps = null;
                    _cachedSelectedGroupRules = null;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(SelectedRule));
                    OnPropertyChanged(nameof(HasSelectedRule));
                    OnPropertyChanged(nameof(SelectedGroupApps));
                    OnPropertyChanged(nameof(SelectedGroupRules));
                    OnPropertyChanged(nameof(HasSelectedGroupApps));
                    OnPropertyChanged(nameof(HasSelectedGroupRules));
                    OnPropertyChanged(nameof(IsGroupSelected));
                }
                catch (Exception ex)
                {
                    AppLoggerService.Instance.Error("Groups", $"SelectedGroupName setter error: {ex.Message}");
                }
            }
        }
        public bool IsGroupSelected => !string.IsNullOrEmpty(_selectedGroupName);
        public bool HasSelectedGroupApps => SelectedGroupApps?.Any() == true;
        public bool HasSelectedGroupRules => SelectedGroupRules?.Any() == true;

        public IEnumerable<AppRuleInfo> SelectedGroupApps
        {
            get
            {
                if (_cachedSelectedGroupApps != null)
                {
                    return _cachedSelectedGroupApps;
                }

                try
                {
                    if (string.IsNullOrEmpty(_selectedGroupName) || RulesList == null)
                    {
                        _cachedSelectedGroupApps = Array.Empty<AppRuleInfo>();
                        return _cachedSelectedGroupApps;
                    }

                    var query = RulesList.Where(r => (r.GroupName ?? "General") == _selectedGroupName);

                    // Filter by search text if present
                    if (!string.IsNullOrWhiteSpace(_searchText))
                    {
                        var s = _searchText.ToLower();
                        query = query.Where(r =>
                            (r.TargetApps?.Any(a => a.ToLower().Contains(s)) == true) ||
                            (r.TargetHosts?.Any(h => h.ToLower().Contains(s)) == true)
                        );
                    }

                    var distinctApps = query
                        .SelectMany(r => r.TargetApps ?? new List<string>())
                        .Distinct()
                        .ToList();

                    var groupRulesByApp = new Dictionary<string, List<TrafficRule>>(StringComparer.OrdinalIgnoreCase);
                    foreach (var r in RulesList.Where(r => (r.GroupName ?? "General") == _selectedGroupName))
                    {
                        foreach (var targetApp in r.TargetApps ?? new List<string>())
                        {
                            if (!groupRulesByApp.TryGetValue(targetApp, out var list))
                            {
                                list = new List<TrafficRule>();
                                groupRulesByApp[targetApp] = list;
                            }
                            list.Add(r);
                        }
                    }

                    var shortNameCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
                    foreach (var a in distinctApps)
                    {
                        string shortName = AppRuleInfo.FormatShortAppDisplay(a);
                        shortNameCounts[shortName] = shortNameCounts.TryGetValue(shortName, out int c) ? c + 1 : 1;
                    }

                    _cachedSelectedGroupApps = distinctApps
                        .Select(app =>
                        {
                            var appRules = groupRulesByApp.TryGetValue(app, out var list) ? list : new List<TrafficRule>();
                            string shortName = AppRuleInfo.FormatShortAppDisplay(app);
                            string? disambiguated = null;
                            if (System.IO.Path.IsPathRooted(app)
                                && shortNameCounts.TryGetValue(shortName, out int count)
                                && count > 1)
                            {
                                string? parentDir = System.IO.Path.GetFileName(
                                    System.IO.Path.GetDirectoryName(app)?.TrimEnd(System.IO.Path.DirectorySeparatorChar, System.IO.Path.AltDirectorySeparatorChar));
                                if (!string.IsNullOrWhiteSpace(parentDir))
                                {
                                    disambiguated = $"{shortName} ({parentDir})";
                                }
                            }

                            return new AppRuleInfo
                            {
                                AppName = app,
                                DisplayNameOverride = disambiguated,
                                RuleCount = appRules.Count,
                                AppIcon = appRules
                                    .Select(r => r.AppIcon)
                                    .FirstOrDefault(icon => icon != null),
                                Rules = appRules,
                                IsScopeEnabled = appRules.Any(r => r.IsEnabled)
                            };
                        })
                        .ToList();
                    return _cachedSelectedGroupApps;
                }
                catch (Exception ex)
                {
                    AppLoggerService.Instance.Debug("Rules", SecretSanitizer.Sanitize($"SelectedGroupApps projection error: {ex.Message}"));
                    return Enumerable.Empty<AppRuleInfo>();
                }
            }
        }

        public IEnumerable<TrafficRule> SelectedGroupRules
        {
            get
            {
                if (_cachedSelectedGroupRules != null)
                {
                    return _cachedSelectedGroupRules;
                }

                try
                {
                    if (string.IsNullOrEmpty(_selectedGroupName) || RulesList == null)
                    {
                        _cachedSelectedGroupRules = Array.Empty<TrafficRule>();
                        return _cachedSelectedGroupRules;
                    }

                    var groupRules = RulesList.Where(r => (r.GroupName ?? "General") == _selectedGroupName);

                    // Filter by search text if present
                    if (!string.IsNullOrWhiteSpace(_searchText))
                    {
                        var s = _searchText.ToLower();
                        groupRules = groupRules.Where(r =>
                            (r.TargetApps?.Any(a => a.ToLower().Contains(s)) == true) ||
                            (r.TargetHosts?.Any(h => h.ToLower().Contains(s)) == true)
                        );
                    }

                    // If an app is selected, filter by that app
                    if (!string.IsNullOrEmpty(_selectedAppName))
                    {
                        groupRules = groupRules.Where(r => r.TargetApps?.Contains(_selectedAppName) ?? false);
                    }

                    _cachedSelectedGroupRules = groupRules.ToList();
                    return _cachedSelectedGroupRules;
                }
                catch (Exception ex)
                {
                    AppLoggerService.Instance.Debug("Rules", SecretSanitizer.Sanitize($"SelectedGroupRules projection error: {ex.Message}"));
                    return Enumerable.Empty<TrafficRule>();
                }
            }
        }

        private string? _selectedAppName;
        public string? SelectedAppName
        {
            get => _selectedAppName;
            set
            {
                try
                {
                    _selectedAppName = value;
                    _selectedRule = null;
                    _cachedSelectedGroupRules = null;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(SelectedRule));
                    OnPropertyChanged(nameof(HasSelectedRule));
                    OnPropertyChanged(nameof(SelectedGroupRules));
                    OnPropertyChanged(nameof(HasSelectedGroupRules));
                    OnPropertyChanged(nameof(IsAppSelected));
                }
                catch (Exception ex)
                {
                    AppLoggerService.Instance.Error("Groups", $"SelectedAppName setter error: {ex.Message}");
                }
            }
        }
        public bool IsAppSelected => !string.IsNullOrEmpty(_selectedAppName);

        private void RefreshRuleGroups()
        {
            _cachedRuleGroups = null;
            _cachedSelectedGroupApps = null;
            _cachedSelectedGroupRules = null;
            if (string.IsNullOrEmpty(_selectedGroupName))
            {
                var first = RuleGroups?.FirstOrDefault();
                if (first != null)
                {
                    _selectedGroupName = first.GroupName;
                    OnPropertyChanged(nameof(SelectedGroupName));
                    OnPropertyChanged(nameof(IsGroupSelected));
                }
            }
            OnPropertyChanged(nameof(RuleGroups));
            OnPropertyChanged(nameof(SelectedGroupApps));
            OnPropertyChanged(nameof(SelectedGroupRules));
            OnPropertyChanged(nameof(HasSelectedGroupApps));
            OnPropertyChanged(nameof(HasSelectedGroupRules));
        }

        // Application Logs (startup, connections, errors, WebRTC blocks)
        public ObservableCollection<LogEntry> AppLogs => AppLoggerService.Instance.LogEntries;

        public ObservableCollection<ProcessTrafficData> MonitoredProcesses => _trafficMonitorService.DisplayedProcessList;

        private ProcessTrafficData? _selectedMonitorProcess;
        private bool _isMonitorConnectionsLoading;

        public bool IsMonitorConnectionsLoading
        {
            get => _isMonitorConnectionsLoading;
            private set
            {
                if (_isMonitorConnectionsLoading == value) return;
                _isMonitorConnectionsLoading = value;
                OnPropertyChanged();
            }
        }

        public ProcessTrafficData? SelectedMonitorProcess
        {
            get => _selectedMonitorProcess;
            set
            {
                if (ReferenceEquals(_selectedMonitorProcess, value)) return;
                _selectedMonitorProcess = value;
                OnPropertyChanged();

                IsMonitorConnectionsLoading = false;
                UpdateMonitorConnectionsView();
            }
        }

        private TrafficPeriodMode _selectedPeriodMode = TrafficPeriodMode.LiveSession;
        private CancellationTokenSource? _monitorPeriodCts;
        private bool _isMonitorPeriodLoading;
        private string _monitorPeriodStatus = GetLocalizedString("MainVm_MonitorLiveTraffic", "Live traffic");

        public TrafficPeriodMode SelectedPeriodMode
        {
            get => _selectedPeriodMode;
            set
            {
                if (_selectedPeriodMode == value) return;
                _selectedPeriodMode = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(IsDateRangeVisible));
                _ = ApplyMonitorPeriodAsync();
            }
        }

        public bool IsDateRangeVisible => SelectedPeriodMode == TrafficPeriodMode.CustomRange;

        public bool IsMonitorPeriodLoading
        {
            get => _isMonitorPeriodLoading;
            private set
            {
                if (_isMonitorPeriodLoading == value) return;
                _isMonitorPeriodLoading = value;
                OnPropertyChanged();
            }
        }

        public string MonitorPeriodStatus
        {
            get => _monitorPeriodStatus;
            private set
            {
                if (_monitorPeriodStatus == value) return;
                _monitorPeriodStatus = value;
                OnPropertyChanged();
            }
        }

        private DateTime _filterDateStart = DateTime.Now;
        public DateTime FilterDateStart
        {
            get => _filterDateStart;
            set { _filterDateStart = value; OnPropertyChanged(); }
        }

        private DateTime _filterDateEnd = DateTime.Now;
        public DateTime FilterDateEnd
        {
            get => _filterDateEnd;
            set { _filterDateEnd = value; OnPropertyChanged(); }
        }

        private string _filterTimeStart = "00:00";
        public string FilterTimeStart
        {
            get => _filterTimeStart;
            set { _filterTimeStart = value; OnPropertyChanged(); }
        }

        private string _filterTimeEnd = "23:59";
        public string FilterTimeEnd
        {
            get => _filterTimeEnd;
            set { _filterTimeEnd = value; OnPropertyChanged(); }
        }

        public bool UseAdvancedLogFilters
        {
            get => _config.UseAdvancedLogFilters;
            set
            {
                if (_config.UseAdvancedLogFilters != value)
                {
                    _config.UseAdvancedLogFilters = value;
                    OnPropertyChanged();
                    RefreshConnectionLogFilters();
                    RequestSaveSettings();
                }
            }
        }

        public bool HideDuplicates
        {
            get => _config.HideDuplicates;
            set
            {
                if (_config.HideDuplicates != value)
                {
                    _config.HideDuplicates = value;
                    _logsDataVersion++;
                    OnPropertyChanged();
                    FirewallMonitorVm.SetHideDuplicatesFromHost(value);
                    RebuildLogsDisplay();
                    RequestSaveSettings();
                }
            }
        }

        public ObservableCollection<string> HiddenProcesses { get; } = new BatchObservableCollection<string>();
        public bool HasHiddenProcesses => _hiddenProcessSet.Count > 0;
        public string HiddenProcessesButtonText => string.Format(
            System.Globalization.CultureInfo.CurrentUICulture,
            GetLocalizedString("Loc_Logs_HiddenProcessesFormat", "Hidden ({0})"),
            _hiddenProcessSet.Count);
        public bool IsHiddenLogsPopupOpen
        {
            get => _isHiddenLogsPopupOpen;
            set
            {
                if (_isHiddenLogsPopupOpen != value)
                {
                    _isHiddenLogsPopupOpen = value;
                    OnPropertyChanged();
                }
            }
        }
        public bool IsHiddenActivityPopupOpen
        {
            get => _isHiddenActivityPopupOpen;
            set
            {
                if (_isHiddenActivityPopupOpen != value)
                {
                    _isHiddenActivityPopupOpen = value;
                    OnPropertyChanged();
                }
            }
        }
        public ICommand HideProcessFromFeedCommand { get; private set; } = null!;
        public ICommand UnhideProcessFromFeedCommand { get; private set; } = null!;
        public ICommand ClearHiddenProcessesFromFeedCommand { get; private set; } = null!;

        public ICollectionView RulesView { get; private set; }
        public ICollectionView LogsView { get; private set; }
        public ICollectionView MonitoredProcessesView { get; private set; }
        public ICollectionView MonitorConnectionsView { get; private set; }

        public string ToggleProxyMenuText => IsProxyRunning
            ? GetLocalizedString("Tray_TurnProxyOff", "Turn Proxy OFF")
            : GetLocalizedString("Tray_TurnProxyOn", "Turn Proxy ON");
        public string AppVersion => ProxyControl.Contracts.AppVersionInfo.GetVersionWithPrefix(typeof(MainViewModel).Assembly);

        private bool _isUpdateModalVisible;
        public bool IsUpdateModalVisible
        {
            get => _isUpdateModalVisible;
            set { _isUpdateModalVisible = value; OnPropertyChanged(); }
        }

        private int _updateProgress;
        public int UpdateProgress
        {
            get => _updateProgress;
            set { _updateProgress = value; OnPropertyChanged(); }
        }

        private string _updateStatusText = GetLocalizedString("MainVm_UpdateInitializing", "Initializing...");
        public string UpdateStatusText
        {
            get => _updateStatusText;
            set { _updateStatusText = value; OnPropertyChanged(); }
        }

        private string _updateDetailText = "";
        public string UpdateDetailText
        {
            get => _updateDetailText;
            set { _updateDetailText = value; OnPropertyChanged(); }
        }

        public string? PendingUpdateUrl { get; set; }
        public long PendingUpdateSize { get; set; }

        public ICommand OpenUpdateModalCommand { get; }

        private string _newRuleApps = "*";
        public string NewRuleApps { get => _newRuleApps; set { _newRuleApps = value; OnPropertyChanged(); } }

        private string _newRuleHosts = "*";
        public string NewRuleHosts { get => _newRuleHosts; set { _newRuleHosts = value; OnPropertyChanged(); } }

        private string _newRuleGroup = "General";
        public string NewRuleGroup { get => _newRuleGroup; set { _newRuleGroup = value; OnPropertyChanged(); } }

        private RuleAction _newRuleAction = RuleAction.Proxy;
        public RuleAction NewRuleAction
        {
            get => _newRuleAction;
            set
            {
                _newRuleAction = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(IsNewRuleProxyRequired));
            }
        }

        private BlockDirection _newRuleBlockDirection = BlockDirection.Both;
        public BlockDirection NewRuleBlockDirection
        {
            get => _newRuleBlockDirection;
            set { _newRuleBlockDirection = value; OnPropertyChanged(); }
        }



        private string _newRuleTimeStart = "";
        public string NewRuleTimeStart { get => _newRuleTimeStart; set { _newRuleTimeStart = value; OnPropertyChanged(); } }

        private string _newRuleTimeEnd = "";
        public string NewRuleTimeEnd { get => _newRuleTimeEnd; set { _newRuleTimeEnd = value; OnPropertyChanged(); } }

        private ProxyItem? _newRuleSelectedProxy;
        public ProxyItem? NewRuleSelectedProxy
        {
            get => _newRuleSelectedProxy;
            set { _newRuleSelectedProxy = value; OnPropertyChanged(); }
        }
        public bool IsNewRuleProxyRequired => NewRuleAction == RuleAction.Proxy;

        private bool _isModalVisible;
        public bool IsModalVisible
        {
            get => _isModalVisible;
            set { _isModalVisible = value; OnPropertyChanged(); }
        }

        private bool _isRuleModalBusy;
        public bool IsRuleModalBusy
        {
            get => _isRuleModalBusy;
            private set
            {
                RunOnUiThreadIfAvailable(() =>
                {
                    if (_isRuleModalBusy == value) return;
                    _isRuleModalBusy = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(CanSaveModalRule));
                    (SaveModalRuleCommand as RelayCommand)?.RaiseCanExecuteChanged();
                    (CloseModalCommand as RelayCommand)?.RaiseCanExecuteChanged();
                });
            }
        }
        public bool CanSaveModalRule => !IsRuleModalBusy;

        private string _modalValidationError = string.Empty;
        public string ModalValidationError
        {
            get => _modalValidationError;
            set
            {
                if (_modalValidationError == (value ?? string.Empty)) return;
                _modalValidationError = value ?? string.Empty;
                OnPropertyChanged();
                OnPropertyChanged(nameof(HasModalValidationError));
            }
        }
        public bool HasModalValidationError => !string.IsNullOrWhiteSpace(_modalValidationError);

        private string? _editingFirewallRuleId;
        private bool _modalSaveAsFirewallOnly;
        public bool ModalSaveAsFirewallOnly
        {
            get => _modalSaveAsFirewallOnly;
            set
            {
                if (_modalSaveAsFirewallOnly == value) return;
                _modalSaveAsFirewallOnly = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(IsModalProxyMode));
                OnPropertyChanged(nameof(IsModalProxyRequired));
                OnPropertyChanged(nameof(ShowModalAlsoAllowInFirewall));
            }
        }
        public bool IsModalProxyMode
        {
            get => !_modalSaveAsFirewallOnly;
            set => ModalSaveAsFirewallOnly = !value;
        }

        private bool _modalAlsoAllowInFirewall;
        public bool ModalAlsoAllowInFirewall
        {
            get => _modalAlsoAllowInFirewall;
            set
            {
                if (_modalAlsoAllowInFirewall == value) return;
                _modalAlsoAllowInFirewall = value;
                OnPropertyChanged();
            }
        }

        public bool ShowModalAlsoAllowInFirewall =>
            IsModalProxyMode
            && !IsEditMode
            && !_isBatchEditMode
            && !IsRenameGroupMode
            && string.IsNullOrEmpty(_editingFirewallRuleId)
            && !string.IsNullOrWhiteSpace(ModalProcessName)
            && ModalProcessName.Trim() != "*"
            && !string.Equals(ModalProcessName.Trim(), "System", StringComparison.OrdinalIgnoreCase);

        public IReadOnlyList<string> FirewallActionTypes { get; } = new[] { "Allow", "Block", "LanOnly" };

        private string _modalFirewallAction = "Allow";
        public string ModalFirewallAction
        {
            get => _modalFirewallAction;
            set
            {
                string next = value ?? "Allow";
                bool transitioningToLanOnly = !string.Equals(_modalFirewallAction, "LanOnly", StringComparison.OrdinalIgnoreCase)
                    && string.Equals(next, "LanOnly", StringComparison.OrdinalIgnoreCase);
                _modalFirewallAction = next;
                OnPropertyChanged();

                if (transitioningToLanOnly && !SplitModalTokens(ModalHost, "*").All(IsValidLanOnlyHostPattern))
                {
                    ModalHost = "*";
                }
            }
        }

        private string _modalProcessName;
        public string ModalProcessName
        {
            get => _modalProcessName;
            set
            {
                _modalProcessName = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(ShowModalAlsoAllowInFirewall));
            }
        }

        private string _modalProcessSearch = "";
        public string ModalProcessSearch
        {
            get => _modalProcessSearch;
            set
            {
                _modalProcessSearch = value ?? "";
                OnPropertyChanged();
                ActiveProcessesView?.Refresh();
            }
        }

        private ActiveProcessInfo? _modalSelectedActiveProcess;
        public ActiveProcessInfo? ModalSelectedActiveProcess
        {
            get => _modalSelectedActiveProcess;
            set
            {
                _modalSelectedActiveProcess = value;
                OnPropertyChanged();
                if (value != null)
                {
                    string preferred = !string.IsNullOrWhiteSpace(value.FilePath)
                        ? NormalizeModalAppToken(value.FilePath)
                        : NormalizeModalAppToken(FirewallMonitorViewModel.ResolveProcessPath(value.ProcessName, null) ?? value.ProcessName);
                    ModalProcessName = preferred;
                    _modalIcon = IconHelper.GetIconByProcessName(!string.IsNullOrWhiteSpace(value.FilePath) ? value.FilePath : value.ProcessName);
                }
            }
        }

        private bool _modalIsTemporary;
        public bool ModalIsTemporary
        {
            get => _modalIsTemporary;
            set { _modalIsTemporary = value; OnPropertyChanged(); }
        }

        private bool _modalInheritToChildren;
        public bool ModalInheritToChildren
        {
            get => _modalInheritToChildren;
            set { _modalInheritToChildren = value; OnPropertyChanged(); }
        }

        private RuleExpirationMode _modalExpirationMode = RuleExpirationMode.Permanent;
        public RuleExpirationMode ModalExpirationMode
        {
            get => _modalExpirationMode;
            set { _modalExpirationMode = value; OnPropertyChanged(); }
        }

        public IReadOnlyList<RuleExpirationMode> AvailableExpirationModes { get; } = Enum.GetValues<RuleExpirationMode>();

        private string _modalHost;
        public string ModalHost
        {
            get => _modalHost;
            set { _modalHost = value; OnPropertyChanged(); }
        }

        private bool _modalIsScheduleEnabled;
        public bool ModalIsScheduleEnabled
        {
            get => _modalIsScheduleEnabled;
            set { _modalIsScheduleEnabled = value; OnPropertyChanged(); }
        }



        private string _modalTimeStart = "";
        public string ModalTimeStart { get => _modalTimeStart; set { _modalTimeStart = value; OnPropertyChanged(); } }

        private string _modalTimeEnd = "";
        public string ModalTimeEnd { get => _modalTimeEnd; set { _modalTimeEnd = value; OnPropertyChanged(); } }

        private RuleAction _modalAction = RuleAction.Proxy;
        public RuleAction ModalAction
        {
            get => _modalAction;
            set { _modalAction = value; OnPropertyChanged(); OnPropertyChanged(nameof(IsModalProxyRequired)); }
        }
        public bool IsModalProxyRequired => IsModalProxyMode && ModalAction == RuleAction.Proxy;

        private BlockDirection _modalBlockDirection = BlockDirection.Both;
        public BlockDirection ModalBlockDirection
        {
            get => _modalBlockDirection;
            set { _modalBlockDirection = value; OnPropertyChanged(); }
        }

        private ProxyItem? _modalSelectedProxy;
        public ProxyItem? ModalSelectedProxy
        {
            get => _modalSelectedProxy;
            set { _modalSelectedProxy = value; OnPropertyChanged(); }
        }

        private RuleMode _modalTargetMode;
        public RuleMode ModalTargetMode
        {
            get => _modalTargetMode;
            set { _modalTargetMode = value; OnPropertyChanged(); }
        }

        private RuleTrafficType _modalTrafficType = RuleTrafficType.Any;
        public RuleTrafficType ModalTrafficType
        {
            get => _modalTrafficType;
            set { _modalTrafficType = value; OnPropertyChanged(); }
        }

        public IEnumerable<RuleTrafficType> TrafficTypes => Enum.GetValues(typeof(RuleTrafficType)).Cast<RuleTrafficType>();

        private string _modalGroupName = "QuickRules";
        public string ModalGroupName
        {
            get => _modalGroupName;
            set
            {
                if (_modalGroupName != value)
                {
                    _modalGroupName = value;
                    OnPropertyChanged();
                }
            }
        }

        private bool _isDeleteModalVisible;
        public bool IsDeleteModalVisible
        {
            get => _isDeleteModalVisible;
            set { _isDeleteModalVisible = value; OnPropertyChanged(); }
        }

        public bool IsDeleteAppEnabled => !string.IsNullOrEmpty(SelectedAppName);
        public bool IsDeleteGroupEnabled => !string.IsNullOrEmpty(SelectedGroupName);

        private TrafficRule? _editingRule;
        public bool IsEditMode => _editingRule != null;
        private string? _modalTitle;
        public string ModalTitle
        {
            get => _modalTitle ?? (IsEditMode
                ? GetLocalizedString("Rules_CtxEditRule", "✏️ Edit Rule")
                : GetLocalizedString("Modal_NewRuleTitle", "✨ New Rule"));
            set { _modalTitle = value; OnPropertyChanged(); }
        }

        private string? _modalSubtitle;
        public string ModalSubtitle
        {
            get => _modalSubtitle ?? (IsEditMode
                ? GetLocalizedString("Modal_EditRuleSubtitle", "Modify an existing traffic rule")
                : GetLocalizedString("Modal_NewRuleSubtitle", "Create a routing rule for an application"));
            set { _modalSubtitle = value; OnPropertyChanged(); }
        }

        public IEnumerable<string> ExistingGroups => _cachedExistingGroups ??= RulesList
            .Select(r => r.GroupName ?? "General")
            .Distinct()
            .OrderBy(g => g)
            .ToList();

        private System.Windows.Media.ImageSource? _modalIcon;

        private bool _isProxyModalVisible;
        public bool IsProxyModalVisible
        {
            get => _isProxyModalVisible;
            set { _isProxyModalVisible = value; OnPropertyChanged(); }
        }

        private string _proxyModalTitle = GetLocalizedString("MainVm_AddProxyTitle", "Add Proxy");
        public string ProxyModalTitle
        {
            get => _proxyModalTitle;
            set { _proxyModalTitle = value; OnPropertyChanged(); }
        }

        private string _proxyModalIp = "";
        public string ProxyModalIp { get => _proxyModalIp; set { _proxyModalIp = value; OnPropertyChanged(); } }

        private string _proxyModalName = "";
        public string ProxyModalName { get => _proxyModalName; set { _proxyModalName = value; OnPropertyChanged(); } }

        private int _proxyModalPort = 8080;
        public int ProxyModalPort { get => _proxyModalPort; set { _proxyModalPort = value; OnPropertyChanged(); } }

        private string? _proxyModalUser;
        public string? ProxyModalUser { get => _proxyModalUser; set { _proxyModalUser = value; OnPropertyChanged(); } }

        private string? _proxyModalPass;
        public string? ProxyModalPass { get => _proxyModalPass; set { _proxyModalPass = value; OnPropertyChanged(); } }

        private bool _proxyModalUseTls = false;
        public bool ProxyModalUseTls
        {
            get => _proxyModalUseTls;
            set
            {
                _proxyModalUseTls = value;
                if (_proxyModalUseTls) ProxyModalUseSsl = false;
                OnPropertyChanged();
            }
        }

        private bool _proxyModalUseSsl = false;
        public bool ProxyModalUseSsl
        {
            get => _proxyModalUseSsl;
            set
            {
                _proxyModalUseSsl = value;
                if (_proxyModalUseSsl) ProxyModalUseTls = false;
                OnPropertyChanged();
            }
        }

        private ProxyType _proxyModalType = ProxyType.Http;
        public ProxyType ProxyModalType
        {
            get => _proxyModalType;
            set { _proxyModalType = value; OnPropertyChanged(); }
        }

        public IReadOnlyList<string> ProxyModalTypeOptions { get; } = new[] { "HTTP", "SOCKS5", "Подписка" };

        private string _selectedProxyModalKind = "HTTP";
        public string SelectedProxyModalKind
        {
            get => _selectedProxyModalKind;
            set
            {
                if (_selectedProxyModalKind == value) return;
                _selectedProxyModalKind = value;
                if (value == "HTTP") ProxyModalType = ProxyType.Http;
                else if (value == "SOCKS5") ProxyModalType = ProxyType.Socks5;
                OnPropertyChanged();
                OnPropertyChanged(nameof(IsSubscriptionModalMode));
                OnPropertyChanged(nameof(IsStandardProxyModalMode));
            }
        }

        private string _proxyModalSubscriptionUrl = "";
        public string ProxyModalSubscriptionUrl
        {
            get => _proxyModalSubscriptionUrl;
            set { _proxyModalSubscriptionUrl = value; OnPropertyChanged(); }
        }

        public bool IsSubscriptionModalMode => string.Equals(SelectedProxyModalKind, "Подписка", StringComparison.Ordinal);
        public bool IsStandardProxyModalMode => !IsSubscriptionModalMode;
        public bool CanChangeProxyModalKind => _editingProxyItem == null;

        private ProxyItem? _editingProxyItem;

        private string _searchText = "";
        private CancellationTokenSource? _searchDebounceCts;

        public string SearchText
        {
            get => _searchText;
            set
            {
                _searchText = value;
                _cachedRuleGroups = null;
                _cachedSelectedGroupApps = null;
                _cachedSelectedGroupRules = null;
                OnPropertyChanged();

                _searchDebounceCts?.Cancel();
                _searchDebounceCts = new CancellationTokenSource();
                var token = _searchDebounceCts.Token;

                Task.Delay(300, token).ContinueWith(t =>
                {
                    if (t.IsCanceled) return;
                    Application.Current?.Dispatcher?.BeginInvoke(new Action(() =>
                    {
                        RulesView?.Refresh();
                        RefreshRuleGroups();
                    }));
                });
            }
        }

        // --- DNS Logic ---
        public Array DnsProviders => Enum.GetValues(typeof(DnsProviderType));

        public DnsProviderType SelectedDnsProvider
        {
            get => _config.DnsProvider;
            set
            {
                if (_config.DnsProvider != value)
                {
                    _config.DnsProvider = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(IsDnsCustom));

                    switch (value)
                    {
                        case DnsProviderType.Google:
                            DnsHost = "8.8.8.8";
                            DnsFallbackHost = "8.8.4.4";
                            break;
                        case DnsProviderType.Cloudflare:
                            DnsHost = "1.1.1.1";
                            DnsFallbackHost = "1.0.0.1";
                            break;
                        case DnsProviderType.OpenDNS:
                            DnsHost = "208.67.222.222";
                            DnsFallbackHost = "208.67.220.220";
                            break;
                        case DnsProviderType.Custom: break;
                    }
                    MarkDohSettingsChanged();
                }
            }
        }

        public bool IsDnsCustom => SelectedDnsProvider == DnsProviderType.Custom;

        public string DnsHost
        {
            get => _config.DnsHost;
            set
            {
                if (_config.DnsHost != value)
                {
                    _config.DnsHost = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(DohEndpointInput));
                    OnPropertyChanged(nameof(DohEndpointValidationMessage));
                    PrimaryDnsStatus = "Unknown";
                    PrimaryDnsStatusDetails = GetLocalizedString("MainVm_NotChecked", "Not checked");
                    QueueDohTransportStatusRefresh();
                    MarkDohSettingsChanged();
                }
            }
        }

        public string DnsFallbackHost
        {
            get => _config.DnsFallbackHost;
            set
            {
                if (_config.DnsFallbackHost != value)
                {
                    _config.DnsFallbackHost = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(DohFallbackEndpointInput));
                    OnPropertyChanged(nameof(DohFallbackEndpointValidationMessage));
                    FallbackDnsStatus = "Unknown";
                    FallbackDnsStatusDetails = GetLocalizedString("MainVm_NotChecked", "Not checked");
                    QueueDohTransportStatusRefresh();
                    MarkDohSettingsChanged();
                }
            }
        }

        public bool PreferPrimaryDns
        {
            get => _config.PreferPrimaryDns;
            set
            {
                if (_config.PreferPrimaryDns != value)
                {
                    _config.PreferPrimaryDns = value;
                    OnPropertyChanged();
                    MarkDohSettingsChanged();
                }
            }
        }

        public bool DisableIpv6Dns
        {
            get => _config.DisableIpv6Dns;
            set
            {
                if (_config.DisableIpv6Dns != value)
                {
                    _config.DisableIpv6Dns = value;
                    OnPropertyChanged();
                    ApplyConfig();
                    RequestSaveSettings();
                }
            }
        }

        public bool IsDohEnabled
        {
            get => _config.EnableDoh;
            set
            {
                if (_config.EnableDoh != value)
                {
                    _config.EnableDoh = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(IsDohFallbackEnabled));
                    OnPropertyChanged(nameof(DohEndpointValidationMessage));
                    OnPropertyChanged(nameof(DohFallbackEndpointValidationMessage));
                    QueueDohTransportStatusRefresh();
                    MarkDohSettingsChanged();
                }
            }
        }

        public bool IsDohFallbackEnabled
        {
            get => _config.EnableDohFallback;
            set
            {
                if (_config.EnableDohFallback != value)
                {
                    _config.EnableDohFallback = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(DohFallbackEndpointValidationMessage));
                    QueueDohTransportStatusRefresh();
                    MarkDohSettingsChanged();
                }
            }
        }

        public bool IsDohPrimaryAuto
        {
            get => _config.AutoDetectDohEndpoint;
            set
            {
                if (_config.AutoDetectDohEndpoint != value)
                {
                    _config.AutoDetectDohEndpoint = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(IsDohPrimaryManual));
                    OnPropertyChanged(nameof(DohEndpointInput));
                    OnPropertyChanged(nameof(DohEndpointValidationMessage));
                    QueueDohTransportStatusRefresh();
                    MarkDohSettingsChanged();
                }
            }
        }

        public bool IsDohPrimaryManual
        {
            get => !IsDohPrimaryAuto;
            set => IsDohPrimaryAuto = !value;
        }

        public string DohEndpoint
        {
            get => _config.DohEndpoint;
            set
            {
                if (_config.DohEndpoint != value)
                {
                    _config.DohEndpoint = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(DohEndpointInput));
                    OnPropertyChanged(nameof(DohEndpointValidationMessage));
                    QueueDohTransportStatusRefresh();
                    MarkDohSettingsChanged();
                }
            }
        }

        public string DohEndpointInput
        {
            get
            {
                if (IsDohPrimaryAuto)
                {
                    return "Windows automatic template";
                }

                return DohEndpoint;
            }
            set
            {
                if (!IsDohPrimaryAuto)
                {
                    DohEndpoint = value;
                }
            }
        }

        public bool IsDohFallbackAuto
        {
            get => _config.AutoDetectDohFallbackEndpoint;
            set
            {
                if (_config.AutoDetectDohFallbackEndpoint != value)
                {
                    _config.AutoDetectDohFallbackEndpoint = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(DohFallbackEndpointInput));
                    OnPropertyChanged(nameof(DohFallbackEndpointValidationMessage));
                    QueueDohTransportStatusRefresh();
                    MarkDohSettingsChanged();
                }
            }
        }

        public string DohFallbackEndpoint
        {
            get => _config.DohFallbackEndpoint;
            set
            {
                if (_config.DohFallbackEndpoint != value)
                {
                    _config.DohFallbackEndpoint = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(DohFallbackEndpointInput));
                    OnPropertyChanged(nameof(DohFallbackEndpointValidationMessage));
                    QueueDohTransportStatusRefresh();
                    MarkDohSettingsChanged();
                }
            }
        }

        public string DohFallbackEndpointInput
        {
            get
            {
                if (IsDohFallbackAuto)
                {
                    return "Windows automatic template";
                }

                return DohFallbackEndpoint;
            }
            set
            {
                if (!IsDohFallbackAuto)
                {
                    DohFallbackEndpoint = value;
                }
            }
        }

        public string DohEndpointValidationMessage
        {
            get
            {
                if (!IsDohEnabled) return string.Empty;
                if (IsDohPrimaryAuto) return string.Empty;

                var valid = DnsOverHttpsClient.TryNormalizeEndpoint(DohEndpoint, out _, out var error);
                return valid
                    ? string.Empty
                    : $"Primary DoH: {error}";
            }
        }

        public string DohFallbackEndpointValidationMessage
        {
            get
            {
                if (!IsDohEnabled) return string.Empty;
                if (!IsDohFallbackEnabled) return string.Empty;
                if (IsDohFallbackAuto) return string.Empty;

                var valid = DnsOverHttpsClient.TryNormalizeEndpoint(DohFallbackEndpoint, out _, out var error);
                return valid
                    ? string.Empty
                    : $"Alternative DoH: {error}";
            }
        }

        public string DohTransportStatus
        {
            get => _dohTransportStatus;
        }

        private void QueueDohTransportStatusRefresh(int delayMs = 250)
        {
            _dohStatusRefreshCts?.Cancel();

            if (!IsDohEnabled)
            {
                SetDohTransportStatus(string.Empty);
                return;
            }

            var cts = new CancellationTokenSource();
            _dohStatusRefreshCts = cts;
            _ = Task.Run(async () =>
            {
                try
                {
                    await Task.Delay(delayMs, cts.Token);
                    var status = BuildDohTransportStatus();
                    if (cts.Token.IsCancellationRequested) return;

                    var dispatcher = Application.Current?.Dispatcher;
                    if (dispatcher != null)
                    {
                        dispatcher.BeginInvoke(() => SetDohTransportStatus(status));
                    }
                    else
                    {
                        SetDohTransportStatus(status);
                    }
                }
                catch (OperationCanceledException) { }
            });
        }

        private void SetDohTransportStatus(string value)
        {
            if (_dohTransportStatus == value) return;
            _dohTransportStatus = value;
            OnPropertyChanged(nameof(DohTransportStatus));
        }

        private string BuildDohTransportStatus()
        {
            if (!IsDohEnabled) return string.Empty;

            if (!DnsOverHttpsClient.TryGetEndpoint(_config, out var primary, out _))
            {
                return "DoH endpoint was not detected. Set the endpoint manually.";
            }

            var status = $"Encrypted via {primary}";
            if (IsDohFallbackEnabled && DnsOverHttpsClient.TryGetFallbackEndpoint(_config, out var fallback, out _))
            {
                status += $"; fallback: {fallback}";
            }

            return status;
        }

        private bool _isProxyRunning = false;
        public bool IsProxyRunning
        {
            get => _isProxyRunning;
            set
            {
                if (_isProxyRunning != value)
                {
                    _isProxyRunning = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(IsProxyRunningToggle));
                    OnPropertyChanged(nameof(ToggleProxyMenuText));
                    OnPropertyChanged(nameof(ProxyStatusText));
                    OnPropertyChanged(nameof(ProxyStatusColor));
                    OnPropertyChanged(nameof(IsNetworkRestrictedByFirewall));
                    OnPropertyChanged(nameof(TunModeStatus));
                    RequestSaveSettings();
                }
            }
        }

        public bool IsNetworkRestrictedByFirewall =>
            !IsProxyRunning &&
            (SelectedFirewallMode == FirewallMode.Normal || SelectedFirewallMode == FirewallMode.BlockAll);

        public bool IsProxyRunningToggle
        {
            get => IsProxyRunning;
            set
            {
                if (IsProxyRunning != value)
                {
                    ToggleService();
                    OnPropertyChanged();
                }
            }
        }

        public string ProxyStatusText => IsProxyRunning
            ? GetLocalizedString("ProxyActiveStatus", "Active")
            : (SelectedFirewallMode != FirewallMode.Disabled
                ? GetLocalizedString("ProxyOffFirewallActiveStatus", "Off (FireWall active)")
                : GetLocalizedString("ProxyInactiveStatus", "Inactive"));

        public string ProxyStatusColor => IsProxyRunning
            ? "#10B981"
            : (SelectedFirewallMode != FirewallMode.Disabled ? "#F59E0B" : "#6B7280");

        private bool _isAutoStart;
        private bool _autoStartProxyOnLaunch = true;
        private bool _disableFileLogging;
        private bool _preventScreenCapture;

        public bool PreventScreenCapture
        {
            get => _preventScreenCapture;
            set
            {
                if (_preventScreenCapture == value) return;
                _preventScreenCapture = value;
                OnPropertyChanged();
                RequestSaveSettings();
            }
        }

        public bool DisableFileLogging
        {
            get => _disableFileLogging;
            set
            {
                if (_disableFileLogging == value) return;
                _disableFileLogging = value;
                AppLoggerService.Instance.IsFileLoggingEnabled = !value;
                OnPropertyChanged();
                RequestSaveSettings();
            }
        }

        public bool AutoStartProxyOnLaunch
        {
            get => _autoStartProxyOnLaunch;
            set
            {
                if (_autoStartProxyOnLaunch == value) return;
                _autoStartProxyOnLaunch = value;
                OnPropertyChanged();
                RequestSaveSettings();
            }
        }
        public bool IsAutoStart
        {
            get => _isAutoStart;
            set
            {
                _isAutoStart = value;
                if (!_suppressSave)
                    _settingsService.SetAutoStart(value);
                RequestSaveSettings();
                OnPropertyChanged();
            }
        }

        private bool _checkUpdateOnStartup = true;
        public bool CheckUpdateOnStartup
        {
            get => _checkUpdateOnStartup;
            set
            {
                _checkUpdateOnStartup = value;
                RequestSaveSettings();
                OnPropertyChanged();
            }
        }

        private ProxyItem? _selectedProxy;
        public ProxyItem? SelectedProxy
        {
            get => _selectedProxy;
            set
            {
                _selectedProxy = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(HasSelectedProxy));
                OnPropertyChanged(nameof(CanCheckSelectedProxy));
                ProxyCheckStatus = "Ready";
                ProxyCheckSummary = value == null ? "Select a proxy to test" : value.Name;
                ProxyCheckDetails = value == null ? "The test result will appear here." : value.Endpoint;
            }
        }

        public bool HasSelectedProxy => SelectedProxy != null;

        private bool _isProxyPanelExpanded = true;
        public bool IsProxyPanelExpanded
        {
            get => _isProxyPanelExpanded;
            set
            {
                if (_isProxyPanelExpanded == value) return;
                _isProxyPanelExpanded = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(ProxyPanelWidth));
                OnPropertyChanged(nameof(ProxyPanelToggleGlyph));
            }
        }

        public double ProxyPanelWidth => IsProxyPanelExpanded ? 300 : 76;
        public string ProxyPanelToggleGlyph => IsProxyPanelExpanded ? "◀" : "▶";

        private bool _isProxyCheckInProgress;
        public bool IsProxyCheckInProgress
        {
            get => _isProxyCheckInProgress;
            private set
            {
                _isProxyCheckInProgress = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(IsAnyProxyCheckRunning));
                OnPropertyChanged(nameof(CanCheckSelectedProxy));
                OnPropertyChanged(nameof(ProxyCheckButtonText));
            }
        }

        public bool IsAnyProxyCheckRunning => IsProxyCheckInProgress || IsCheckingAllProxies;

        public bool CanCheckSelectedProxy => SelectedProxy != null && !IsProxyCheckInProgress;
        public string ProxyCheckButtonText => IsProxyCheckInProgress ? "Checking…" : "Check Proxy";

        private string _proxyCheckStatus = "Ready";
        public string ProxyCheckStatus
        {
            get => _proxyCheckStatus;
            private set { _proxyCheckStatus = value; OnPropertyChanged(); }
        }

        private string _proxyCheckSummary = "Select a proxy to test";
        public string ProxyCheckSummary
        {
            get => _proxyCheckSummary;
            private set { _proxyCheckSummary = value; OnPropertyChanged(); }
        }

        private string _proxyCheckDetails = "The test result will appear here.";
        public string ProxyCheckDetails
        {
            get => _proxyCheckDetails;
            private set { _proxyCheckDetails = value; OnPropertyChanged(); }
        }

        public bool IsBlackListMode
        {
            get => _config.CurrentMode == RuleMode.BlackList;
            set
            {
                _config.CurrentMode = value ? RuleMode.BlackList : RuleMode.WhiteList;
                ReloadRulesForCurrentMode();
                OnPropertyChanged();
                OnPropertyChanged(nameof(CanEnableTunMode)); // Notify dependency
                RequestSaveSettings();

                RefreshTunIfRunning();
            }
        }

        public bool IsDnsProtectionEnabled
        {
            get => _config.EnableDnsProtection;
            set
            {
                if (value && IsProxyControlDnsManaged && !SystemProxyHelper.IsAdministrator())
                {
                    PromptAdminRestartForDns(enableProtection: true, manager: DnsManagementMode.ProxyControl, () =>
                    {
                        OnPropertyChanged(nameof(IsDnsProtectionEnabled));
                    });
                    return;
                }

                _config.EnableDnsProtection = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(IsProxyControlDnsManaged));
                OnPropertyChanged(nameof(IsCoreEngineDnsManaged));
                OnPropertyChanged(nameof(ActiveDnsEngineLabel));
                UpdateDnsServiceState();
                ApplyConfig();
                RequestSaveSettings();
                MarkDohSettingsChanged();
            }
        }

        public bool IsProxyControlDnsManaged
        {
            get => AppConfig.NormalizeDnsManager(_config.DnsManager) == DnsManagementMode.ProxyControl;
            set
            {
                if (!value)
                {
                    // Keep mutually exclusive selection: at least one inner mode stays checked while visible.
                    if (AppConfig.NormalizeDnsManager(_config.DnsManager) == DnsManagementMode.ProxyControl)
                    {
                        OnPropertyChanged(nameof(IsProxyControlDnsManaged));
                    }
                    return;
                }

                if (_config.EnableDnsProtection && !SystemProxyHelper.IsAdministrator())
                {
                    PromptAdminRestartForDns(enableProtection: true, manager: DnsManagementMode.ProxyControl, () =>
                    {
                        OnPropertyChanged(nameof(IsProxyControlDnsManaged));
                        OnPropertyChanged(nameof(IsCoreEngineDnsManaged));
                    });
                    return;
                }

                SetDnsManager(DnsManagementMode.ProxyControl);
            }
        }

        public bool IsCoreEngineDnsManaged
        {
            get => AppConfig.NormalizeDnsManager(_config.DnsManager) == DnsManagementMode.ActiveEngine;
            set
            {
                if (!value)
                {
                    // Keep mutually exclusive selection: at least one inner mode stays checked while visible.
                    if (AppConfig.NormalizeDnsManager(_config.DnsManager) == DnsManagementMode.ActiveEngine)
                    {
                        OnPropertyChanged(nameof(IsCoreEngineDnsManaged));
                    }
                    return;
                }

                SetDnsManager(DnsManagementMode.ActiveEngine);
            }
        }

        public string ActiveDnsEngineLabel
        {
            get
            {
                string coreName = _activeCoreEngine == CoreEngineKind.Xray ? "Xray" : "sing-box";
                string format = GetLocalizedString("Settings_DnsManagerActiveEngineFormat", "Active engine ({0})");
                return string.Format(format, coreName);
            }
        }

        private void SetDnsManager(DnsManagementMode manager)
        {
            DnsManagementMode normalized = AppConfig.NormalizeDnsManager(manager);
            if (AppConfig.NormalizeDnsManager(_config.DnsManager) == normalized)
            {
                OnPropertyChanged(nameof(IsProxyControlDnsManaged));
                OnPropertyChanged(nameof(IsCoreEngineDnsManaged));
                return;
            }

            _config.DnsManager = normalized;
            OnPropertyChanged(nameof(IsProxyControlDnsManaged));
            OnPropertyChanged(nameof(IsCoreEngineDnsManaged));
            OnPropertyChanged(nameof(ActiveDnsEngineLabel));
            UpdateDnsServiceState();
            ApplyConfig();
            RequestSaveSettings();
        }

        private void PromptAdminRestartForDns(bool enableProtection, DnsManagementMode manager, Action refreshToggles)
        {
            ShowConfirmation(
                GetLocalizedString("MainVm_DnsAdminRequiredTitle", "Admin Rights Required"),
                GetLocalizedString("MainVm_DnsAdminRequiredMessage", "DNS Leak Protection with ProxyControl requires Administrator privileges to modify system DNS settings.\n\nRestart application as Administrator?"),
                () =>
                {
                    _config.EnableDnsProtection = enableProtection;
                    _config.DnsManager = manager;
                    SaveSettingsNow();
                    SystemProxyHelper.RestartAsAdmin();
                    Application.Current?.Shutdown();
                });

            Application.Current?.Dispatcher?.BeginInvoke(refreshToggles);
        }

        public bool IsWebRtcBlockingEnabled
        {
            get => _config.IsWebRtcBlockingEnabled;
            set
            {
                _config.IsWebRtcBlockingEnabled = value;
                OnPropertyChanged();
                ApplyConfig();
                RequestSaveSettings();
            }
        }

        public Array ModeTypes => Enum.GetValues(typeof(RuleMode));
        public Array TrafficPeriodModes => Enum.GetValues(typeof(TrafficPeriodMode));
        public IReadOnlyList<ProxyType> ProxyTypes { get; } =
            Enum.GetValues(typeof(ProxyType))
                .Cast<ProxyType>()
                .Where(t => t != ProxyType.Socks4)
                .ToArray();

        /// <summary>
        /// Proxies available for selection in routing rules: regular HTTP/SOCKS5 proxies
        /// plus pinned servers from subscriptions.
        /// </summary>
        private string? GetEffectiveDefaultProxyId(AppConfig? config = null)
        {
            var cfg = config ?? _config;
            return _selectedBlackListProfileId ?? cfg.DefaultProxyProfileId ?? cfg.BlackListSelectedProxyId?.ToString();
        }

        internal static bool CanSelectAsDefaultProxy(ProxyItem? proxy) =>
            proxy != null
            && !proxy.IsSubscription
            && (string.IsNullOrEmpty(proxy.SubscriptionId) || proxy.IsPinned);

        public IEnumerable<ProxyItem> AvailableRuleProxies
        {
            get
            {
                var regular = Proxies.Where(p => !p.IsSubscription);
                var pinnedSubServers = Proxies.Where(p => p.IsSubscription)
                    .SelectMany(s => s.SubscriptionServers.Where(srv => srv.IsPinned));

                return regular.Concat(pinnedSubServers);
            }
        }

        private bool _preferBlackListSelectedProxy;
        private string? _selectedBlackListProfileId;

        public ProxyItem? SelectedBlackListMainProxy
        {
            get
            {
                string? targetId = GetEffectiveDefaultProxyId();
                if (string.IsNullOrWhiteSpace(targetId)) return null;
                return AvailableRuleProxies.FirstOrDefault(p => string.Equals(p.Id, targetId, StringComparison.OrdinalIgnoreCase));
            }
            set
            {
                if (value != null && !CanSelectAsDefaultProxy(value))
                {
                    return;
                }
                string? currentId = GetEffectiveDefaultProxyId();
                if (string.Equals(value?.Id, currentId, StringComparison.OrdinalIgnoreCase)) return;
                _selectedBlackListProfileId = value?.Id;
                _config.DefaultProxyProfileId = value?.Id;
                _config.BlackListSelectedProxyId = Guid.TryParse(value?.Id, out Guid g) ? g : null;
                _preferBlackListSelectedProxy = true;
                OnPropertyChanged(nameof(AvailableRuleProxies));
                OnPropertyChanged();
                OnPropertyChanged(nameof(CanEnableTunMode)); // Notify dependency
                ReloadRulesForCurrentMode();
                ApplyConfig();
                SaveSettingsNow();
            }
        }

        private TrafficRule? _selectedRule;

        private RulePreset? _selectedRulePreset;
        public RulePreset? SelectedRulePreset
        {
            get => _selectedRulePreset;
            set { _selectedRulePreset = value; OnPropertyChanged(); }
        }

        private string _newPresetName = "";
        public string NewPresetName
        {
            get => _newPresetName;
            set { _newPresetName = value; OnPropertyChanged(); }
        }

        public TrafficRule? SelectedRule
        {
            get => _selectedRule;
            set
            {
                if (ReferenceEquals(_selectedRule, value)) return;
                _selectedRule = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(HasSelectedRule));
            }
        }
        public bool HasSelectedRule => SelectedRule != null;

        private ConnectionLog? _selectedLogItem;
        public ConnectionLog? SelectedLogItem
        {
            get => _selectedLogItem;
            set { _selectedLogItem = value; OnPropertyChanged(); }
        }

        public ICommand OpenAddProxyModalCommand { get; }
        public ICommand OpenEditProxyModalCommand { get; }
        public ICommand SaveProxyModalCommand { get; }
        public ICommand TogglePinServerCommand { get; }
        public ICommand CloseProxyModalCommand { get; }
        public ICommand PasteProxyCommand { get; }
        public ICommand RemoveProxyCommand { get; }
        public ICommand SaveChangesCommand { get; }
        public ICommand CheckDnsCommand { get; }
        public ICommand CheckProxyCommand { get; }
        public ICommand CheckAllProxiesCommand { get; }
        public ICommand SetProxyCheckPresetCommand { get; }
        public ICommand SetProxySpeedPresetCommand { get; }

        // Rules ContextMenu Commands
        public ICommand DuplicateRuleCommand { get; }
        public ICommand ToggleRuleEnabledCommand { get; }
        public ICommand SetRuleActionCommand { get; }
        public ICommand CopyRuleHostsCommand { get; }
        public ICommand CopyRuleAppsCommand { get; }

        // Proxies ContextMenu Commands
        public ICommand SelectProxyCommand { get; }
        public ICommand CheckSpecificProxyCommand { get; }
        public ICommand SetAsMainProxyCommand { get; }
        public ICommand SetAsTunProxyCommand { get; }
        public ICommand CopyProxyEndpointCommand { get; }
        public ICommand CopyProxyIpCommand { get; }
        public ICommand CopyProxyFullCommand { get; }
        public ICommand ToggleProxyEnabledCommand { get; }
        public ICommand RemoveSpecificProxyCommand { get; }
        public ICommand ToggleProxyPanelCommand { get; }
        public ICommand AddRuleCommand { get; }
        public ICommand RemoveRuleCommand { get; }
        public ICommand ShowWindowCommand { get; }
        public ICommand ExitAppCommand { get; }
        public ICommand ExitKeepWfpCommand { get; }
        public ICommand ExitDisableWfpCommand { get; }
        public ICommand ExitPromptCancelCommand { get; }
        public ICommand ExitForceOnFailureCommand { get; }
        public ICommand ToggleProxyCommand { get; }
        public ICommand RestartProxyCommand { get; }
        public ICommand RestartFirewallCommand { get; }
        public ICommand ImportConfigCommand { get; }
        public ICommand ExportConfigCommand { get; }
        public ICommand CheckUpdateCommand { get; }
        public ICommand ClearLogsCommand { get; }
        public ICommand ClearLogFiltersCommand { get; }
        public ICommand RefreshWfpBlockedEventsCommand { get; }
        public ICommand QuickAllowDirectFromLogCommand { get; }
        public ICommand QuickAllowProxyFromLogCommand { get; }
        public ICommand NormalizeProxyRulePathsCommand { get; }
        public ICommand RegisterFirewallServiceCommand { get; }
        public ICommand UnregisterFirewallServiceCommand { get; }
        public ICommand ApplySystemExceptionsCommand { get; }
        public ICommand RefreshHostsStatusCommand { get; }
        public ICommand ApproveHostsBaselineCommand { get; }
        public ICommand RestoreHostsBaselineCommand { get; }
        public ICommand TemporaryUnlockHostsCommand { get; }
        public ICommand RelockHostsCommand { get; }
        public ICommand FullFirewallCleanupCommand { get; }
        public ICommand ClearMonitorFiltersCommand { get; }
        public ICommand OpenRuleModalCommand { get; }
        public ICommand SaveModalRuleCommand { get; }
        public ICommand CloseModalCommand { get; }
        public ICommand BrowseExeCommand { get; }
        public ICommand BrowseShortcutCommand { get; }
        public ICommand ApplyFilterCommand { get; }
        public ICommand SelectGroupCommand { get; }
        public ICommand SelectAppCommand { get; }
        public ICommand BackToGroupsCommand { get; }
        public ICommand BackToAppsCommand { get; }
        public ICommand TraySelectProxyCommand { get; }
        public ICommand TraySetBlackListModeCommand { get; }
        public ICommand TraySetWhiteListModeCommand { get; }
        public ICommand TraySetSystemProxyModeCommand { get; }
        public ICommand TraySetTunModeCommand { get; }
        public ICommand TraySetMixedModeCommand { get; }
        public ICommand TraySetFirewallModeCommand { get; }
        public ICommand TrayPresetNormalCommand { get; }
        public ICommand TrayPresetGamingCommand { get; }
        public ICommand TrayPresetStrictProxyCommand { get; }
        public ICommand TrayOpenConnectionsCommand { get; }
        public ICommand TrayToggleLocalTrafficCommand { get; }
        public ICommand SelectMonitorProcessCommand { get; }
        public ICommand EditRuleCommand { get; }
        public ICommand BrowseAppCommand { get; }
        public ICommand SetModalAllAppsCommand { get; }
        public ICommand SetModalAllHostsCommand { get; }
        public ICommand SetModalLanOnlyCommand { get; }
        public ICommand RefreshActiveProcessesCommand { get; }
        public ICommand OpenProcessPickerModalCommand { get; }
        public ICommand OpenBulkDeleteModalCommand { get; }
        public ICommand CloseDeleteModalCommand { get; }
        public ICommand DeleteAppRulesCommand { get; }
        public ICommand DeleteGroupRulesCommand { get; }
        public ICommand SelectRuleCommand { get; }


        public MainViewModel() : this(null)
        {
        }

        public MainViewModel(INetworkCoordinator? coordinator)
            : this(coordinator, null, null, skipStartupSideEffects: false)
        {
        }

        internal MainViewModel(
            INetworkCoordinator? coordinator,
            SettingsService? settingsService,
            ILifecycleSystemOperations? lifecycleOps,
            bool skipStartupSideEffects,
            IProcessCatalogService? processCatalog = null,
            AppLoggerService? appLogger = null)
        {
            _skipStartupSideEffects = skipStartupSideEffects;
            _networkCoordinator = coordinator ?? NetworkCoordinatorFactory.CreateInProcess();
            _lifecycleOps = lifecycleOps ?? new DefaultLifecycleSystemOperations(ShowWfpExitPromptOverlayAsync, ShowWfpCleanupFailurePromptOverlayAsync);
            _processCatalog = processCatalog ?? new DefaultProcessCatalogService();
            _appLogger = appLogger ?? AppLoggerService.Instance;
            SubscriptionsVm = new SubscriptionsViewModel(_networkCoordinator);
            SubscriptionsVm.NotificationRequested += msg => RequestShowNotification?.Invoke("ProxyControl", msg, 0);
            SubscriptionsVm.ProfilesRemovedAsync += ids => ReconcileRemovedOrUnpinnedProfilesInUiAsync(ids, resyncSubscriptions: true);
            RulesNextVm = new RulesNextViewModel(_networkCoordinator, RefreshProxyAndDnsFastRuleIndexes);
            App.LocalizationReloaded += OnLocalizationReloaded;
            FirewallMonitorVm = new FirewallMonitorViewModel(
                new CoordinatorFirewallMonitorRuleApplier(
                    _networkCoordinator,
                    doc => SyncFirewallRulesToConfig(doc),
                    (doc, deletedRule) => ReconcileDeletedUiPolicyRule(deletedRule),
                    CreateUiTrafficRuleFromMonitorPreset,
                    state => RunOnUiThreadIfAvailable(() =>
                    {
                        HasPendingRestart = state.HasPendingRestart;
                        SyncUiIndicatorsFromEnvelope(state);
                    })),
                EnableFirewallServiceFromUiAsync,
                RefreshWfpBlockedEventsAsync,
                evt => OpenFirewallRuleModal(
                    ruleId: null,
                    processName: !string.IsNullOrWhiteSpace(evt.ProcessPath) ? evt.ProcessPath : evt.ProcessName,
                    host: evt.PreferredRuleDestination,
                    action: evt.Transport == MonitorTransport.Wfp ? RuleAction.Direct : RuleAction.Proxy,
                    firewallOnly: evt.Transport != MonitorTransport.Proxy || evt.IsBlocked,
                    firewallAction: evt.IsBlocked ? "Allow" : "Block",
                    direction: evt.Direction),
                rule => OpenFirewallRuleModal(
                    ruleId: rule.RuleId,
                    processName: rule.Scope == "Global" ? string.Empty : rule.Scope,
                    host: rule.Pattern,
                    action: Enum.TryParse<RuleAction>(rule.Action, true, out var parsed) ? parsed : RuleAction.Proxy,
                    firewallOnly: !rule.IsProxySynced,
                    firewallAction: rule.ToModalFirewallAction(),
                    direction: Enum.TryParse<TrafficDirection>(rule.Direction, true, out var parsedDir) ? parsedDir : TrafficDirection.Both,
                    inheritToChildren: rule.InheritToChildren,
                    expirationMode: rule.ExpirationMode),
                async mode =>
                {
                    if (Enum.TryParse<FirewallMode>(mode, true, out var fwMode))
                    {
                        FirewallMode previousMode = _selectedFirewallMode;
                        SetSelectedFirewallModeWithoutApply(fwMode);
                        bool requiresCoreRestart = IsProxyRunning
                            && (fwMode is FirewallMode.Disabled or FirewallMode.BlockAll
                                || previousMode is FirewallMode.Disabled or FirewallMode.BlockAll);
                        var (applySeq, applyToken) = BeginFirewallModeApply();
                        var (ok, safeErr) = await ApplyFirewallSettingsCoreAsync(
                            targetMode: fwMode,
                            firewallOnly: !requiresCoreRestart,
                            rollbackMode: previousMode,
                            syncUiConfigBeforeApply: false,
                            notifyOnSuccess: false,
                            notifyOnError: true,
                            applySeq: applySeq,
                            cancellationToken: applyToken).ConfigureAwait(false);
                        if (!ok)
                        {
                            throw new InvalidOperationException(safeErr);
                        }
                    }
                },
                AllowFirewallEssentialsAsync,
                () => LastMissingEssentialBinaries,
                hideDuplicates => HideDuplicates = hideDuplicates,
                null,
                OpenFirewallLogsFolderAsync,
                ExportFirewallHistoryInteractiveAsync,
                ShowConfirmationAsync,
                (title, msg) => RunOnUiThreadIfAvailable(() => ShowMessage(title, msg)),
                BrowseExecutablePathDialog);
            FirewallMonitorVm.NotificationRequested += msg => RequestShowNotification?.Invoke("ProxyControl", msg, 0);
            FirewallMonitorVm.FilteredEventsReplaced += EnqueueVisibleMonitorEventSiteIcons;
            FirewallMonitorVm.CheckProxyAndDnsRequested += () =>
            {
                _ = CheckSelectedProxyAsync();
                _ = CheckDnsServersAsync();
            };

            _trafficMonitorService = new TrafficMonitorService();
            _trafficMonitorService.ConnectionCreated += OnMonitorConnectionCreated;
            _trafficMonitorService.OverallStatsUpdated += OnOverallStatsUpdated;
            _siteIconCacheService = new SiteIconCacheService();
            _proxyService = new TcpProxyService(_trafficMonitorService)
            {
                EnableSystemProxyManagement = !skipStartupSideEffects
            };
            _dnsProxyService = new DnsProxyService(_trafficMonitorService);
            _proxyService.AttachCoordinator(_networkCoordinator);
            _dnsProxyService.AttachCoordinator(_networkCoordinator);
            _networkCoordinator.PolicyChanged += OnCoordinatorPolicyChanged;
            _tunService = new TunService();
            _tunService.TrafficObserved += OnTunTrafficObserved;

            _settingsService = settingsService ?? new SettingsService();
            _updateService = new GithubUpdateService();
            _config = new AppConfig();
            ApplyPendingRestartCommand = new RelayCommand(_ => _ = ApplyPendingRestartAsync(), _ => !IsApplyingRestart);

            _uiBatchTimer = new DispatcherTimer(DispatcherPriority.Background)
            {
                Interval = TimeSpan.FromMilliseconds(DefaultUiBatchIntervalMs)
            };
            _uiBatchTimer.Tick += (_, _) => FlushPendingBatch();

            if (!skipStartupSideEffects)
            {
                _uiBatchTimer.Start();
            }

            if (!skipStartupSideEffects && Application.Current?.Dispatcher != null)
            {
                _expiredRulesTimer = new DispatcherTimer(DispatcherPriority.Background, Application.Current.Dispatcher)
                {
                    Interval = TimeSpan.FromSeconds(30)
                };
                _expiredRulesTimer.Tick += (_, _) => PruneExpiredRulesInRuntime();
                _expiredRulesTimer.Start();
            }

            // Initialize version
            CurrentVersion = ProxyControl.Contracts.AppVersionInfo.GetAssemblyVersion(typeof(MainViewModel).Assembly);

            _proxyService.OnConnectionLog += OnLogReceived;
            _dnsProxyService.OnConnectionLog += OnLogReceived;

            Proxies.CollectionChanged += OnCollectionChanged;
            RulesList.CollectionChanged += (_, _) => InvalidateRuleProjectionCaches();
            RulesList.CollectionChanged += OnCollectionChanged;

            RulesView = CollectionViewSource.GetDefaultView(RulesList);
            // Single-level grouping only (removed nested GroupName to fix lag)
            RulesView.GroupDescriptions.Add(new PropertyGroupDescription("AppKey"));
            RulesView.Filter = FilterRules;

            ActiveProcessesView = CollectionViewSource.GetDefaultView(ActiveProcesses);
            ActiveProcessesView.Filter = FilterActiveProcess;

            LogsView = CollectionViewSource.GetDefaultView(Logs);
            LogsView.Filter = FilterConnectionLog;
            MonitoredProcessesView = CollectionViewSource.GetDefaultView(MonitoredProcesses);
            MonitoredProcessesView.Filter = FilterMonitoredProcess;
            MonitorConnectionsView = CollectionViewSource.GetDefaultView(_emptyMonitorConnections);
            MonitorConnectionsView.Filter = FilterMonitorConnection;

            NavigateCommand = new RelayCommand(view =>
            {
                if (view is string v) _ = NavigateToViewAsync(v);
            });



            OpenAddProxyModalCommand = new RelayCommand(_ => OpenProxyModal(null));
            OpenEditProxyModalCommand = new RelayCommand(p => OpenProxyModal(p as ProxyItem));
            SaveProxyModalCommand = new RelayCommand(_ => _ = SaveProxyFromModalAsync(), _ => !IsSavingProxyModal);
            TogglePinServerCommand = new RelayCommand(p =>
            {
                if (p is ProxyItem server && !string.IsNullOrEmpty(server.Id))
                {
                    _ = TogglePinServerAsync(server);
                }
            });
            CloseProxyModalCommand = new RelayCommand(_ => IsProxyModalVisible = false);

            PasteProxyCommand = new RelayCommand(_ => _ = PasteProxyAsync());
            RemoveProxyCommand = new RelayCommand(_ => RemoveProxy());
            SaveChangesCommand = new RelayCommand(_ => _ = RunBackgroundSafeAsync(SaveDohSettingsNowAsync, "DNS", "MainVm_ConfigApplyFailedFormat", "Failed to apply configuration: {0}"));
            CheckDnsCommand = new RelayCommand(_ => _ = RunBackgroundSafeAsync(CheckDnsServersAsync, "DNS", "MainVm_ConfigApplyFailedFormat", "Failed to apply configuration: {0}"));
            CheckProxyCommand = new RelayCommand(_ => _ = CheckSelectedProxyAsync());
            CheckAllProxiesCommand = new RelayCommand(_ => _ = RunBackgroundSafeAsync(() => CheckAllProxies(), "ProxyCheck"));
            SetProxyCheckPresetCommand = new RelayCommand(url => { if (url != null) ProxyCheckUrl = url.ToString()!; });
            SetProxySpeedPresetCommand = new RelayCommand(url => { if (url != null) ProxySpeedTestUrl = url.ToString()!; });

            // Rules ContextMenu Commands
            DuplicateRuleCommand = new RelayCommand(r => DuplicateRule(r as TrafficRule ?? SelectedRule));
            ToggleRuleEnabledCommand = new RelayCommand(r => ToggleRuleEnabled(r as TrafficRule ?? SelectedRule));
            SetRuleActionCommand = new RelayCommand(p => SetRuleAction(p));
            CopyRuleHostsCommand = new RelayCommand(r => CopyRuleHosts(r as TrafficRule ?? SelectedRule));
            CopyRuleAppsCommand = new RelayCommand(r => CopyRuleApps(r as TrafficRule ?? SelectedRule));

            // Proxies ContextMenu Commands
            SelectProxyCommand = new RelayCommand(p =>
            {
                if (p is ProxyItem proxy)
                {
                    SelectedProxy = proxy;
                    if (CanSelectAsDefaultProxy(proxy) && proxy.IsEnabled)
                    {
                        SelectedBlackListMainProxy = proxy;
                    }
                    else if (!proxy.IsSubscription && !string.IsNullOrEmpty(proxy.SubscriptionId) && !proxy.IsPinned)
                    {
                        string msg = GetLocalizedString(
                            "MainVm_PinSubscriptionServerHint",
                            "This subscription server is not pinned. Click the pin icon to use it as the default proxy.");
                        _appLogger.Info("Proxy", $"Unpinned subscription server selected: {proxy.Name} ({proxy.Id}). {msg}");
                        RequestShowNotification?.Invoke("ProxyControl", msg, 3500);
                    }
                }
            });
            CheckSpecificProxyCommand = new RelayCommand(p => _ = CheckSpecificProxy(p as ProxyItem ?? SelectedProxy));
            SetAsMainProxyCommand = new RelayCommand(p => SetAsMainProxy(p as ProxyItem ?? SelectedProxy));
            SetAsTunProxyCommand = new RelayCommand(p => SetAsTunProxy(p as ProxyItem ?? SelectedProxy));
            CopyProxyEndpointCommand = new RelayCommand(p => CopyProxyEndpoint(p as ProxyItem ?? SelectedProxy));
            CopyProxyIpCommand = new RelayCommand(p => CopyProxyIp(p as ProxyItem ?? SelectedProxy));
            CopyProxyFullCommand = new RelayCommand(p => CopyProxyFull(p as ProxyItem ?? SelectedProxy));
            ToggleProxyEnabledCommand = new RelayCommand(p => ToggleProxyEnabled(p as ProxyItem ?? SelectedProxy));
            RemoveSpecificProxyCommand = new RelayCommand(p => RemoveSpecificProxy(p as ProxyItem ?? SelectedProxy));
            ToggleProxyPanelCommand = new RelayCommand(_ => IsProxyPanelExpanded = !IsProxyPanelExpanded);
            SaveProfileCommand = new RelayCommand(_ => SaveProfile());
            LoadProfileCommand = new RelayCommand(_ => LoadProfile());
            DeleteProfileCommand = new RelayCommand(_ => DeleteProfile());
            CreateEmptyProfileCommand = new RelayCommand(_ => CreateEmptyProfile());
            AddRuleCommand = new RelayCommand(_ => AddRule());
            RemoveRuleCommand = new RelayCommand(rule => RemoveRule(rule as TrafficRule));

            OpenBulkDeleteModalCommand = new RelayCommand(_ =>
            {
                OnPropertyChanged(nameof(IsDeleteAppEnabled));
                OnPropertyChanged(nameof(IsDeleteGroupEnabled));
                OnPropertyChanged(nameof(SelectedAppName));
                OnPropertyChanged(nameof(SelectedGroupName));
                IsDeleteModalVisible = true;
            });
            CloseDeleteModalCommand = new RelayCommand(_ => IsDeleteModalVisible = false);
            DeleteAppRulesCommand = new RelayCommand(_ => DeleteRules(true));

            SavePresetCommand = new RelayCommand(_ => SavePreset());
            LoadPresetCommand = new RelayCommand(_ => LoadPreset());
            DeletePresetCommand = new RelayCommand(p => DeletePreset(p as RulePreset));
            CreateEmptyPresetCommand = new RelayCommand(_ => CreateEmptyPreset());

            OpenRuleModalCommand = new RelayCommand(rule => OpenRuleModal(rule as TrafficRule));
            SaveModalRuleCommand = new RelayCommand(_ => SaveRuleFromModal(), _ => !IsRuleModalBusy);
            CloseModalCommand = new RelayCommand(_ => IsModalVisible = false, _ => !IsRuleModalBusy);

            EditRuleCommand = new RelayCommand(rule => OpenRuleModal(rule as TrafficRule));
            SelectRuleCommand = new RelayCommand(rule => { SelectedRule = rule as TrafficRule; });
            DeleteGroupRulesCommand = new RelayCommand(_ => DeleteRules(false));

            SelectGroupCommand = new RelayCommand(groupName =>
            {
                try
                {
                    SelectedAppName = null; // Reset app selection when group changes
                    SelectedGroupName = groupName as string;
                }
                catch (Exception ex) { AppLoggerService.Instance.Error("Groups", $"SelectGroupCommand error: {ex.Message}"); }
            });
            SelectAppCommand = new RelayCommand(appName =>
            {
                try { SelectedAppName = appName as string; }
                catch (Exception ex) { AppLoggerService.Instance.Error("Groups", $"SelectAppCommand error: {ex.Message}"); }
            });
            BackToGroupsCommand = new RelayCommand(_ =>
            {
                SelectedAppName = null;
                SelectedGroupName = null;
            });
            BackToAppsCommand = new RelayCommand(_ => SelectedAppName = null);
            ToggleGroupRulesCommand = new RelayCommand(ToggleGroupRules);
            ToggleAppRulesCommand = new RelayCommand(ToggleAppRules);

            ShowWindowCommand = new RelayCommand(_ =>
            {
                var win = Application.Current.MainWindow;
                if (win != null)
                {
                    win.Show();
                    if (win.WindowState == WindowState.Minimized)
                        win.WindowState = WindowState.Normal;
                    win.Activate();
                }
            });

            ExitAppCommand = new RelayCommand(_ => _ = ExitApplicationAsync());

            ToggleProxyCommand = new RelayCommand(_ => ToggleService());
            ImportConfigCommand = new RelayCommand(_ => ImportConfig());
            ExportConfigCommand = new RelayCommand(_ => ExportConfig());

            CheckUpdateCommand = new RelayCommand(_ => _ = RunBackgroundSafeAsync(() => PerformUpdateCheck(silent: false), "Updater"));
            ClearLogsCommand = new RelayCommand(_ =>
            {
                while (_pendingConnectionLogs.TryDequeue(out ConnectionLog? _))
                {
                    Interlocked.Decrement(ref _pendingConnectionLogCount);
                }
                _pausedLogsBuffer.Clear();
                Interlocked.Exchange(ref _pendingWfpLogsSnapshot, null);
                _pendingPausedWfpLogs = null;
                _lastWfpSnapshotFingerprint = string.Empty;
                _logsBuffer.Clear();
                _latestWfpLogsSnapshot = Array.Empty<ConnectionLog>();
                _logsDataVersion++;
                _lastRebuiltLogsVersion = _logsDataVersion;
                _hasRebuiltLogsDisplay = false;
                Logs.Clear();
            });
            HideProcessFromFeedCommand = new RelayCommand(obj => HideProcessFromFeed(obj));
            UnhideProcessFromFeedCommand = new RelayCommand(obj => UnhideProcessFromFeed(obj as string));
            ClearHiddenProcessesFromFeedCommand = new RelayCommand(_ => ClearHiddenProcessesFromFeed());
            ClearLogFiltersCommand = new RelayCommand(_ => ClearLogFilters());
            RefreshWfpBlockedEventsCommand = new RelayCommand(_ => _ = RefreshWfpBlockedEventsAsync());
            QuickAllowDirectFromLogCommand = new RelayCommand(obj => _ = QuickCreateRuleFromLogAsync(obj as ConnectionLog, viaProxy: false));
            QuickAllowProxyFromLogCommand = new RelayCommand(obj => _ = QuickCreateRuleFromLogAsync(obj as ConnectionLog, viaProxy: true));
            NormalizeProxyRulePathsCommand = new RelayCommand(_ => NormalizeOldProxyRulePaths());
            RegisterFirewallServiceCommand = new RelayCommand(_ => _ = ManageFirewallServiceAsync(register: true));
            UnregisterFirewallServiceCommand = new RelayCommand(_ => _ = ManageFirewallServiceAsync(register: false));
            ApplySystemExceptionsCommand = new RelayCommand(_ => _ = ApplyFirewallSettingsAsync(firewallOnly: true));
            RefreshHostsStatusCommand = new RelayCommand(_ => _ = RefreshHostsStatusAsync());
            ApproveHostsBaselineCommand = new RelayCommand(_ => _ = ApproveHostsBaselineAsync());
            RestoreHostsBaselineCommand = new RelayCommand(_ => _ = RestoreHostsBaselineAsync());
            TemporaryUnlockHostsCommand = new RelayCommand(_ => _ = TemporaryUnlockHostsAsync());
            RelockHostsCommand = new RelayCommand(_ => _ = RelockHostsAsync());
            FullFirewallCleanupCommand = new RelayCommand(_ => _ = FullFirewallCleanupAsync());
            ClearMonitorFiltersCommand = new RelayCommand(_ => ClearMonitorFilters());

            OpenRuleModalCommand = new RelayCommand(obj => OpenRuleModal(obj));
            CloseModalCommand = new RelayCommand(_ => IsModalVisible = false, _ => !IsRuleModalBusy);
            SaveModalRuleCommand = new RelayCommand(_ => SaveRuleFromModal(), _ => !IsRuleModalBusy);
            BrowseExeCommand = new RelayCommand(_ => BrowseExeFile());
            BrowseShortcutCommand = new RelayCommand(_ => BrowseShortcutFile());

            ApplyFilterCommand = new RelayCommand(_ => _ = ApplyMonitorPeriodAsync());
            TraySelectProxyCommand = new RelayCommand(p => SelectedBlackListMainProxy = (ProxyItem)p);
            TraySetBlackListModeCommand = new RelayCommand(_ => DeferTrayAction(() => IsBlackListMode = true));
            TraySetWhiteListModeCommand = new RelayCommand(_ => DeferTrayAction(() => IsBlackListMode = false));
            TraySetSystemProxyModeCommand = new RelayCommand(_ => DeferTrayAction(() => RoutingMode = ProxyRoutingMode.SystemProxy));
            TraySetTunModeCommand = new RelayCommand(_ => DeferTrayAction(() => RoutingMode = ProxyRoutingMode.Tun));
            TraySetMixedModeCommand = new RelayCommand(_ => DeferTrayAction(() => RoutingMode = ProxyRoutingMode.Mixed));
            TraySetFirewallModeCommand = new RelayCommand(p =>
            {
                if (p is FirewallMode mode)
                {
                    DeferTrayAction(() => SelectedFirewallMode = mode);
                }
                else if (p is string s && Enum.TryParse<FirewallMode>(s, true, out FirewallMode parsed))
                {
                    DeferTrayAction(() => SelectedFirewallMode = parsed);
                }
            });
            TrayPresetNormalCommand = new RelayCommand(_ => DeferTrayAction(() =>
            {
                SelectedFirewallMode = FirewallMode.Normal;
                RoutingMode = ProxyRoutingMode.Mixed;
                if (!IsProxyRunning)
                {
                    ToggleService();
                }
                string msg = GetLocalizedString("TrayPreset_NormalApplied", "Preset applied: Normal (Mixed + FireWall Normal).");
                _appLogger.Info("TrayPreset", msg);
                RequestShowNotification?.Invoke("ProxyControl", msg, 3000);
            }));
            TrayPresetGamingCommand = new RelayCommand(_ => DeferTrayAction(() =>
            {
                SelectedFirewallMode = FirewallMode.AllowOutgoing;
                if (IsProxyRunning)
                {
                    ToggleService();
                }
                string msg = GetLocalizedString("TrayPreset_GamingApplied", "Preset applied: Gaming (direct traffic, FireWall AllowOutgoing).");
                _appLogger.Info("TrayPreset", msg);
                RequestShowNotification?.Invoke("ProxyControl", msg, 3000);
            }));
            TrayPresetStrictProxyCommand = new RelayCommand(_ => DeferTrayAction(() =>
            {
                SelectedFirewallMode = FirewallMode.Normal;
                IsBlackListMode = true;
                RoutingMode = ProxyRoutingMode.SystemProxy;
                if (!IsProxyRunning)
                {
                    ToggleService();
                }
                string msg = GetLocalizedString("TrayPreset_StrictProxyApplied", "Preset applied: Strict Proxy (ProxyOnly + FireWall Normal + BlackList).");
                _appLogger.Info("TrayPreset", msg);
                RequestShowNotification?.Invoke("ProxyControl", msg, 3000);
            }));
            TrayOpenConnectionsCommand = new RelayCommand(_ =>
            {
                var window = System.Windows.Application.Current?.MainWindow;
                if (window != null)
                {
                    if (!window.IsVisible) window.Show();
                    if (window.WindowState == System.Windows.WindowState.Minimized)
                        window.WindowState = System.Windows.WindowState.Normal;
                    window.Activate();
                }
                _ = NavigateToViewAsync("FirewallMonitor");
            });
            TrayToggleLocalTrafficCommand = new RelayCommand(_ => DeferTrayAction(() => AllowLocalTraffic = !AllowLocalTraffic));
            SelectMonitorProcessCommand = new RelayCommand(p => SelectedMonitorProcess = p as ProcessTrafficData);
            EditRuleCommand = new RelayCommand(r => OpenRuleModal(r));
            BrowseAppCommand = new RelayCommand(_ => BrowseAppFile());
            SetModalAllAppsCommand = new RelayCommand(_ => ModalProcessName = "*");
            SetModalAllHostsCommand = new RelayCommand(_ => ModalHost = "*");
            SetModalLanOnlyCommand = new RelayCommand(_ =>
            {
                ModalFirewallAction = "LanOnly";
                ModalSaveAsFirewallOnly = true;
            });
            RefreshActiveProcessesCommand = new RelayCommand(_ => _ = RefreshActiveProcessesAsync());
            OpenProcessPickerModalCommand = new RelayCommand(_ => OpenProcessPickerModal());

            // --- NEW MANAGEMENT COMMANDS ---
            EditGroupCommand = new RelayCommand(grp => OpenBatchEditModal("Group", grp as string ?? (grp as RuleGroupInfo)?.GroupName ?? ""));
            RemoveGroupCommand = new RelayCommand(grp => RequestConfirmDelete("Group", grp as string ?? (grp as RuleGroupInfo)?.GroupName ?? ""));
            EditAppCommand = new RelayCommand(app => OpenBatchEditModal("App", app as string ?? (app as AppRuleInfo)?.AppName ?? ""));
            RemoveAppCommand = new RelayCommand(app => RequestConfirmDelete("App", app as string ?? (app as AppRuleInfo)?.AppName ?? ""));
            AddRuleToGroupCommand = new RelayCommand(grp => OpenRuleModal(grp));
            AddRuleToAppCommand = new RelayCommand(app => OpenRuleModal(app));
            CopyTextCommand = new RelayCommand(obj =>
            {
                string? text = obj as string;
                if (obj is RuleGroupInfo rgi) text = rgi.GroupName;
                else if (obj is AppRuleInfo ari) text = ari.AppName;
                else if (obj is TrafficRule tr) text = tr.TargetApps?.FirstOrDefault() ?? tr.TargetHosts?.FirstOrDefault() ?? tr.GroupName;
                if (!string.IsNullOrEmpty(text))
                {
                    TryCopyToClipboard(text, "selection");
                }
            });
            SelectRuleCommand = new RelayCommand(r => SelectedRule = r as TrafficRule);

            SavePresetCommand = new RelayCommand(_ => SavePreset());
            LoadPresetCommand = new RelayCommand(_ => LoadPreset());
            DeletePresetCommand = new RelayCommand(p => DeletePreset(p as RulePreset));
            CreateEmptyPresetCommand = new RelayCommand(_ => CreateEmptyPreset());

            OpenUpdateModalCommand = new RelayCommand(_ => _ = RunBackgroundSafeAsync(OpenUpdateModalAsync, "Updater"));


            CloseConfirmModalCommand = new RelayCommand(_ =>
            {
                IsConfirmModalVisible = false;
                _pendingConfirmAction = null;
                var pendingTcs = _pendingConfirmTcs;
                _pendingConfirmTcs = null;
                pendingTcs?.TrySetResult(false);
            });
            ConfirmActionCommand = new RelayCommand(_ =>
            {
                IsConfirmModalVisible = false;
                var action = _pendingConfirmAction;
                _pendingConfirmAction = null;
                action?.Invoke();
            });

            ConfirmUpdateCommand = new RelayCommand(_ => _ = RunBackgroundSafeAsync(ConfirmUpdateAsync, "Updater"));
            DismissUpdateFoundModalCommand = new RelayCommand(_ => IsUpdateFoundModalVisible = false);

            OpenWhatsNewModalCommand = new RelayCommand(v => OpenWhatsNewModal(v as string ?? CurrentVersion));
            CloseWhatsNewModalCommand = new RelayCommand(_ => IsWhatsNewModalVisible = false);

            ExitKeepWfpCommand = new RelayCommand(_ => CompleteExitWfpPrompt(ExitWfpChoice.KeepWfpAndExit));
            ExitDisableWfpCommand = new RelayCommand(_ => CompleteExitWfpPrompt(ExitWfpChoice.DisableWfpAndExit));
            ExitForceOnFailureCommand = new RelayCommand(_ => CompleteExitCleanupFailurePrompt(true));
            RestartProxyCommand = new RelayCommand(_ => _ = RunBackgroundSafeAsync(RestartProxyAsync, "Proxy"), _ => !IsApplyingRestart);
            RestartFirewallCommand = new RelayCommand(_ => _ = RunBackgroundSafeAsync(RestartFirewallAsync, "Firewall"), _ => !IsApplyingRestart);
            ExitPromptCancelCommand = new RelayCommand(_ =>
            {
                if (IsExitWfpCleanupWarningMode)
                {
                    CompleteExitCleanupFailurePrompt(false);
                }
                else
                {
                    CompleteExitWfpPrompt(ExitWfpChoice.CancelExit);
                }
            });

            // --- SAFELY INITIALIZE ---
            try
            {
                LoadSettings(skipFirstRunPopup: skipStartupSideEffects);
            }
            catch (Exception ex)
            {
                _config = new AppConfig();
                ReportSanitizedError("Startup", "MainVm_ConfigApplyFailedFormat", "Failed to apply configuration: {0}", ex);
            }

            FirewallServiceStatusText = !_lifecycleOps.IsAdministrator
                ? GetLocalizedString("Fw_AdminRequiredStatus", FirewallServiceInstaller.AdminRequiredStatus)
                : GetLocalizedString("Fw_ServiceNotCheckedStatus", "Not checked");

            if (skipStartupSideEffects)
            {
                return;
            }

            // Query Task Scheduler off the UI thread to avoid blocking window creation for up to 5s.
            _ = Task.Run(() =>
            {
                try
                {
                    bool isAutoStart = _settingsService.IsAutoStartEnabled();
                    RunOnUiThreadIfAvailable(() =>
                    {
                        if (_isAutoStart == isAutoStart) return;
                        _isAutoStart = isAutoStart;
                        OnPropertyChanged(nameof(IsAutoStart));
                    });
                }
                catch (Exception ex)
                {
                    AppLoggerService.Instance.Debug("Startup", SecretSanitizer.Sanitize($"Auto-start check failed: {ex.Message}"));
                }
            });

            var startupProxies = Proxies.ToList();
            foreach (var proxy in startupProxies)
            {
                proxy.Status = "Checking...";
                proxy.IsSpeedChecking = true;
            }

            var startupRules = RulesList.ToList();
            var dispatcher = Application.Current?.Dispatcher;
            if (dispatcher != null)
            {
                dispatcher.BeginInvoke(DispatcherPriority.Loaded, new Action(() =>
                    _ = Task.Run(() => RunStartupPipelineAsync(startupProxies, startupRules, _startupCts.Token), _startupCts.Token)));
            }
            else
            {
                _ = Task.Run(() => RunStartupPipelineAsync(startupProxies, startupRules, _startupCts.Token), _startupCts.Token);
            }
        }

        private bool _deferInitialFirewallRulesLoad;
        private bool _startupFirewallRestoredByInit;
        private bool _firewallServiceEnsuredOnStartup;

        internal async Task RunStartupPipelineAsync(
            List<ProxyItem> startupProxies,
            List<TrafficRule> startupRules,
            CancellationToken token)
        {
            try
            {
                // Populate subscriptions & pinned servers immediately from in-memory coordinator state
                // before pre-clean, firewall IPC, or proxy startup run.
                await LoadSubscriptionsOnStartupAsync();
                if (token.IsCancellationRequested) return;

                await App.StartupPreCleanTask;
                if (token.IsCancellationRequested) return;

                // Ensure firewall service is running before InitializeCoordinatorAsync so its
                // startup-restore ApplyPlan succeeds on the first pass instead of running twice.
                await EnsureFirewallServiceRunningAsync();
                _firewallServiceEnsuredOnStartup = true;
                if (token.IsCancellationRequested) return;

                // Initialize coordinator policy & WFP BEFORE starting local proxy/DNS
                // so traffic cannot leak through an unprotected startup window.
                _deferInitialFirewallRulesLoad = true;
                _startupFirewallRestoredByInit = false;
                try
                {
                    await InitializeCoordinatorAsync();
                }
                finally
                {
                    _deferInitialFirewallRulesLoad = false;
                }
                if (token.IsCancellationRequested) return;

                if (IsProxyRunning)
                {
                    try
                    {
                        await Task.Run(() => _proxyService.Start(), token);
                        UpdateDnsServiceState();
                    }
                    catch (OperationCanceledException ex)
                    {
                        AppLoggerService.Instance.Debug("Startup", SecretSanitizer.Sanitize($"Proxy startup cancelled: {ex.Message}"));
                        return;
                    }
                    catch (Exception ex)
                    {
                        IsProxyRunning = false;
                        ReportSanitizedError("Startup", "MainVm_ProxyServiceStartFailedFormat", "Failed to start proxy service: {0}", ex);
                    }
                }

                StartEnforcementLoop();
                _ = Task.Run(() => ProcessConnectionIconQueueAsync(_connectionIconCts.Token), token);
                QueueRuleIconsLoadAsync(startupRules);

                await RunOnUiThreadAsync(() =>
                {
                    OnPropertyChanged(nameof(CanEnableTunMode));
                    if (UsesTun(RoutingMode) && !CanEnableTunMode)
                    {
                        RoutingMode = ProxyRoutingMode.SystemProxy;
                    }
                });

                if (IsProxyRunning && IsTunMode && !_tunService.IsRunning)
                {
                    _ = ToggleTunModeAsync();
                }

                await SyncStartupFirewallAndRulesAsync();
                if (token.IsCancellationRequested) return;

                StartHostsStatusPolling();
                StartFirewallMonitorPolling();

                _ = Task.Run(async () =>
                {
                    try
                    {
                        await Task.Delay(250, token).ConfigureAwait(false);
                        var proxiesToCheck = GetCheckableProxies().ToList();
                        await CheckAllProxies(proxiesToCheck).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException ex)
                    {
                        AppLoggerService.Instance.Debug("ProxyCheck", SecretSanitizer.Sanitize($"Startup proxy check cancelled: {ex.Message}"));
                    }
                    catch (Exception ex)
                    {
                        AppLoggerService.Instance.Error("ProxyCheck", $"Startup proxy check failed: {ex.Message}");
                    }
                }, token);

                _ = Task.Run(async () =>
                {
                    try
                    {
                        await Task.Delay(2000, token).ConfigureAwait(false);
                        if (CheckUpdateOnStartup)
                        {
                            await PerformUpdateCheck(silent: true).ConfigureAwait(false);
                        }
                    }
                    catch (OperationCanceledException ex)
                    {
                        AppLoggerService.Instance.Debug("Updater", SecretSanitizer.Sanitize($"Startup update check cancelled: {ex.Message}"));
                    }
                    catch (Exception ex)
                    {
                        AppLoggerService.Instance.Warning("Updater", SecretSanitizer.Sanitize($"Startup update check failed: {ex.Message}"));
                    }
                }, token);
            }
            catch (OperationCanceledException ex)
            {
                AppLoggerService.Instance.Debug("Startup", SecretSanitizer.Sanitize($"Startup pipeline cancelled: {ex.Message}"));
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Warning("Startup", SecretSanitizer.Sanitize($"Startup pipeline warning: {ex.Message}"));
            }
        }

        // ... Остальные методы без изменений (или скопируйте из предыдущего ответа, если нужно полное тело) ...
        // Для краткости я привел только измененный конструктор и свойства, 
        // так как проблема была именно в инициализации.
        // Но чтобы следовать вашей инструкции "полный код", я продублирую остальные методы ниже.

        private async Task ApplyMonitorPeriodAsync()
        {
            _monitorPeriodCts?.Cancel();
            _monitorPeriodCts?.Dispose();
            var requestCts = new CancellationTokenSource();
            _monitorPeriodCts = requestCts;
            var token = requestCts.Token;

            SelectedMonitorProcess = null;
            IsMonitorPeriodLoading = true;
            MonitorPeriodStatus = SelectedPeriodMode == TrafficPeriodMode.LiveSession
                ? "Switching to live traffic..."
                : "Loading connection history...";

            try
            {
                if (SelectedPeriodMode == TrafficPeriodMode.LiveSession)
                {
                    _trafficMonitorService.SwitchToLiveMode();
                    MonitorPeriodStatus = "Live traffic";
                    return;
                }

                DateTime start = DateTime.Today;
                DateTime end = DateTime.Today;
                TimeSpan? timeStart = null;
                TimeSpan? timeEnd = null;

                if (SelectedPeriodMode == TrafficPeriodMode.Yesterday)
                {
                    start = DateTime.Today.AddDays(-1);
                    end = start;
                }
                else if (SelectedPeriodMode == TrafficPeriodMode.CustomRange)
                {
                    start = FilterDateStart.Date;
                    end = FilterDateEnd.Date;
                    if (end < start) (start, end) = (end, start);
                    if (TimeSpan.TryParse(FilterTimeStart, out var ts)) timeStart = ts;
                    if (TimeSpan.TryParse(FilterTimeEnd, out var te)) timeEnd = te;
                }

                await _trafficMonitorService.LoadHistoryAsync(start, end, timeStart, timeEnd, token);
                token.ThrowIfCancellationRequested();
                foreach (var connection in _trafficMonitorService.DisplayedProcessList.SelectMany(p => p.Connections))
                {
                    if (!FeedProcessFilterHelper.MatchesHiddenProcess(_hiddenProcessSet, connection.ProcessName, connection.ProcessPath))
                    {
                        QueueConnectionSiteIcon(connection);
                    }
                }
                MonitorPeriodStatus = SelectedPeriodMode switch
                {
                    TrafficPeriodMode.Today => GetLocalizedString("MainVm_MonitorTodayHistory", "Today's history"),
                    TrafficPeriodMode.Yesterday => GetLocalizedString("MainVm_MonitorYesterdayHistory", "Yesterday's history"),
                    TrafficPeriodMode.CustomRange => $"{start:dd.MM.yyyy} – {end:dd.MM.yyyy}",
                    _ => GetLocalizedString("MainVm_MonitorConnectionHistory", "Connection history")
                };
            }
            catch (OperationCanceledException)
            {
                // A newer period selection superseded this request.
            }
            catch (Exception ex)
            {
                MonitorPeriodStatus = GetLocalizedString("MainVm_MonitorHistoryFailed", "History loading failed");
                AppLoggerService.Instance.Error("Monitor", $"Period filter failed: {ex.Message}");
            }
            finally
            {
                if (ReferenceEquals(_monitorPeriodCts, requestCts))
                {
                    IsMonitorPeriodLoading = false;
                    _monitorPeriodCts = null;
                    requestCts.Dispose();
                }
            }
        }

        public event Action<string, string, long> RequestShowNotification; // Tag, Url, Size

        private async Task OpenUpdateModalAsync()
        {
            RunOnUiThread(() =>
            {
                var win = Application.Current?.MainWindow;
                if (win != null)
                {
                    win.Show();
                    if (win.WindowState == WindowState.Minimized) win.WindowState = WindowState.Normal;
                    win.Topmost = true;
                    win.Activate();
                    win.Topmost = false;
                }
            });

            if (!string.IsNullOrEmpty(PendingUpdateUrl))
            {
                await ExecuteUpdate(PendingUpdateUrl, PendingUpdateSize);
            }
        }

        private async Task ConfirmUpdateAsync()
        {
            IsUpdateFoundModalVisible = false;
            if (PendingUpdateInfo != null && !string.IsNullOrEmpty(PendingUpdateInfo.DownloadUrl))
            {
                await ExecuteUpdate(PendingUpdateInfo.DownloadUrl, PendingUpdateInfo.FileSize, PendingUpdateInfo.Sha256);
            }
            else if (!string.IsNullOrEmpty(PendingUpdateUrl))
            {
                await ExecuteUpdate(PendingUpdateUrl, PendingUpdateSize, null);
            }
        }

        private async Task PerformUpdateCheck(bool silent)
        {
            _updateService.OnMessage -= ShowMessage;
            _updateService.OnUpdateAvailable -= HandleUpdateAvailable;
            _updateService.OnUpdateAvailableWithInfo -= HandleUpdateAvailableWithInfo;

            _updateService.OnMessage += ShowMessage;
            _updateService.OnUpdateAvailable += HandleUpdateAvailable;
            _updateService.OnUpdateAvailableWithInfo += HandleUpdateAvailableWithInfo;

            await _updateService.CheckAndInstallUpdate(null, null, silent);
        }

        private void HandleUpdateAvailable(string tagName, string url, long size)
        {
            HandleUpdateAvailableWithInfo(new UpdateReleaseInfo
            {
                TagName = tagName,
                Title = $"Proxy Control {tagName}",
                Changelog = "Рекомендуемое обновление для улучшения стабильности и работы функций.",
                DownloadUrl = url,
                FileSize = size
            });
        }

        private void HandleUpdateAvailableWithInfo(UpdateReleaseInfo info)
        {
            var dispatcher = Application.Current?.Dispatcher;
            if (dispatcher != null && !dispatcher.CheckAccess())
            {
                dispatcher.BeginInvoke(new Action(() => HandleUpdateAvailableWithInfo(info)));
                return;
            }

            PendingUpdateInfo = info;
            PendingUpdateUrl = info.DownloadUrl;
            PendingUpdateSize = info.FileSize;

            UpdateChangelogEntries.Clear();
            if (!string.IsNullOrWhiteSpace(info.Changelog))
            {
                var parsed = ChangelogService.ParseMarkdownChangelog(info.Changelog);
                if (parsed.Count > 0)
                {
                    foreach (var entry in parsed) UpdateChangelogEntries.Add(entry);
                }
                else
                {
                    UpdateChangelogEntries.Add(new ChangelogEntry
                    {
                        Icon = "🚀",
                        Title = info.Title,
                        Description = info.Changelog,
                        Tag = "New",
                        TagColor = "#10B981"
                    });
                }
            }
            else
            {
                UpdateChangelogEntries.Add(new ChangelogEntry
                {
                    Icon = "✨",
                    Title = info.Title,
                    Description = "Рекомендуемое обновление для улучшения стабильности и работы функций.",
                    Tag = "Update",
                    TagColor = "#3B82F6"
                });
            }

            try { System.Media.SystemSounds.Exclamation.Play(); }
            catch (Exception ex) { AppLoggerService.Instance.Debug("UI", SecretSanitizer.Sanitize($"Notification sound skipped: {ex.Message}")); }

            bool isVisible = false;
            Application.Current.Dispatcher.Invoke(() =>
            {
                var win = Application.Current.MainWindow;
                if (win != null)
                {
                    isVisible = win.Visibility == Visibility.Visible && win.WindowState != WindowState.Minimized;
                }
            });

            bool useToast = IsAutoStart && !isVisible;
            if (useToast)
            {
                RequestShowNotification?.Invoke(info.TagName, info.DownloadUrl, info.FileSize);
            }
            else
            {
                Application.Current.Dispatcher.Invoke(() =>
                {
                    var win = Application.Current.MainWindow;
                    if (win != null)
                    {
                        win.Show();
                        if (win.WindowState == WindowState.Minimized) win.WindowState = WindowState.Normal;
                        win.Activate();
                    }
                    IsUpdateFoundModalVisible = true;
                });
            }
        }

        public void OpenWhatsNewModal(string version)
        {
            WhatsNewVersion = string.IsNullOrWhiteSpace(version) ? CurrentVersion : version;
            WhatsNewCategories.Clear();
            var list = ChangelogService.GetReleaseNotes(WhatsNewVersion);
            foreach (var cat in list)
            {
                WhatsNewCategories.Add(cat);
            }
            IsWhatsNewModalVisible = true;
        }

        // Public method to be called from Toast or Modal
        public async Task ExecuteUpdate(string url, long size, string? expectedSha256 = null)
        {
            // Ensure window is shown if started from Toast
            Application.Current.Dispatcher.Invoke(() =>
            {
                var win = Application.Current.MainWindow;
                if (win != null)
                {
                    win.Show();
                    if (win.WindowState == WindowState.Minimized) win.WindowState = WindowState.Normal;
                    win.Activate();
                }
                IsUpdateModalVisible = true;
            });

            await _updateService.PerformUpdate(
                   url,
                   size,
                   (status, details, percent) =>
                   {
                       IsUpdateModalVisible = true;
                       UpdateStatusText = status;
                       UpdateDetailText = details;
                       UpdateProgress = percent;
                   },
                   () =>
                   {
                       UpdateStatusText = GetLocalizedString("MainVm_UpdateComplete", "Update complete!");
                       UpdateDetailText = GetLocalizedString("MainVm_UpdateRestarting", "Restarting...");
                       UpdateProgress = 100;
                   },
                   expectedSha256: expectedSha256);
        }

        internal async Task LoadSubscriptionsOnStartupAsync()
        {
            int[] delaysMs = { 1000, 2000, 3000, 5000 };
            for (int attempt = 0; attempt <= delaysMs.Length; attempt++)
            {
                try
                {
                    PolicyStateEnvelopeDto state = await _networkCoordinator.GetPolicyStateAsync().ConfigureAwait(false);
                    await RunOnUiThreadAsync(() =>
                    {
                        SubscriptionsVm.ApplyState(state);
                        SyncSubscriptionsToProxies();
                        OnPropertyChanged(nameof(AvailableRuleProxies));
                        OnPropertyChanged(nameof(CanEnableTunMode));
                    }).ConfigureAwait(false);
                    return;
                }
                catch (Exception ex)
                {
                    AppLoggerService.Instance.Debug("Subscriptions", SecretSanitizer.Sanitize($"Startup subscription reload deferred (attempt {attempt + 1}): {ex.Message}", GetKnownSubscriptionUrls()));
                    if (attempt < delaysMs.Length)
                    {
                        try { await Task.Delay(delaysMs[attempt], _connectionIconCts.Token).ConfigureAwait(false); }
                        catch (OperationCanceledException) { return; }
                    }
                }
            }
        }

        internal async Task TogglePinServerAsync(ProxyItem server)
        {
            if (string.IsNullOrEmpty(server.Id)) return;
            if (SubscriptionsVm?.IsBusy == true) return;
            bool isUnpinning = server.IsPinned;
            server.IsPinned = !server.IsPinned;
            var parentSub = Proxies.FirstOrDefault(p => p.IsSubscription && string.Equals(p.SubscriptionId, server.SubscriptionId, StringComparison.OrdinalIgnoreCase));
            parentSub?.RefreshVisibleSubscriptionServers();
            OnPropertyChanged(nameof(AvailableRuleProxies));

            if (SubscriptionsVm != null)
            {
                await SubscriptionsVm.TogglePinServerAsync(server.Id);
            }

            if (isUnpinning)
            {
                await ReconcileRemovedOrUnpinnedProfilesInUiAsync(new[] { server.Id }, resyncSubscriptions: false);
            }
        }

        private async Task ReconcileRemovedOrUnpinnedProfilesInUiAsync(
            IReadOnlyCollection<string> removedOrUnpinnedIds,
            bool resyncSubscriptions,
            CancellationToken cancellationToken = default)
        {
            if (resyncSubscriptions)
            {
                SyncSubscriptionsToProxies();
            }

            if (removedOrUnpinnedIds.Count == 0)
            {
                return;
            }

            var idSet = new HashSet<string>(removedOrUnpinnedIds, StringComparer.OrdinalIgnoreCase);
            string? currentDefaultId = GetEffectiveDefaultProxyId();
            bool wasDefaultProxy = !string.IsNullOrWhiteSpace(currentDefaultId) && idSet.Contains(currentDefaultId);
            if (wasDefaultProxy)
            {
                _selectedBlackListProfileId = null;
                _config.DefaultProxyProfileId = null;
                _config.BlackListSelectedProxyId = null;
                OnPropertyChanged(nameof(SelectedBlackListMainProxy));
                OnPropertyChanged(nameof(AvailableRuleProxies));
                OnPropertyChanged(nameof(CanEnableTunMode));
            }

            TransitionUiRulesToBlockOnProfileLoss(idSet, wasDefaultProxy);
            ReloadRulesForCurrentMode(preserveSelection: true);
            RefreshProxyAndDnsFastRuleIndexes();
            PersistSettingsWithoutCoordinatorSync();
            await SyncUiPolicyToCoordinatorAsync(CreateRuntimeConfig(), Proxies.ToList()).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            if (RulesNextVm != null)
            {
                await RulesNextVm.LoadAsync();
            }
            if (FirewallMonitorVm != null)
            {
                await FirewallMonitorVm.LoadActiveRulesAsync();
            }
        }

        private void TransitionUiRulesToBlockOnProfileLoss(HashSet<string> profileIds, bool wasDefaultProxy)
        {
            IEnumerable<TrafficRule> allRuleCollections = (_config.BlackListRules ?? Enumerable.Empty<TrafficRule>())
                .Concat(_config.WhiteListRules ?? Enumerable.Empty<TrafficRule>())
                .Concat(_temporaryBlackListRules)
                .Concat(_temporaryWhiteListRules)
                .Concat(RulesList);

            foreach (TrafficRule rule in allRuleCollections.Distinct())
            {
                if (rule.Action != RuleAction.Proxy) continue;
                bool matchesExplicit = !string.IsNullOrWhiteSpace(rule.ProxyId)
                    && profileIds.Contains(rule.ProxyId);
                bool matchesImplicitDefault = wasDefaultProxy && string.IsNullOrWhiteSpace(rule.ProxyId);
                if (!matchesExplicit && !matchesImplicitDefault) continue;

                rule.Action = RuleAction.Block;
                rule.ProxyId = null;
            }
        }

        private bool _isSyncingSubscriptions;

        private static ProxyType MapProtocolBadgeToProxyType(string? badge)
        {
            if (string.IsNullOrWhiteSpace(badge)) return ProxyType.Http;
            return badge.Trim().ToUpperInvariant() switch
            {
                "SOCKS5" => ProxyType.Socks5,
                "SOCKS4" => ProxyType.Socks4,
                _ => ProxyType.Http
            };
        }

        public void SyncSubscriptionsToProxies()
        {
            if (SubscriptionsVm == null) return;
            _isSyncingSubscriptions = true;
            try
            {
                var expandedIds = Proxies
                    .Where(p => p.IsSubscription && p.IsExpanded && !string.IsNullOrEmpty(p.SubscriptionId))
                    .Select(p => p.SubscriptionId!)
                    .ToHashSet(StringComparer.OrdinalIgnoreCase);

                var existingSubs = Proxies.Where(p => p.IsSubscription || p.Id.StartsWith("sub:", StringComparison.OrdinalIgnoreCase)).ToList();
                foreach (var old in existingSubs)
                {
                    foreach (var srv in old.SubscriptionServers)
                    {
                        srv.PropertyChanged -= OnItemPropertyChanged;
                    }
                    Proxies.Remove(old);
                }

                foreach (var sub in SubscriptionsVm.Subscriptions)
                {
                    var subItem = new ProxyItem
                    {
                        Id = $"sub:{sub.SubscriptionId}",
                        Name = sub.Name,
                        IsSubscription = true,
                        SubscriptionId = sub.SubscriptionId,
                        SubscriptionUrl = sub.Url,
                        IsExpanded = expandedIds.Contains(sub.SubscriptionId),
                        Status = sub.LastError != null ? "Error" : $"{sub.Servers.Count} servers",
                        ProtocolBadge = "SUB"
                    };

                    foreach (var s in sub.Servers)
                    {
                        var (host, port) = WfpPathAndEndpointHelper.SplitEndpoint(s.Endpoint);
                        var serverItem = new ProxyItem
                        {
                            Id = s.ProfileId,
                            Name = s.Name,
                            IpAddress = host,
                            Port = port,
                            Type = MapProtocolBadgeToProxyType(s.ProtocolBadge),
                            IsEnabled = s.IsEnabled,
                            IsPinned = s.IsPinned,
                            SubscriptionId = sub.SubscriptionId,
                            SubscriptionUrl = sub.Url,
                            ProtocolBadge = s.ProtocolBadge
                        };
                        SubscribeToItem(serverItem);
                        subItem.SubscriptionServers.Add(serverItem);
                    }

                    subItem.RefreshVisibleSubscriptionServers();
                    Proxies.Add(subItem);
                }
            }
            finally
            {
                _isSyncingSubscriptions = false;
            }

            OnPropertyChanged(nameof(CanEnableTunMode));
            OnPropertyChanged(nameof(AvailableRuleProxies));
            OnPropertyChanged(nameof(SelectedBlackListMainProxy));
            var restoredMainProxy = SelectedBlackListMainProxy;
            if (restoredMainProxy != null
                && (SelectedProxy == null
                    || (string.Equals(SelectedProxy.Id, _selectedBlackListProfileId, StringComparison.OrdinalIgnoreCase)
                        && !ReferenceEquals(SelectedProxy, restoredMainProxy))))
            {
                SelectedProxy = restoredMainProxy;
            }
        }

        private void OpenProxyModal(ProxyItem? item)
        {
            _editingProxyItem = item;
            OnPropertyChanged(nameof(CanChangeProxyModalKind));
            if (item == null)
            {
                ProxyModalTitle = GetLocalizedString("MainVm_AddProxyTitle", "Add Proxy"); ProxyModalIp = ""; ProxyModalPort = 8080;
                ProxyModalName = "";
                ProxyModalSubscriptionUrl = "";
                ProxyModalUser = ""; ProxyModalPass = ""; ProxyModalUseTls = false; ProxyModalUseSsl = false;
                SelectedProxyModalKind = "HTTP";
            }
            else if (item.IsSubscription)
            {
                ProxyModalTitle = GetLocalizedString("MainVm_EditSubscriptionTitle", "Edit Subscription");
                ProxyModalName = item.Name;
                ProxyModalSubscriptionUrl = item.SubscriptionUrl ?? "";
                SelectedProxyModalKind = "Подписка";
            }
            else
            {
                ProxyModalTitle = GetLocalizedString("MainVm_EditProxyTitle", "Edit Proxy"); ProxyModalIp = item.IpAddress; ProxyModalPort = item.Port;
                ProxyModalName = item.Name;
                ProxyModalUser = item.Username; ProxyModalPass = item.Password; ProxyModalUseTls = item.UseTls; ProxyModalUseSsl = item.UseSsl;
                SelectedProxyModalKind = !string.IsNullOrEmpty(item.SubscriptionId) && !string.IsNullOrWhiteSpace(item.ProtocolBadge)
                    ? item.ProtocolBadge
                    : (item.Type == ProxyType.Socks5 ? "SOCKS5" : "HTTP");
            }
            IsProxyModalVisible = true;
        }

        private int _isSavingProxyModalFlag;
        internal bool IsSavingProxyModal => Volatile.Read(ref _isSavingProxyModalFlag) != 0;

        private void NotifySavingProxyModalChanged()
        {
            RunOnUiThread(() =>
            {
                OnPropertyChanged(nameof(IsSavingProxyModal));
                if (SaveProxyModalCommand is RelayCommand saveCmd) saveCmd.RaiseCanExecuteChanged();
            });
        }

        internal async Task SaveProxyFromModalAsync()
        {
            if (Interlocked.CompareExchange(ref _isSavingProxyModalFlag, 1, 0) != 0)
                return;

            NotifySavingProxyModalChanged();
            try
            {
                if (IsSubscriptionModalMode && SubscriptionsVm != null)
                {
                    if (_editingProxyItem == null)
                    {
                        SubscriptionsVm.SubscriptionUrlInput = ProxyModalSubscriptionUrl;
                        SubscriptionsVm.SubscriptionNameInput = ProxyModalName;
                        bool added = await SubscriptionsVm.AddSubscriptionAsync();
                        if (!added)
                        {
                            ShowMessage(
                                GetLocalizedString("Sub_DialogTitle", "Subscription"),
                                SubscriptionsVm.StatusMessage ?? GetLocalizedString("Sub_FetchFailed", "Failed to fetch subscription."));
                            return;
                        }
                    }
                    else if (_editingProxyItem.IsSubscription && !string.IsNullOrEmpty(_editingProxyItem.SubscriptionId))
                    {
                        bool updated = await SubscriptionsVm.UpdateSubscriptionAsync(_editingProxyItem.SubscriptionId, ProxyModalName, ProxyModalSubscriptionUrl);
                        if (!updated)
                        {
                            ShowMessage(
                                GetLocalizedString("Sub_DialogTitle", "Subscription"),
                                SubscriptionsVm.StatusMessage ?? GetLocalizedString("Sub_InvalidUrl", "Subscription URL must be a valid http:// or https:// address."));
                            return;
                        }
                    }
                    SyncSubscriptionsToProxies();
                    IsProxyModalVisible = false;
                    return;
                }

                if (_editingProxyItem == null)
                {
                    var newProxy = new ProxyItem { IpAddress = ProxyModalIp, Port = ProxyModalPort, Username = ProxyModalUser, Password = ProxyModalPass, UseTls = ProxyModalUseTls, UseSsl = ProxyModalUseSsl, IsEnabled = true, Status = "New", Type = ProxyModalType };
                    newProxy.Name = string.IsNullOrWhiteSpace(ProxyModalName) ? newProxy.Id : ProxyModalName.Trim();
                    if (!EnsureUniqueProxyName(newProxy.Name))
                        return;
                    Proxies.Add(newProxy); SelectedProxy = newProxy; _ = CheckSingleProxy(newProxy);
                }
                else
                {
                    string newName = string.IsNullOrWhiteSpace(ProxyModalName) ? _editingProxyItem.Id : ProxyModalName.Trim();
                    if (!EnsureUniqueProxyName(newName, _editingProxyItem))
                        return;
                    _editingProxyItem.Name = newName;
                    _editingProxyItem.IpAddress = ProxyModalIp; _editingProxyItem.Port = ProxyModalPort; _editingProxyItem.Username = ProxyModalUser;
                    _editingProxyItem.Password = ProxyModalPass; _editingProxyItem.UseTls = ProxyModalUseTls; _editingProxyItem.UseSsl = ProxyModalUseSsl;
                    _editingProxyItem.Type = ProxyModalType;
                    _editingProxyItem.Status = "Updated"; _ = CheckSingleProxy(_editingProxyItem);
                    if (ReferenceEquals(SelectedProxy, _editingProxyItem))
                    {
                        ProxyCheckStatus = "Ready";
                        ProxyCheckSummary = _editingProxyItem.Name;
                        ProxyCheckDetails = _editingProxyItem.Endpoint;
                    }
                }
                if (_editingProxyItem != null && !string.IsNullOrEmpty(_editingProxyItem.SubscriptionId) && SubscriptionsVm != null)
                {
                    await SubscriptionsVm.UpdateSubscriptionServerAsync(
                        _editingProxyItem.Id,
                        _editingProxyItem.Name,
                        _editingProxyItem.IpAddress,
                        _editingProxyItem.Port,
                        _editingProxyItem.Username,
                        _editingProxyItem.Password,
                        _editingProxyItem.UseTls);
                    SyncSubscriptionsToProxies();
                }

                IsProxyModalVisible = false;
                _saveDebounceCts?.Cancel();
                await SaveSettingsCoreAsync();
            }
            catch (Exception ex)
            {
                ReportSanitizedError("Proxy", "MainVm_ProxySaveFailedFormat", "Failed to save proxy settings: {0}", ex);
            }
            finally
            {
                Interlocked.Exchange(ref _isSavingProxyModalFlag, 0);
                NotifySavingProxyModalChanged();
            }
        }

        private void OpenFirewallRuleModal(string? ruleId, string? processName, string? host, RuleAction action, bool firewallOnly, string firewallAction = "Allow", TrafficDirection direction = TrafficDirection.Both, bool inheritToChildren = false, RuleExpirationMode expirationMode = RuleExpirationMode.Permanent)
        {
            OpenRuleModal(new ConnectionLog
            {
                ProcessName = processName ?? string.Empty,
                Host = host ?? string.Empty
            });
            _editingFirewallRuleId = ruleId;
            ModalAction = action;
            ModalFirewallAction = firewallAction;
            ModalBlockDirection = ToBlockDirection(direction);
            ModalSaveAsFirewallOnly = firewallOnly;
            ModalInheritToChildren = inheritToChildren;
            ModalExpirationMode = expirationMode;
        }

        private void OpenRuleModal(object? obj)
        {
            ModalValidationError = string.Empty;
            _editingFirewallRuleId = null;
            ModalSaveAsFirewallOnly = false;
            ModalAlsoAllowInFirewall = false;
            ModalFirewallAction = "Allow";
            ModalExpirationMode = RuleExpirationMode.Permanent;
            _isBatchEditMode = false;
            _editingRule = null;
            _modalTitle = null;
            _modalSubtitle = null;

            TrafficRule? rule = obj as TrafficRule;
            ConnectionLog? log = obj as ConnectionLog;
            ConnectionHistoryItem? historyItem = obj as ConnectionHistoryItem;

            if (rule != null)
            {
                _editingRule = rule;
                ModalProcessName = rule.TargetApps?.FirstOrDefault() ?? "";
                ModalHost = rule.TargetHosts?.FirstOrDefault() ?? "";
                ModalAction = rule.Action;
                ModalBlockDirection = rule.BlockDirection;
                ModalGroupName = rule.GroupName ?? "General";
                ModalSelectedProxy = !string.IsNullOrWhiteSpace(rule.ProxyId)
                    ? AvailableRuleProxies.FirstOrDefault(p => string.Equals(p.Id, rule.ProxyId, StringComparison.OrdinalIgnoreCase))
                    : SelectedBlackListMainProxy;
                _modalIcon = rule.AppIcon;
                ModalTargetMode = GetRuleMode(rule);
                ModalIsTemporary = rule.IsTemporary;
                ModalInheritToChildren = rule.InheritToChildren;
                ModalExpirationMode = rule.ExpirationMode;
                ModalTrafficType = rule.TrafficType;

                ModalIsScheduleEnabled = rule.IsScheduleEnabled;
                ModalTimeStart = rule.TimeStart ?? "";
                ModalTimeEnd = rule.TimeEnd ?? "";
            }
            else if (log != null)
            {
                ModalProcessName = ResolveFullAppPathForRule(log.ProcessName, log.ProcessPath);
                ModalHost = WfpPathAndEndpointHelper.SplitEndpoint(log.Host).Destination;
                ModalAction = RuleAction.Proxy;
                ModalBlockDirection = BlockDirection.Both;
                ModalGroupName = _selectedGroupName ?? "General";
                ModalSelectedProxy = SelectedBlackListMainProxy;
                ModalTargetMode = IsBlackListMode ? RuleMode.BlackList : RuleMode.WhiteList;
                _modalIcon = null;
                ModalTrafficType = log.Type switch
                {
                    TrafficType.UDP => RuleTrafficType.UDP,
                    TrafficType.DNS => RuleTrafficType.DNS,
                    TrafficType.WebRTC => RuleTrafficType.WebRTC,
                    TrafficType.WebSocket => RuleTrafficType.WebSocket,
                    TrafficType.HTTPS => RuleTrafficType.HTTPS,
                    _ => RuleTrafficType.TCP
                };

                ModalIsScheduleEnabled = false;
                ModalTimeStart = "";
                ModalTimeEnd = "";
                ModalIsTemporary = false;
                ModalInheritToChildren = false;
            }
            else if (historyItem != null)
            {
                ModalProcessName = ResolveFullAppPathForRule(historyItem.ProcessName, historyItem.ProcessPath);
                ModalHost = historyItem.Host;
                ModalAction = RuleAction.Proxy;
                ModalBlockDirection = BlockDirection.Both;
                ModalGroupName = _selectedGroupName ?? "General";
                ModalSelectedProxy = SelectedBlackListMainProxy;
                ModalTargetMode = IsBlackListMode ? RuleMode.BlackList : RuleMode.WhiteList;
                _modalIcon = null;
                ModalTrafficType = historyItem.Type switch
                {
                    TrafficType.UDP => RuleTrafficType.UDP,
                    TrafficType.DNS => RuleTrafficType.DNS,
                    TrafficType.WebRTC => RuleTrafficType.WebRTC,
                    TrafficType.WebSocket => RuleTrafficType.WebSocket,
                    TrafficType.HTTPS => RuleTrafficType.HTTPS,
                    _ => RuleTrafficType.TCP
                };

                ModalIsScheduleEnabled = false;
                ModalTimeStart = "";
                ModalTimeEnd = "";
                ModalIsTemporary = false;
                ModalInheritToChildren = false;
            }
            else if (obj is RuleGroupInfo rgi)
            {
                ModalProcessName = "";
                ModalHost = "";
                ModalAction = RuleAction.Proxy;
                ModalBlockDirection = BlockDirection.Both;
                ModalGroupName = rgi.GroupName;
                ModalSelectedProxy = SelectedBlackListMainProxy;
                ModalTargetMode = _config.CurrentMode;
                _modalIcon = null;
                ModalTrafficType = RuleTrafficType.Any;
            }
            else if (obj is AppRuleInfo ari)
            {
                ModalProcessName = ResolveFullAppPathForRule(ari.AppName);
                ModalHost = "";
                ModalAction = RuleAction.Proxy;
                ModalBlockDirection = BlockDirection.Both;
                ModalGroupName = !string.IsNullOrEmpty(_selectedGroupName) ? _selectedGroupName : "QuickRules";
                ModalSelectedProxy = SelectedBlackListMainProxy;
                ModalTargetMode = _config.CurrentMode;
                _modalIcon = ari.AppIcon;
                ModalTrafficType = RuleTrafficType.Any;
            }
            else
            {
                // New Rule
                ModalProcessName = !string.IsNullOrEmpty(_selectedAppName) ? ResolveFullAppPathForRule(_selectedAppName) : "";
                ModalHost = "";
                ModalAction = RuleAction.Proxy;
                ModalBlockDirection = BlockDirection.Both;
                ModalGroupName = !string.IsNullOrEmpty(_selectedGroupName) ? _selectedGroupName : "QuickRules";
                ModalSelectedProxy = SelectedBlackListMainProxy;
                ModalTargetMode = _config.CurrentMode;
                _modalIcon = !string.IsNullOrEmpty(ModalProcessName) ? IconHelper.GetIconByProcessName(ModalProcessName) : null;
                ModalTrafficType = RuleTrafficType.Any;

                ModalIsScheduleEnabled = false;
                ModalTimeStart = "";
                ModalTimeEnd = "";
                ModalIsTemporary = false;
                ModalInheritToChildren = false;
            }

            ModalProcessSearch = "";
            ModalSelectedActiveProcess = null;
            _ = RefreshActiveProcessesAsync();

            OnPropertyChanged(nameof(ModalTitle));
            OnPropertyChanged(nameof(ModalSubtitle));
            OnPropertyChanged(nameof(IsEditMode));
            IsRenameGroupMode = false;
            OnPropertyChanged(nameof(IsRenameGroupMode));
            OnPropertyChanged(nameof(ShowModalAlsoAllowInFirewall));
            OnPropertyChanged(nameof(ExistingGroups)); // Refresh groups list

            IsModalVisible = true;
        }

        private void SaveRuleFromModal() => _ = SaveRuleFromModalAsync();

        internal async Task SaveRuleFromModalAsync()
        {
            if (IsRuleModalBusy)
            {
                return;
            }

            IsRuleModalBusy = true;
            ModalValidationError = string.Empty;
            try
            {
                if (!IsRenameGroupMode && ModalIsScheduleEnabled)
                {
                    if (ParseTime(ModalTimeStart) == null || ParseTime(ModalTimeEnd) == null)
                    {
                        string msg = GetLocalizedString("MainVm_InvalidScheduleTimeFormat", "Invalid schedule time format. Please use HH:mm.");
                        ModalValidationError = msg;
                        RequestShowNotification?.Invoke(
                            GetLocalizedString("MainVm_ErrorTitle", "Error"),
                            msg,
                            3000);
                        return;
                    }
                }

                if (!IsRenameGroupMode && (ModalSaveAsFirewallOnly || !string.IsNullOrEmpty(_editingFirewallRuleId)))
                {
                    var isLanOnly = string.Equals(ModalFirewallAction, "LanOnly", StringComparison.OrdinalIgnoreCase);
                    var fwAction = string.Equals(ModalFirewallAction, "Block", StringComparison.OrdinalIgnoreCase)
                        ? RuleAction.Block
                        : RuleAction.Direct;
                    var hostTokens = SplitModalTokens(ModalHost, "*");
                    if (isLanOnly && fwAction != RuleAction.Block && !hostTokens.All(IsValidLanOnlyHostPattern))
                    {
                        ModalValidationError = GetLocalizedString("Modal_LanOnlyInvalidHostMessage", "LAN-only rule cannot target a public IP or overly broad subnet. Enter '*', a local IP/CIDR, or a local domain.");
                        ShowLanOnlyInvalidHostError();
                        return;
                    }

                    var editingId = _editingFirewallRuleId;
                    bool saved = await SaveFirewallOnlyRuleFromModalAsync(editingId, ModalProcessName, ModalHost, fwAction, null, null, isLanOnly, ToTrafficDirection(ModalBlockDirection));
                    if (saved)
                    {
                        _editingFirewallRuleId = null;
                        RunOnUiThreadIfAvailable(() => IsModalVisible = false);
                    }
                    return;
                }

                if (IsRenameGroupMode)
                {
                    string? renamedGroup = null;
                    if (!string.IsNullOrEmpty(_batchEditValue) && !string.IsNullOrEmpty(ModalGroupName))
                    {
                        renamedGroup = ModalGroupName.Trim();
                        var rulesToUpdate = RulesList.Where(r => r.GroupName == _batchEditValue).ToList();
                        foreach (var rule in rulesToUpdate)
                        {
                            rule.GroupName = renamedGroup;
                        }

                        var blackListUpdates = _config.BlackListRules.Where(r => r.GroupName == _batchEditValue).ToList();
                        blackListUpdates.ForEach(r => r.GroupName = renamedGroup);

                        var whiteListUpdates = _config.WhiteListRules.Where(r => r.GroupName == _batchEditValue).ToList();
                        whiteListUpdates.ForEach(r => r.GroupName = renamedGroup);
                    }

                    _isBatchEditMode = false;
                    IsRenameGroupMode = false;
                    ReloadRulesForCurrentMode();
                    if (!string.IsNullOrEmpty(renamedGroup)) SelectedGroupName = renamedGroup;
                }
                else if (_isBatchEditMode)
                {
                    IEnumerable<TrafficRule> targets = Enumerable.Empty<TrafficRule>();

                    if (_batchEditTarget == "Group")
                    {
                        targets = RulesList.Where(r => r.GroupName == _batchEditValue).ToList();
                    }
                    else if (_batchEditTarget == "App")
                    {
                        targets = RulesList.Where(r => r.TargetApps.Contains(_batchEditValue, StringComparer.OrdinalIgnoreCase)).ToList();
                    }

                    foreach (var rule in targets)
                    {
                        rule.Action = ModalAction;
                        rule.BlockDirection = ModalBlockDirection;
                        rule.ExpandedDirections.Clear();
                        rule.ProxyId = (ModalAction == RuleAction.Proxy && ModalSelectedProxy != null) ? ModalSelectedProxy.Id : null;
                        rule.TrafficType = ModalTrafficType;

                        rule.IsScheduleEnabled = ModalIsScheduleEnabled;
                        rule.TimeStart = ModalTimeStart;
                        rule.TimeEnd = ModalTimeEnd;
                        rule.ScheduleStart = ParseTime(ModalTimeStart);
                        rule.ScheduleEnd = ParseTime(ModalTimeEnd);

                        StoreRule(rule, ModalTargetMode, ModalIsTemporary);
                    }

                    _isBatchEditMode = false;
                    ReloadRulesForCurrentMode(preserveSelection: true);
                }
                else
                {
                    var apps = SplitModalTokens(ModalProcessName, "*").Select(a => ResolveFullAppPathForRule(a)).ToList();
                    var hosts = SplitModalTokens(ModalHost, "*");
                    string? candidateProxyId = (ModalAction == RuleAction.Proxy && ModalSelectedProxy != null)
                        ? ModalSelectedProxy.Id
                        : null;
                    TrafficDirection candidateDir = ToTrafficDirection(ModalBlockDirection);

                    IEnumerable<TrafficRule> existingContourRules = ModalIsTemporary
                        ? RulesList.Where(r => r.IsTemporary)
                        : (ModalTargetMode == RuleMode.BlackList ? _config.BlackListRules : _config.WhiteListRules);
                    string? excludeRuleId = IsEditMode && _editingRule != null ? _editingRule.Id : null;

                    foreach (var app in apps)
                    {
                        foreach (var host in hosts)
                        {
                            var overlap = RuleDuplicateDetector.FindProxyRuleOverlap(
                                existingContourRules,
                                app,
                                host,
                                ModalAction,
                                candidateProxyId,
                                candidateDir,
                                excludeRuleId);
                            if (overlap.HasOverlap)
                            {
                                string scopeLabel = app == "*" ? "*" : System.IO.Path.GetFileName(app);
                                string errMsg = FormatRuleOverlapMessage("Proxy", scopeLabel, host, ModalAction.ToString(), overlap);
                                ModalValidationError = errMsg;
                                RequestShowNotification?.Invoke(
                                    GetLocalizedString("MainVm_ErrorTitle", "Rule Validation"),
                                    errMsg,
                                    4500);
                                return;
                            }
                        }
                    }

                    if (IsEditMode && _editingRule != null)
                    {
                        _editingRule.TargetApps = apps;
                        _editingRule.TargetHosts = hosts;
                        _editingRule.Action = ModalAction;
                        _editingRule.BlockDirection = ModalBlockDirection;
                        _editingRule.ExpandedDirections.Clear();
                        _editingRule.GroupName = ModalGroupName?.Trim() ?? "General";
                        _editingRule.ProxyId = candidateProxyId;
                        _editingRule.AppIcon = _modalIcon;
                        _editingRule.IconBase64 = _modalIcon != null ? IconHelper.ImageSourceToBase64(_modalIcon) : null;
                        _editingRule.TrafficType = ModalTrafficType;

                        _editingRule.IsScheduleEnabled = ModalIsScheduleEnabled;
                        _editingRule.TimeStart = ModalTimeStart;
                        _editingRule.TimeEnd = ModalTimeEnd;
                        _editingRule.ScheduleStart = ParseTime(ModalTimeStart);
                        _editingRule.ScheduleEnd = ParseTime(ModalTimeEnd);
                        _editingRule.InheritToChildren = ModalInheritToChildren;
                        _editingRule.ExpirationMode = ModalExpirationMode;
                        _editingRule.ExpiresAtUtc = FirewallMonitorViewModel.ComputeExpiresAtUtc(ModalExpirationMode);

                        StoreRule(_editingRule, ModalTargetMode, ModalIsTemporary);
                    }
                    else
                    {
                        foreach (var app in apps)
                        {
                            var icon = IconHelper.GetIconByProcessName(app);
                            var icon64 = icon != null ? IconHelper.ImageSourceToBase64(icon) : null;

                            foreach (var host in hosts)
                            {
                                var rule = new TrafficRule
                                {
                                    TargetApps = new List<string> { app },
                                    TargetHosts = new List<string> { host },
                                    IsEnabled = true,
                                    Action = ModalAction,
                                    BlockDirection = ModalBlockDirection,
                                    GroupName = ModalGroupName,
                                    ProxyId = candidateProxyId,
                                    AppIcon = icon,
                                    IconBase64 = icon64,
                                    TrafficType = ModalTrafficType,

                                    IsScheduleEnabled = ModalIsScheduleEnabled,
                                    TimeStart = ModalTimeStart?.Trim() ?? "",
                                    TimeEnd = ModalTimeEnd?.Trim() ?? "",
                                    ScheduleStart = ParseTime(ModalTimeStart),
                                    ScheduleEnd = ParseTime(ModalTimeEnd),
                                    ScheduleDays = Array.Empty<DayOfWeek>(),
                                    IsTemporary = ModalIsTemporary,
                                    InheritToChildren = ModalInheritToChildren,
                                    ExpirationMode = ModalExpirationMode,
                                    ExpiresAtUtc = FirewallMonitorViewModel.ComputeExpiresAtUtc(ModalExpirationMode)
                                };

                                StoreRule(rule, ModalTargetMode, ModalIsTemporary);

                                bool isCurrentModeView = (IsBlackListMode && ModalTargetMode == RuleMode.BlackList) || (!IsBlackListMode && ModalTargetMode == RuleMode.WhiteList);
                                if (isCurrentModeView) { SubscribeToItem(rule); RulesList.Add(rule); }
                            }
                        }

                        if (ModalAlsoAllowInFirewall)
                        {
                            _config.FirewallRules ??= new List<SavedFirewallRule>();
                            foreach (var app in apps)
                            {
                                if (string.IsNullOrWhiteSpace(app) || app == "*" || string.Equals(app, "System", StringComparison.OrdinalIgnoreCase))
                                {
                                    continue;
                                }

                                string resolvedApp = System.IO.Path.IsPathRooted(app)
                                    ? app
                                    : (FirewallMonitorViewModel.ResolveProcessPath(app, null) ?? app);

                                bool alreadyAllowed = _config.FirewallRules.Any(r =>
                                    string.Equals(r.ScopeKind, nameof(RuleScopeKind.App), StringComparison.OrdinalIgnoreCase)
                                    && string.Equals(r.ScopeId, resolvedApp, StringComparison.OrdinalIgnoreCase)
                                    && string.Equals(r.Action, nameof(RouteAction.Direct), StringComparison.OrdinalIgnoreCase)
                                    && !r.LanOnly
                                    && string.Equals(r.DestinationPattern, "*", StringComparison.Ordinal));

                                if (!alreadyAllowed)
                                {
                                    string? expectedSha256 = AppPathMatcher.IsRootedPath(resolvedApp)
                                        ? ExecutableHashHelper.ComputeSha256Safe(resolvedApp)
                                        : null;
                                    _config.FirewallRules.Add(new SavedFirewallRule
                                    {
                                        RuleId = $"fw-{Guid.NewGuid():N}",
                                        ScopeKind = nameof(RuleScopeKind.App),
                                        ScopeId = resolvedApp,
                                        MatchKind = nameof(DestinationMatchKind.Any),
                                        DestinationPattern = "*",
                                        Action = nameof(RouteAction.Direct),
                                        Direction = nameof(TrafficDirection.Both),
                                        LanOnly = false,
                                        IsEnabled = true,
                                        ExpectedFileHashSha256 = expectedSha256,
                                        Notes = "Auto-created with proxy rule"
                                    });
                                }
                            }
                            ModalAlsoAllowInFirewall = false;
                        }
                    }
                }

                RequestSaveSettings();
                ReloadRulesForCurrentMode(preserveSelection: true);
                RefreshRuleGroups();
                OnPropertyChanged(nameof(ExistingGroups));
                IsModalVisible = false;
            }
            finally
            {
                IsRuleModalBusy = false;
            }
        }

        private static string FormatRuleOverlapMessage(
            string contour,
            string scopeLabel,
            string host,
            string candidateAction,
            RuleOverlapCheckResult overlap)
        {
            string actionDisplay = overlap.IsSameAction ? candidateAction : overlap.ExistingActionDisplay;
            string key = overlap.IsSameAction ? "Modal_DuplicateRuleErrorFormat" : "Modal_ConflictingRuleErrorFormat";
            string fallback = overlap.IsSameAction
                ? "Duplicate: rule in {0} for {1} -> {2} ({3}) already exists."
                : "Conflict in {0}: {1} -> {2} already has action {3}. Edit or remove the existing rule instead.";
            return string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                GetLocalizedString(key, fallback),
                contour,
                scopeLabel,
                host,
                GetLocalizedString("Loc_Val_" + actionDisplay, actionDisplay));
        }

        internal async Task SyncStartupFirewallAndRulesAsync()
        {
            try
            {
                bool firewallRestoredByInit = _startupFirewallRestoredByInit;
                _startupFirewallRestoredByInit = false;
                bool serviceEnsuredOnStartup = _firewallServiceEnsuredOnStartup;
                _firewallServiceEnsuredOnStartup = false;

                if (!serviceEnsuredOnStartup)
                {
                    await EnsureFirewallServiceRunningAsync();
                }
                await InitializeHostsProtectionOnStartupAsync();

                bool configHashesChanged = UiPolicySynchronizer.EnsureMissingFirewallRuleHashes(_config);
                if (configHashesChanged)
                {
                    PersistSettingsWithoutCoordinatorSync();
                }

                PolicyStateEnvelopeDto currentState = await _networkCoordinator.GetPolicyStateAsync();
                PolicyApplyResponseDto? applyResp = null;
                if (currentState.IsInitialSetupRequired)
                {
                    List<ProxyItem> proxiesSnapshot = new();
                    await RunOnUiThreadAsync(() => proxiesSnapshot = Proxies.ToList()).ConfigureAwait(false);
                    await SyncUiPolicyToCoordinatorAsync(_config, proxiesSnapshot);
                    applyResp = await _networkCoordinator.ApplyAndRestartAsync(new PolicyApplyRestartRequestDto());
                    if (applyResp.State != null)
                    {
                        await RunOnUiThreadAsync(() =>
                        {
                            HasPendingRestart = applyResp.State.HasPendingRestart;
                            SyncUiIndicatorsFromEnvelope(applyResp.State);
                        }).ConfigureAwait(false);
                    }
                }
                else
                {
                    PolicyDocument draftDoc = DeserializePolicyDocument(currentState.DraftPolicyJson, currentState.ActivePolicyJson);
                    var startupNowUtc = DateTimeOffset.UtcNow;
                    var startupBootTimeUtc = startupNowUtc - TimeSpan.FromMilliseconds(Environment.TickCount64);
                    bool draftExpiredPruned = false;
                    PolicyDocument cleanedDraft = draftDoc;
                    if (cleanedDraft.FirewallRules is { Count: > 0 } fwList)
                    {
                        var keptFw = fwList.Where(r => !IsStartupRuleExpired(r.ExpirationMode, r.ExpiresAtUtc, startupNowUtc, startupBootTimeUtc)).ToList();
                        if (keptFw.Count != fwList.Count)
                        {
                            cleanedDraft = cleanedDraft with { FirewallRules = keptFw };
                            draftExpiredPruned = true;
                        }
                    }
                    if (cleanedDraft.ProxyRules is { Count: > 0 } pxList)
                    {
                        var keptPx = pxList.Where(r => !IsStartupRuleExpired(r.ExpirationMode, r.ExpiresAtUtc, startupNowUtc, startupBootTimeUtc)).ToList();
                        if (keptPx.Count != pxList.Count)
                        {
                            cleanedDraft = cleanedDraft with { ProxyRules = keptPx };
                            draftExpiredPruned = true;
                        }
                    }

                    bool draftHashesChanged = UiPolicySynchronizer.EnsureMissingFirewallRuleHashes(cleanedDraft, out PolicyDocument hashedDraft);
                    if (!draftHashesChanged && _config.FirewallRules.Count > 0 && hashedDraft.FirewallRules != null)
                    {
                        var configHashByRuleId = _config.FirewallRules
                            .Where(r => !string.IsNullOrWhiteSpace(r.RuleId) && !string.IsNullOrWhiteSpace(r.ExpectedFileHashSha256))
                            .ToDictionary(r => r.RuleId, r => r.ExpectedFileHashSha256!, StringComparer.OrdinalIgnoreCase);
                        if (configHashByRuleId.Count > 0)
                        {
                            var syncedFwRules = new List<PolicyRule>(hashedDraft.FirewallRules.Count);
                            foreach (PolicyRule fw in hashedDraft.FirewallRules)
                            {
                                if (string.IsNullOrWhiteSpace(fw.ExpectedFileHashSha256)
                                    && configHashByRuleId.TryGetValue(fw.RuleId, out string? savedHash))
                                {
                                    syncedFwRules.Add(fw with { ExpectedFileHashSha256 = savedHash });
                                    draftHashesChanged = true;
                                }
                                else
                                {
                                    syncedFwRules.Add(fw);
                                }
                            }
                            if (draftHashesChanged)
                            {
                                hashedDraft = hashedDraft with { FirewallRules = syncedFwRules };
                            }
                        }
                    }

                    if (draftHashesChanged || draftExpiredPruned)
                    {
                        await _networkCoordinator.SaveDraftAsync(new PolicySaveRequestDto
                        {
                            PolicyJson = JsonSerializer.Serialize(hashedDraft, CoordinatorJsonOptions)
                        });
                        SyncFirewallRulesToConfig(hashedDraft);
                    }

                    bool skipDuplicateApply = firewallRestoredByInit
                        && serviceEnsuredOnStartup
                        && !configHashesChanged
                        && !draftHashesChanged
                        && !draftExpiredPruned;
                    if (!skipDuplicateApply)
                    {
                        applyResp = await _networkCoordinator.ApplyFirewallOnlyAsync(new PolicyApplyRestartRequestDto());
                        if (applyResp.State != null)
                        {
                            HasPendingRestart = applyResp.State.HasPendingRestart;
                        }
                        else
                        {
                            HasPendingRestart = currentState.HasPendingRestart;
                        }
                    }
                    else
                    {
                        HasPendingRestart = currentState.HasPendingRestart;
                    }
                }

                if (applyResp != null)
                {
                    RunOnUiThreadIfAvailable(() => UpdateFirewallServiceStatusFromApplyResponse(applyResp));
                }
                await FirewallMonitorVm.LoadActiveRulesAsync().ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Warning("Firewall", SecretSanitizer.Sanitize($"Startup firewall sync warning: {ex.Message}"));
            }
        }

        private void PersistSettingsWithoutCoordinatorSync()
        {
            try
            {
                _settingsService.TrySave(CreateSettingsSnapshot(), null, out _);
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Warning("Settings", SecretSanitizer.Sanitize($"Failed to persist settings snapshot: {ex.Message}"));
            }
        }

        private string? CreateUiTrafficRuleFromMonitorPreset(MonitorPresetProxyRuleSpec spec)
        {
            RuleMode mode = spec.ListMode == PolicyListMode.WhiteList ? RuleMode.WhiteList : RuleMode.BlackList;
            RuleAction uiAction = spec.Action switch
            {
                RouteAction.Block => RuleAction.Block,
                RouteAction.Direct => RuleAction.Direct,
                _ => RuleAction.Proxy
            };
            string appToken = string.IsNullOrWhiteSpace(spec.ProcessPattern) ? "*" : ResolveFullAppPathForRule(spec.ProcessPattern);
            string normalizedHost = string.IsNullOrWhiteSpace(spec.DestinationPattern) ? "*" : NormalizeUiHostPattern(spec.DestinationPattern);
            string hostToken = string.IsNullOrEmpty(normalizedHost) ? "*" : normalizedHost;

            var trafficRule = new TrafficRule
            {
                Id = string.IsNullOrWhiteSpace(spec.RuleId) ? Guid.NewGuid().ToString("N") : spec.RuleId!,
                TargetApps = new List<string> { appToken },
                TargetHosts = new List<string> { hostToken },
                IsEnabled = true,
                Action = uiAction,
                BlockDirection = ToBlockDirection(spec.Direction),
                GroupName = "FirewallMonitor",
                ProxyId = uiAction == RuleAction.Proxy ? spec.ProfileId : null,
                TrafficType = RuleTrafficType.Any
            };

            string createdId = $"ui-{mode}-{trafficRule.Id}";
            void AddOnUi()
            {
                if (_config.CurrentMode != mode)
                {
                    _config.CurrentMode = mode;
                    OnPropertyChanged(nameof(IsBlackListMode));
                }
                StoreRule(trafficRule, mode, isTemporary: false);
                SubscribeToItem(trafficRule);
                RulesList.Add(trafficRule);
                ReloadRulesForCurrentMode(preserveSelection: true, loadIconsAsync: false);
                RefreshRuleGroups();
                OnPropertyChanged(nameof(ExistingGroups));
                RefreshProxyAndDnsFastRuleIndexes();
                PersistSettingsWithoutCoordinatorSync();
            }

            var app = Application.Current;
            if (app?.Dispatcher != null && !app.Dispatcher.CheckAccess())
            {
                app.Dispatcher.Invoke(AddOnUi);
            }
            else
            {
                AddOnUi();
            }

            return createdId;
        }

        private string? BrowseExecutablePathDialog()
        {
            var dialog = new Microsoft.Win32.OpenFileDialog
            {
                Filter = GetLocalizedString("Modal_BrowseExeFilter", "Executable Files (*.exe)|*.exe"),
                Title = GetLocalizedString("Modal_BrowseExeTitle", "Select Application")
            };
            return dialog.ShowDialog() == true ? NormalizeModalAppToken(dialog.FileName) : null;
        }

        private void ReconcileDeletedUiPolicyRule(PolicyRule? deletedRule)
        {
            if (deletedRule == null || !deletedRule.RuleId.StartsWith("ui-", StringComparison.OrdinalIgnoreCase))
                return;

            RuleMode mode;
            if (deletedRule.RuleId.StartsWith("ui-BlackList-", StringComparison.OrdinalIgnoreCase))
                mode = RuleMode.BlackList;
            else if (deletedRule.RuleId.StartsWith("ui-WhiteList-", StringComparison.OrdinalIgnoreCase))
                mode = RuleMode.WhiteList;
            else
                return;

            string prefix = $"ui-{mode}-";
            List<TrafficRule> permList = mode == RuleMode.BlackList ? _config.BlackListRules : _config.WhiteListRules;
            List<TrafficRule> tempList = mode == RuleMode.BlackList ? _temporaryBlackListRules : _temporaryWhiteListRules;

            bool changed = false;
            void ReconcileList(List<TrafficRule> list)
            {
                foreach (TrafficRule r in list.ToList())
                {
                    if (string.IsNullOrEmpty(r.Id)) continue;

                    string exactId = $"{prefix}{r.Id}";
                    if (string.Equals(exactId, deletedRule.RuleId, StringComparison.OrdinalIgnoreCase))
                    {
                        RemoveRuleFromStorage(r);
                        changed = true;
                        continue;
                    }

                    if (!deletedRule.RuleId.StartsWith($"{exactId}-", StringComparison.OrdinalIgnoreCase))
                        continue;

                    var apps = (r.TargetApps != null && r.TargetApps.Count > 0)
                        ? r.TargetApps.Where(a => !string.IsNullOrWhiteSpace(a)).ToList()
                        : new List<string> { "*" };
                    var hosts = (r.TargetHosts != null && r.TargetHosts.Count > 0)
                        ? r.TargetHosts.Where(h => !string.IsNullOrWhiteSpace(h)).ToList()
                        : new List<string> { "*" };

                    var remaining = new List<(string App, string Host)>();
                    bool removedAny = false;
                    foreach (string app in apps)
                    {
                        foreach (string host in hosts)
                        {
                            string pattern = NormalizeUiHostPattern(host);
                            string candidateId = $"{prefix}{r.Id}-{app.Trim().ToLowerInvariant()}-{pattern.ToLowerInvariant()}";
                            if (string.Equals(candidateId, deletedRule.RuleId, StringComparison.OrdinalIgnoreCase))
                            {
                                removedAny = true;
                                r.ExpandedDirections.Remove(BuildExpandedRuleKey(app, pattern));
                            }
                            else
                            {
                                remaining.Add((app, host));
                            }
                        }
                    }

                    if (!removedAny)
                        continue;

                    changed = true;
                    if (remaining.Count == 0)
                    {
                        RemoveRuleFromStorage(r);
                    }
                    else if (apps.Count == 1)
                    {
                        r.TargetHosts = remaining.Select(x => x.Host).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                    }
                    else if (hosts.Count == 1)
                    {
                        r.TargetApps = remaining.Select(x => x.App).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                    }
                    else
                    {
                        var byApp = remaining.GroupBy(x => x.App, StringComparer.OrdinalIgnoreCase).ToList();
                        var first = byApp[0];
                        r.TargetApps = new List<string> { first.Key };
                        r.TargetHosts = first.Select(x => x.Host).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

                        foreach (var extra in byApp.Skip(1))
                        {
                            var clone = new TrafficRule
                            {
                                IsEnabled = r.IsEnabled,
                                GroupName = r.GroupName,
                                Action = r.Action,
                                ProxyId = r.ProxyId,
                                BlockDirection = r.BlockDirection,
                                IconBase64 = r.IconBase64,
                                IsTemporary = r.IsTemporary,
                                TrafficType = r.TrafficType,
                                IsScheduleEnabled = r.IsScheduleEnabled,
                                ScheduleStart = r.ScheduleStart,
                                ScheduleEnd = r.ScheduleEnd,
                                ScheduleDays = r.ScheduleDays,
                                TimeStart = r.TimeStart,
                                TimeEnd = r.TimeEnd,
                                ExpiresAt = r.ExpiresAt,
                                TargetApps = new List<string> { extra.Key },
                                TargetHosts = extra.Select(x => x.Host).Distinct(StringComparer.OrdinalIgnoreCase).ToList()
                            };
                            foreach (var host in clone.TargetHosts)
                            {
                                string key = BuildExpandedRuleKey(extra.Key, NormalizeUiHostPattern(host));
                                if (r.ExpandedDirections.TryGetValue(key, out BlockDirection overrideDir))
                                {
                                    clone.ExpandedDirections[key] = overrideDir;
                                }
                            }
                            StoreRule(clone, mode, r.IsTemporary);
                        }
                    }
                }
            }

            RunOnUiThreadIfAvailable(() =>
            {
                ReconcileList(permList);
                ReconcileList(tempList);
                if (!changed)
                    return;

                bool isCurrentModeView = (IsBlackListMode && mode == RuleMode.BlackList) || (!IsBlackListMode && mode == RuleMode.WhiteList);
                if (isCurrentModeView)
                {
                    ReloadRulesForCurrentMode(preserveSelection: true, loadIconsAsync: false);
                    RefreshRuleGroups();
                    OnPropertyChanged(nameof(SelectedGroupApps));
                    OnPropertyChanged(nameof(SelectedGroupRules));
                }

                RefreshProxyAndDnsFastRuleIndexes();
                PersistSettingsWithoutCoordinatorSync();
            });
        }

        private void SyncFirewallRulesToConfig(PolicyDocument doc)
        {
            if (doc == null) return;
            PolicyDocument normalized = PolicyDocumentSchemaMigrator.Normalize(doc);
            IReadOnlyList<PolicyRule> firewallRules = normalized.FirewallRules ?? Array.Empty<PolicyRule>();
            IReadOnlyList<PolicyRule> proxyRules = normalized.ProxyRules ?? Array.Empty<PolicyRule>();

            var savedList = firewallRules
                .Select(r => new SavedFirewallRule
                {
                    RuleId = r.RuleId,
                    ScopeKind = r.ScopeKind.ToString(),
                    ScopeId = r.ScopeId,
                    MatchKind = r.MatchKind.ToString(),
                    DestinationPattern = r.DestinationPattern,
                    Action = r.Decision.Action.ToString(),
                    Direction = r.Direction.ToString(),
                    ProxyId = r.Decision.ProfileId,
                    LanOnly = r.Decision.LanOnly,
                    IsEnabled = r.IsEnabled,
                    Notes = r.Notes,
                    ExpectedFileHashSha256 = r.ExpectedFileHashSha256,
                    InheritToChildren = r.InheritToChildren,
                    ExpirationMode = r.ExpirationMode,
                    ExpiresAtUtc = r.ExpiresAtUtc
                })
                .ToList();

            void ApplyToConfig()
            {
                _config.FirewallRules = savedList;
                bool prevSuppress = _suppressSave;
                _suppressSave = true;
                try
                {
                    SyncUiRuleCollectionDirection(_config.BlackListRules, "ui-BlackList-", proxyRules);
                    SyncUiRuleCollectionDirection(_config.WhiteListRules, "ui-WhiteList-", proxyRules);
                    SyncUiRuleCollectionDirection(_temporaryBlackListRules, "ui-BlackList-", proxyRules);
                    SyncUiRuleCollectionDirection(_temporaryWhiteListRules, "ui-WhiteList-", proxyRules);
                }
                finally
                {
                    _suppressSave = prevSuppress;
                }
                RefreshProxyAndDnsFastRuleIndexes();
                PersistSettingsWithoutCoordinatorSync();
            }

            var app = Application.Current;
            if (app?.Dispatcher != null && !app.Dispatcher.CheckAccess())
            {
                app.Dispatcher.Invoke(ApplyToConfig);
            }
            else
            {
                ApplyToConfig();
            }
        }

        private static void SyncUiRuleCollectionDirection(List<TrafficRule> rules, string prefix, IReadOnlyList<PolicyRule> policyRules)
        {
            var byRuleId = new Dictionary<string, PolicyRule>(StringComparer.OrdinalIgnoreCase);
            foreach (PolicyRule pr in policyRules)
            {
                if (pr.RuleId.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    byRuleId[pr.RuleId] = pr;
                }
            }

            foreach (TrafficRule rule in rules)
            {
                if (string.IsNullOrEmpty(rule.Id)) continue;

                string singleRuleId = $"{prefix}{rule.Id}";
                if (byRuleId.TryGetValue(singleRuleId, out PolicyRule? singleMatch))
                {
                    rule.BlockDirection = ToBlockDirection(singleMatch.Direction);
                    rule.ExpandedDirections.Clear();
                    continue;
                }

                var apps = (rule.TargetApps != null && rule.TargetApps.Count > 0)
                    ? rule.TargetApps.Where(a => !string.IsNullOrWhiteSpace(a)).ToList()
                    : new List<string> { "*" };
                var hosts = (rule.TargetHosts != null && rule.TargetHosts.Count > 0)
                    ? rule.TargetHosts.Where(h => !string.IsNullOrWhiteSpace(h)).ToList()
                    : new List<string> { "*" };

                if (apps.Count == 1 && hosts.Count == 1)
                    continue;

                foreach (string app in apps)
                {
                    foreach (string host in hosts)
                    {
                        string pattern = NormalizeUiHostPattern(host);
                        string expandedRuleId = $"{prefix}{rule.Id}-{app.Trim().ToLowerInvariant()}-{pattern.ToLowerInvariant()}";
                        if (!byRuleId.TryGetValue(expandedRuleId, out PolicyRule? rowMatch))
                            continue;

                        BlockDirection dir = ToBlockDirection(rowMatch.Direction);
                        string key = BuildExpandedRuleKey(app, pattern);
                        if (dir == rule.BlockDirection)
                        {
                            rule.ExpandedDirections.Remove(key);
                        }
                        else
                        {
                            rule.ExpandedDirections[key] = dir;
                        }
                    }
                }
            }
        }

        internal async Task<bool> SaveFirewallOnlyRuleFromModalAsync(
            string? editingRuleId,
            string processName,
            string hostPattern,
            RuleAction action,
            string? proxyId,
            string? notes = null,
            bool lanOnly = false,
            TrafficDirection direction = TrafficDirection.Both)
        {
            try
            {
                var state = await _networkCoordinator.GetPolicyStateAsync().ConfigureAwait(false);
                var rawJson = !string.IsNullOrWhiteSpace(state.DraftPolicyJson)
                    ? state.DraftPolicyJson
                    : state.ActivePolicyJson;

                var doc = DeserializePolicyDocument(rawJson);

                var effectiveLanOnly = action != RuleAction.Block && lanOnly;
                var appTokens = SplitModalTokens(processName, "*");
                var hostTokens = SplitModalTokens(hostPattern, "*");
                if (effectiveLanOnly && !hostTokens.All(IsValidLanOnlyHostPattern))
                {
                    ModalValidationError = GetLocalizedString("Modal_LanOnlyInvalidHostMessage", "LAN-only rule cannot target a public IP or overly broad subnet. Enter '*', a local IP/CIDR, or a local domain.");
                    ShowLanOnlyInvalidHostError();
                    return false;
                }

                var routeAction = action switch
                {
                    RuleAction.Block => RouteAction.Block,
                    RuleAction.Direct => RouteAction.Direct,
                    _ => RouteAction.Proxy
                };

                var existingFirewallRules = doc.FirewallRules ?? Array.Empty<PolicyRule>();
                PolicyRule? existingEditingRule = !string.IsNullOrWhiteSpace(editingRuleId)
                    ? existingFirewallRules.FirstOrDefault(r => string.Equals(r.RuleId, editingRuleId, StringComparison.Ordinal))
                    : null;
                var updatedFirewallRules = !string.IsNullOrWhiteSpace(editingRuleId)
                    ? existingFirewallRules.Where(r => !string.Equals(r.RuleId, editingRuleId, StringComparison.Ordinal)).ToList()
                    : existingFirewallRules.ToList();

                bool usedEditingId = false;
                foreach (var appToken in appTokens)
                {
                    var cleanProcess = NormalizeModalAppToken(appToken);
                    if (!string.IsNullOrEmpty(cleanProcess) && cleanProcess != "*" && !System.IO.Path.IsPathRooted(cleanProcess))
                    {
                        cleanProcess = NormalizeModalAppToken(FirewallMonitorViewModel.ResolveProcessPath(cleanProcess, null) ?? cleanProcess);
                    }
                    var hasApp = !string.IsNullOrEmpty(cleanProcess) && cleanProcess != "*" && !string.Equals(cleanProcess, "System", StringComparison.OrdinalIgnoreCase);

                    foreach (var cleanHost in hostTokens)
                    {
                        var fwOverlap = RuleDuplicateDetector.FindPolicyRuleOverlap(
                            updatedFirewallRules,
                            hasApp ? cleanProcess : "*",
                            cleanHost,
                            routeAction,
                            effectiveLanOnly,
                            routeAction == RouteAction.Proxy ? proxyId : null,
                            direction);
                        if (fwOverlap.HasOverlap)
                        {
                            string scopeLabel = hasApp ? System.IO.Path.GetFileName(cleanProcess) : "*";
                            string candidateDisplay = effectiveLanOnly ? "LanOnly" : (routeAction == RouteAction.Block ? "Block" : "Allow");
                            string errMsg = FormatRuleOverlapMessage("FireWall", scopeLabel, cleanHost, candidateDisplay, fwOverlap);
                            ModalValidationError = errMsg;
                            RequestShowNotification?.Invoke(
                                GetLocalizedString("MainVm_FirewallRuleErrorTitle", "Firewall Rule Error"),
                                errMsg,
                                4500);
                            return false;
                        }

                        var matchKind = cleanHost == "*"
                            ? DestinationMatchKind.Any
                            : cleanHost.StartsWith("*.", StringComparison.Ordinal)
                                ? DestinationMatchKind.WildcardDomain
                                : ProxyControl.Contracts.WfpFilterPlanCompiler.TryParseEndpointOrCidr(cleanHost, out _, out byte? cidrPrefix, out _)
                                    ? (cidrPrefix.HasValue ? DestinationMatchKind.Cidr : DestinationMatchKind.ExactIp)
                                    : DestinationMatchKind.ExactDomain;

                        var ruleId = !usedEditingId && !string.IsNullOrWhiteSpace(editingRuleId)
                            ? editingRuleId!
                            : $"fw-{Guid.NewGuid():N}";
                        usedEditingId = true;

                        string? expectedFwHash = null;
                        if (hasApp)
                        {
                            expectedFwHash = ExecutableHashHelper.ComputeSha256Safe(cleanProcess);
                            if (string.IsNullOrWhiteSpace(expectedFwHash)
                                && existingEditingRule != null
                                && string.Equals(existingEditingRule.ScopeId, cleanProcess, StringComparison.OrdinalIgnoreCase))
                            {
                                expectedFwHash = existingEditingRule.ExpectedFileHashSha256;
                            }
                        }

                        updatedFirewallRules.Add(new PolicyRule(
                            RuleId: ruleId,
                            ScopeKind: hasApp ? RuleScopeKind.App : RuleScopeKind.Global,
                            ScopeId: hasApp ? cleanProcess : null,
                            MatchKind: matchKind,
                            DestinationPattern: cleanHost,
                            Decision: new RouteDecision(routeAction, routeAction == RouteAction.Proxy ? proxyId : null, effectiveLanOnly),
                            IsEnabled: true,
                            Notes: notes,
                            Direction: direction,
                            Origin: PolicyRuleOrigin.Firewall,
                            ExpectedFileHashSha256: expectedFwHash,
                            InheritToChildren: ModalInheritToChildren,
                            ExpiresAtUtc: FirewallMonitorViewModel.ComputeExpiresAtUtc(ModalExpirationMode),
                            ExpirationMode: ModalExpirationMode));
                    }
                }

                var updatedDoc = doc with
                {
                    Rules = Array.Empty<PolicyRule>(),
                    FirewallRules = updatedFirewallRules
                };
                SyncFirewallRulesToConfig(updatedDoc);
                var json = JsonSerializer.Serialize(updatedDoc, CoordinatorJsonOptions);
                var saveState = await _networkCoordinator.SaveDraftAsync(new PolicySaveRequestDto { PolicyJson = json }).ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(saveState.LastError))
                {
                    ModalValidationError = SecretSanitizer.Sanitize(saveState.LastError);
                    RequestShowNotification?.Invoke(
                        GetLocalizedString("MainVm_FirewallRuleErrorTitle", "Firewall Rule Error"),
                        saveState.LastError,
                        4000);
                    return false;
                }

                // FireWall-only changes always apply immediately at КПП 1 without blocking on a proxy core restart;
                // only explicit Proxy-routed rules trigger ApplyAndRestartAsync.
                var applyResp = routeAction == RouteAction.Proxy
                    ? await _networkCoordinator.ApplyAndRestartAsync(new PolicyApplyRestartRequestDto()).ConfigureAwait(false)
                    : await _networkCoordinator.ApplyFirewallOnlyAsync(new PolicyApplyRestartRequestDto()).ConfigureAwait(false);
                if (applyResp.State != null)
                {
                    await RunOnUiThreadAsync(() =>
                    {
                        HasPendingRestart = applyResp.State.HasPendingRestart;
                        SyncUiIndicatorsFromEnvelope(applyResp.State);
                    }).ConfigureAwait(false);
                }
                RunOnUiThreadIfAvailable(() => UpdateFirewallServiceStatusFromApplyResponse(applyResp));
                if (!applyResp.Success)
                {
                    string rawError = applyResp.ErrorMessage
                        ?? applyResp.State?.LastError
                        ?? GetLocalizedString("MainVm_FirewallApplyUnsuccessful", "Policy apply returned unsuccessful status.");
                    RequestShowNotification?.Invoke(
                        GetLocalizedString("MainVm_FirewallApplyWarningTitle", "Firewall Apply Warning"),
                        SecretSanitizer.Sanitize(rawError),
                        4000);
                }
                await FirewallMonitorVm.LoadActiveRulesAsync().ConfigureAwait(false);
                return true;
            }
            catch (Exception ex)
            {
                var sanitized = SecretSanitizer.Sanitize(ex.Message);
                ModalValidationError = sanitized;
                AppLoggerService.Instance.Warning("Firewall", $"Failed to save firewall rule: {sanitized}");
                return false;
            }
        }

        private bool FilterActiveProcess(object obj)
        {
            if (obj is not ActiveProcessInfo process) return false;
            string search = ModalProcessSearch.Trim();
            if (search.Length == 0) return true;
            return process.ProcessName.Contains(search, StringComparison.OrdinalIgnoreCase) ||
                   process.FilePath.Contains(search, StringComparison.OrdinalIgnoreCase);
        }

        internal async Task RefreshActiveProcessesAsync(CancellationToken cancellationToken = default)
        {
            try
            {
                IReadOnlyList<ActiveProcessInfo> processes = await _processCatalog
                    .GetActiveProcessesAsync(cancellationToken)
                    .ConfigureAwait(false);

                await RunOnUiThreadAsync(() =>
                {
                    ActiveProcesses.Clear();
                    foreach (var process in processes) ActiveProcesses.Add(process);
                    ActiveProcessesView.Refresh();
                });
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                // Cancelled refresh.
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Debug("Processes", SecretSanitizer.Sanitize($"Refresh active processes warning: {ex.Message}"));
            }
        }

        private void BrowseExeFile()
        {
            var dialog = new Microsoft.Win32.OpenFileDialog
            {
                Filter = "Executable Files (*.exe)|*.exe",
                Title = "Select Application"
            };
            if (dialog.ShowDialog() == true)
            {
                ModalProcessName = NormalizeModalAppToken(dialog.FileName);
                _modalIcon = IconHelper.GetIconByProcessName(ModalProcessName);
                OnPropertyChanged(nameof(ModalProcessName));
            }
        }

        private void BrowseShortcutFile()
        {
            var dialog = new Microsoft.Win32.OpenFileDialog
            {
                Filter = "Shortcut Files (*.lnk)|*.lnk",
                Title = "Select Shortcut"
            };
            if (dialog.ShowDialog() == true)
            {
                var targetExe = TryResolveShortcutTargetExe(dialog.FileName);
                if (!string.IsNullOrEmpty(targetExe))
                {
                    ModalProcessName = targetExe;
                    _modalIcon = IconHelper.GetIconByProcessName(ModalProcessName);
                    OnPropertyChanged(nameof(ModalProcessName));
                }
            }
        }

        private void BrowseAppFile()
        {
            var dialog = new Microsoft.Win32.OpenFileDialog
            {
                Filter = "Applications|*.exe;*.lnk|Executable Files (*.exe)|*.exe|Shortcut Files (*.lnk)|*.lnk",
                Title = "Select Application or Shortcut"
            };
            if (dialog.ShowDialog() == true)
            {
                if (dialog.FileName.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
                {
                    var targetExe = TryResolveShortcutTargetExe(dialog.FileName);
                    if (!string.IsNullOrEmpty(targetExe))
                    {
                        ModalProcessName = targetExe;
                    }
                }
                else
                {
                    ModalProcessName = NormalizeModalAppToken(dialog.FileName);
                }
                _modalIcon = IconHelper.GetIconByProcessName(ModalProcessName);
                OnPropertyChanged(nameof(ModalProcessName));
            }
        }

        private bool _isCheckingAllProxies;
        public bool IsCheckingAllProxies
        {
            get => _isCheckingAllProxies;
            set { _isCheckingAllProxies = value; OnPropertyChanged(); OnPropertyChanged(nameof(IsAnyProxyCheckRunning)); OnPropertyChanged(nameof(PingAllButtonText)); }
        }

        public string PingAllButtonText => _isCheckingAllProxies
            ? GetLocalizedString("Proxies_CheckingButton", "Checking...")
            : GetLocalizedString("Proxies_PingAllAction", "Ping All");

        private List<ProxyItem> GetCheckableProxies(IReadOnlyList<ProxyItem>? explicitProxies = null)
        {
            IEnumerable<ProxyItem> source = explicitProxies ?? (IEnumerable<ProxyItem>)Proxies;
            var result = new List<ProxyItem>();
            foreach (var p in source)
            {
                if (p.IsSubscription)
                {
                    result.AddRange(p.SubscriptionServers);
                }
                else
                {
                    result.Add(p);
                }
            }
            return result;
        }

        internal async Task CheckAllProxies(IReadOnlyList<ProxyItem>? proxies = null)
        {
            if (_isCheckingAllProxies) return;
            var proxyList = GetCheckableProxies(proxies);
            if (proxyList.Count == 0)
            {
                ShowMessage(
                    GetLocalizedString("Proxies_PingAllAction", "Ping All"),
                    GetLocalizedString("Proxies_NoProxiesFound", "No proxies found in the list. Please add proxies first."));
                return;
            }

            IsCheckingAllProxies = true;
            try
            {
                RunOnUiThreadIfAvailable(() =>
                {
                    foreach (var proxy in proxyList)
                    {
                        proxy.Status = "Checking...";
                    }
                });

                var online = new bool[proxyList.Count];

                // Phase 1: availability and TCP ping are lightweight, so check
                // several proxies concurrently and populate their status quickly.
                using (var semaphore = new SemaphoreSlim(6))
                {
                    var quickChecks = proxyList.Select(async (proxy, index) =>
                    {
                        await semaphore.WaitAsync();
                        try
                        {
                            if (!string.IsNullOrEmpty(proxy.SubscriptionId))
                            {
                                var (ok, pingMs) = await ProbeSubscriptionServerTcpAsync(proxy).ConfigureAwait(false);
                                online[index] = false; // Subscription endpoints (VLESS/VMess/Trojan/SS) don't run HTTP proxy speed probes
                                RunOnUiThreadIfAvailable(() =>
                                {
                                    proxy.Status = ok ? "Online" : "Offline";
                                    proxy.PingMs = pingMs;
                                    proxy.SpeedMBps = 0;
                                    proxy.IsSpeedChecking = false;
                                });
                                return;
                            }

                            var result = await _proxyService.CheckProxy(proxy, measureSpeed: false);
                            online[index] = result.IsSuccess;
                            RunOnUiThreadIfAvailable(() =>
                            {
                                proxy.Status = result.IsSuccess ? "Online" : "Offline";
                                proxy.PingMs = result.Ping;
                                if (!string.IsNullOrEmpty(result.CountryCode))
                                    proxy.CountryCode = result.CountryCode;
                                if (!result.IsSuccess)
                                {
                                    proxy.SpeedMBps = 0;
                                    proxy.IsSpeedChecking = false;
                                }
                            });
                        }
                        catch (Exception ex)
                        {
                            RunOnUiThreadIfAvailable(() =>
                            {
                                proxy.Status = "Offline";
                                proxy.SpeedMBps = 0;
                                proxy.IsSpeedChecking = false;
                            });
                            AppLoggerService.Instance.Error(
                                "ProxyCheck",
                                SecretSanitizer.Sanitize($"Could not check {proxy.Endpoint}: {ex.Message}", GetKnownSubscriptionUrls(proxy.SubscriptionUrl)));
                        }
                        finally
                        {
                            semaphore.Release();
                        }
                    });

                    await Task.WhenAll(quickChecks);
                }

                // Phase 2: throughput tests are deliberately sequential. Running
                // them in parallel would make the proxies compete for bandwidth.
                for (int i = 0; i < proxyList.Count; i++)
                {
                    if (!online[i]) continue;

                    var proxy = proxyList[i];
                    double speed = await _proxyService.MeasureProxySpeedAsync(proxy);
                    RunOnUiThreadIfAvailable(() =>
                    {
                        proxy.SpeedMBps = speed;
                        proxy.IsSpeedChecking = false;
                    });
                }
            }
            finally
            {
                IsCheckingAllProxies = false;
                RunOnUiThreadIfAvailable(() =>
                {
                    foreach (var proxy in proxyList)
                        proxy.IsSpeedChecking = false;
                });
            }
        }

        private bool FilterRules(object obj)
        {
            if (string.IsNullOrWhiteSpace(SearchText)) return true;
            if (obj is TrafficRule rule) { string search = SearchText.ToLower(); return rule.GroupName.ToLower().Contains(search) || rule.TargetApps.Any(a => a.ToLower().Contains(search)) || rule.TargetHosts.Any(h => h.ToLower().Contains(search)); }
            return false;
        }

        private bool FilterConnectionLog(object obj)
        {
            if (obj is not ConnectionLog log) return false;
            if (FeedProcessFilterHelper.MatchesHiddenProcess(_hiddenProcessSet, log.ProcessName, log.ProcessPath)) return false;
            if (ShowWfpBlockedOnly && !log.IsWfpBlocked) return false;
            if (!MatchesTypeFilter(log.Type.ToString(), LogTypeFilter)) return false;
            if (!MatchesResultCategory(log.Result, LogResultFilter)) return false;
            if (!WfpPathAndEndpointHelper.MatchesDirectionFilter(log.Direction, LogDirectionFilter)) return false;

            if (UseAdvancedLogFilters)
            {
                bool matchesAdvanced = MatchesText(log.ProcessName, LogProcessFilter)
                    && MatchesText(log.Host, LogHostFilter)
                    && MatchesText(log.Result, LogResultTextFilter)
                    && MatchesText(log.CountryFlagUrl, LogCountryFilter);
                if (!matchesAdvanced) return false;
            }

            return MatchesAny(LogSearchText, log.ProcessName, log.Host, log.Result, log.TypeStr, log.DirectionStr, log.CountryFlagUrl, log.BlockReason);
        }

        private bool FilterMonitoredProcess(object obj)
        {
            if (obj is not ProcessTrafficData proc) return false;
            if (FeedProcessFilterHelper.MatchesHiddenProcess(_hiddenProcessSet, proc.ProcessName, proc.ProcessPath)) return false;
            if (string.IsNullOrWhiteSpace(MonitorSearchText)) return true;

            if (MatchesAny(MonitorSearchText, proc.ProcessName, proc.ProcessPath)) return true;

            if (proc.Connections != null)
            {
                int count = proc.Connections.Count;
                int start = Math.Max(0, count - 200);
                for (int i = count - 1; i >= start; i--)
                {
                    var item = proc.Connections[i];
                    if (MatchesAny(MonitorSearchText, item.Host, item.ResolvedDomain, item.HostDisplay, item.Status, item.Details, item.Type.ToString()))
                    {
                        return true;
                    }
                }
            }

            return false;
        }

        private bool FilterMonitorConnection(object obj)
        {
            if (obj is not ConnectionHistoryItem item) return false;
            if (FeedProcessFilterHelper.MatchesHiddenProcess(_hiddenProcessSet, item.ProcessName, item.ProcessPath)) return false;
            if (!MatchesTypeFilter(item.Type.ToString(), MonitorTypeFilter)) return false;
            if (!MatchesResultCategory(item.Status, MonitorResultFilter)) return false;

            if (UseAdvancedLogFilters)
            {
                bool matchesAdvanced = MatchesText(item.ProcessName, MonitorProcessFilter)
                    && MatchesText(item.Host, MonitorHostFilter)
                    && MatchesText(item.Status, MonitorStatusFilter)
                    && MatchesText(item.Details, MonitorDetailsFilter)
                    && MatchesText(item.FlagUrl, MonitorCountryFilter);
                if (!matchesAdvanced) return false;
            }

            return MatchesAny(MonitorSearchText, item.ProcessName, item.Host, item.ResolvedDomain, item.HostDisplay, item.Status, item.Details, item.Type.ToString(), item.FlagUrl);
        }

        private static bool MatchesText(string? value, string? filter)
        {
            return string.IsNullOrWhiteSpace(filter)
                || (value?.IndexOf(filter.Trim(), StringComparison.OrdinalIgnoreCase) ?? -1) >= 0;
        }

        private static bool MatchesAny(string? filter, params string?[] values)
        {
            return string.IsNullOrWhiteSpace(filter) || values.Any(value => MatchesText(value, filter));
        }

        private static bool MatchesTypeFilter(string type, string selectedType)
        {
            return selectedType == "All" || string.Equals(type, selectedType, StringComparison.OrdinalIgnoreCase);
        }

        private static bool MatchesResultCategory(string? value, string selectedResult)
        {
            if (selectedResult == "All") return true;
            if (string.IsNullOrWhiteSpace(value)) return false;

            return selectedResult switch
            {
                "Proxy" => value.IndexOf("proxy", StringComparison.OrdinalIgnoreCase) >= 0,
                "Direct" => value.IndexOf("direct", StringComparison.OrdinalIgnoreCase) >= 0,
                "Blocked" => value.IndexOf("block", StringComparison.OrdinalIgnoreCase) >= 0,
                _ => true
            };
        }

        private void ScheduleConnectionLogFilterRefresh()
        {
            int delayMs = LogFilterDebounceDelayMs;
            if (delayMs <= 0)
            {
                RefreshConnectionLogFilters();
                return;
            }

            _logFilterDebounceCts?.Cancel();
            _logFilterDebounceCts?.Dispose();
            var cts = new CancellationTokenSource();
            _logFilterDebounceCts = cts;
            CancellationToken token = cts.Token;

            _ = Task.Delay(delayMs, token).ContinueWith(t =>
            {
                if (t.IsCanceled || token.IsCancellationRequested) return;
                RunOnUiThreadIfAvailable(RefreshConnectionLogFilters);
            }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        }

        private void RefreshConnectionLogFilters()
        {
            _logFilterDebounceCts?.Cancel();
            ConnectionLogFilterRefreshCount++;
            LogsView?.Refresh();
            MonitoredProcessesView?.Refresh();
            MonitorConnectionsView?.Refresh();
        }

        private void UpdateMonitorConnectionsView()
        {
            MonitorConnectionsView = CollectionViewSource.GetDefaultView(_selectedMonitorProcess?.Connections ?? _emptyMonitorConnections);
            if (!ReferenceEquals(MonitorConnectionsView.Filter, (Predicate<object>)FilterMonitorConnection))
            {
                MonitorConnectionsView.Filter = FilterMonitorConnection;
            }
            else
            {
                MonitorConnectionsView.Refresh();
            }
            OnPropertyChanged(nameof(MonitorConnectionsView));
        }

        private void ClearLogFilters()
        {
            LogSearchText = "";
            LogTypeFilter = "All";
            LogResultFilter = "All";
            LogDirectionFilter = "All";
            ShowWfpBlockedOnly = false;
            LogProcessFilter = "";
            LogHostFilter = "";
            LogResultTextFilter = "";
            LogCountryFilter = "";
        }

        public IReadOnlyList<FirewallMode> FirewallModes { get; } = new[]
        {
            FirewallMode.Normal,
            FirewallMode.Minimal,
            FirewallMode.AllowOutgoing,
            FirewallMode.BlockAll,
            FirewallMode.Disabled
        };

        private bool _allowLocalTraffic;
        public bool AllowLocalTraffic
        {
            get => _allowLocalTraffic;
            set
            {
                if (_allowLocalTraffic == value) return;
                _allowLocalTraffic = value;
                _config.AllowLocalTraffic = value;
                OnPropertyChanged();
                RequestSaveSettings();
                var (applySeq, applyToken) = BeginFirewallModeApply();
                LastFirewallSettingsApplyTask = ApplyFirewallSettingsCoreAsync(
                    targetMode: _selectedFirewallMode,
                    firewallOnly: true,
                    rollbackMode: null,
                    syncUiConfigBeforeApply: true,
                    notifyOnSuccess: true,
                    notifyOnError: true,
                    applySeq: applySeq,
                    cancellationToken: applyToken);
            }
        }

        public bool AllowDirectRulesInProxyOnlyMode
        {
            get => _config.AllowDirectRulesInProxyOnlyMode;
            set
            {
                if (_config.AllowDirectRulesInProxyOnlyMode == value) return;
                _config.AllowDirectRulesInProxyOnlyMode = value;
                OnPropertyChanged();
                RequestSaveSettings();
                var (applySeq, applyToken) = BeginFirewallModeApply();
                LastFirewallSettingsApplyTask = ApplyFirewallSettingsCoreAsync(
                    targetMode: _selectedFirewallMode,
                    firewallOnly: true,
                    rollbackMode: null,
                    syncUiConfigBeforeApply: true,
                    notifyOnSuccess: true,
                    notifyOnError: true,
                    applySeq: applySeq,
                    cancellationToken: applyToken);
            }
        }

        private CancellationTokenSource? _firewallModeApplyCts;
        private long _firewallModeApplySeq;

        private (long Seq, CancellationToken Token) BeginFirewallModeApply()
        {
            var nextCts = new CancellationTokenSource();
            UiPolicySynchronizer.CancelAndDisposeCts(ref _firewallModeApplyCts, nextCts);
            long seq = Interlocked.Increment(ref _firewallModeApplySeq);
            return (seq, nextCts.Token);
        }

        internal Task? LastFirewallSettingsApplyTask { get; private set; }

        private FirewallMode _selectedFirewallMode = FirewallMode.Normal;
        public FirewallMode SelectedFirewallMode
        {
            get => _selectedFirewallMode;
            set
            {
                if (_selectedFirewallMode == value) return;
                FirewallMode previousMode = _selectedFirewallMode;
                _selectedFirewallMode = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(ProxyStatusText));
                OnPropertyChanged(nameof(IsNetworkRestrictedByFirewall));
                OnPropertyChanged(nameof(ProxyStatusColor));
                FirewallMonitorVm?.SetSelectedProtectionModeWithoutCallback(value.ToString());
                bool requiresCoreRestart = IsProxyRunning
                    && (value is FirewallMode.Disabled or FirewallMode.BlockAll
                        || previousMode is FirewallMode.Disabled or FirewallMode.BlockAll);
                var (applySeq, applyToken) = BeginFirewallModeApply();
                LastFirewallSettingsApplyTask = ApplyFirewallSettingsCoreAsync(
                    targetMode: value,
                    firewallOnly: !requiresCoreRestart,
                    rollbackMode: previousMode,
                    syncUiConfigBeforeApply: false,
                    notifyOnSuccess: true,
                    notifyOnError: true,
                    applySeq: applySeq,
                    cancellationToken: applyToken);
            }
        }

        internal void SetSelectedFirewallModeWithoutApply(FirewallMode mode)
        {
            if (_selectedFirewallMode != mode)
            {
                _selectedFirewallMode = mode;
                OnPropertyChanged(nameof(SelectedFirewallMode));
                OnPropertyChanged(nameof(ProxyStatusText));
                OnPropertyChanged(nameof(IsNetworkRestrictedByFirewall));
                OnPropertyChanged(nameof(ProxyStatusColor));
            }
            FirewallMonitorVm?.SetSelectedProtectionModeWithoutCallback(mode.ToString());
        }

        private bool _allowSystemDhcp;
        public bool AllowSystemDhcp
        {
            get => _allowSystemDhcp;
            set { if (_allowSystemDhcp != value) { _allowSystemDhcp = value; OnPropertyChanged(); } }
        }

        private bool _allowSystemDns;
        public bool AllowSystemDns
        {
            get => _allowSystemDns;
            set { if (_allowSystemDns != value) { _allowSystemDns = value; OnPropertyChanged(); } }
        }

        public IReadOnlyList<HostsProtectionPolicy> HostsPolicies { get; } = new[]
        {
            HostsProtectionPolicy.NotifyOnly,
            HostsProtectionPolicy.RestoreBaseline
        };

        private HostsProtectionPolicy _selectedHostsPolicy = HostsProtectionPolicy.NotifyOnly;
        public HostsProtectionPolicy SelectedHostsPolicy
        {
            get => _selectedHostsPolicy;
            set
            {
                if (_selectedHostsPolicy == value) return;
                _selectedHostsPolicy = value;
                OnPropertyChanged();
                _ = SetHostsPolicyAsync(value);
            }
        }

        private string _hostsStatusText = "Unknown";
        public string HostsStatusText
        {
            get => _hostsStatusText;
            set { _hostsStatusText = value; OnPropertyChanged(); }
        }

        private bool _isHostsLocked;
        public bool IsHostsLocked
        {
            get => _isHostsLocked;
            private set
            {
                if (_isHostsLocked == value) return;
                _isHostsLocked = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(CanTemporaryUnlockHosts));
                OnPropertyChanged(nameof(CanRelockHosts));
            }
        }

        private bool _isHostsTemporarilyUnlocked;
        public bool IsHostsTemporarilyUnlocked
        {
            get => _isHostsTemporarilyUnlocked;
            private set
            {
                if (_isHostsTemporarilyUnlocked == value) return;
                _isHostsTemporarilyUnlocked = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(CanTemporaryUnlockHosts));
                OnPropertyChanged(nameof(CanRelockHosts));
            }
        }

        private bool _hostsMatchesBaseline;
        public bool HostsMatchesBaseline
        {
            get => _hostsMatchesBaseline;
            private set { if (_hostsMatchesBaseline != value) { _hostsMatchesBaseline = value; OnPropertyChanged(); } }
        }

        private bool _hostsHasApprovedBaseline;
        public bool HostsHasApprovedBaseline
        {
            get => _hostsHasApprovedBaseline;
            private set { if (_hostsHasApprovedBaseline != value) { _hostsHasApprovedBaseline = value; OnPropertyChanged(); } }
        }

        private bool _hostsHasConflict;
        public bool HostsHasConflict
        {
            get => _hostsHasConflict;
            private set { if (_hostsHasConflict != value) { _hostsHasConflict = value; OnPropertyChanged(); } }
        }

        public string HostsConflictText => GetLocalizedString(
            "Loc_Settings_HostsConflictWarning",
            "External hosts conflict detected — check history or restore baseline.");

        private bool _isHostsServiceAvailable;

        public bool CanTemporaryUnlockHosts =>
            _isHostsServiceAvailable && !_isHostsTemporarilyUnlocked && _isHostsLocked;

        public bool CanRelockHosts =>
            _isHostsServiceAvailable && (_isHostsTemporarilyUnlocked || (!_isHostsLocked && _selectedHostsPolicy == HostsProtectionPolicy.RestoreBaseline && _hostsHasApprovedBaseline));

        public ObservableCollection<HostsHistoryEntryViewModel> HostsHistory { get; } = new();

        public bool HasHostsHistory => HostsHistory.Count > 0;

        private readonly HashSet<string> _seenHostsHistoryKeys = new(StringComparer.Ordinal);
        private bool _hostsHistorySeeded;
        private CancellationTokenSource? _hostsPollCts;

        private string _firewallServiceStatusText = GetLocalizedString("MainVm_NotChecked", "Not checked");
        public string FirewallServiceStatusText
        {
            get => _firewallServiceStatusText;
            set
            {
                _firewallServiceStatusText = value;
                OnPropertyChanged();
                var runningLabel = GetLocalizedString("Fw_ServiceRunningStatus", "Running");
                var isRunning = string.Equals(value, runningLabel, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(value, "Running", StringComparison.OrdinalIgnoreCase);
                FirewallMonitorVm?.UpdateFirewallServiceStatus(isRunning, value ?? string.Empty);
            }
        }

        public bool KeepWfpOnExit
        {
            get => _config.KeepWfpOnExit;
            set
            {
                if (_config.KeepWfpOnExit == value) return;
                _config.KeepWfpOnExit = value;
                OnPropertyChanged();
                RequestSaveSettings();
            }
        }

        public bool AskWfpOnExit
        {
            get => _config.AskWfpOnExit;
            set
            {
                if (_config.AskWfpOnExit == value) return;
                _config.AskWfpOnExit = value;
                OnPropertyChanged();
                RequestSaveSettings();
            }
        }

        private static FirewallProtectionMode MapToProtectionMode(FirewallMode mode) =>
            UiPolicySynchronizer.MapToProtectionMode(mode);

        private static FirewallMode MapToFirewallMode(FirewallProtectionMode mode) =>
            UiPolicySynchronizer.MapToFirewallMode(mode);

        internal Task ApplyFirewallSettingsAsync(bool firewallOnly = false, FirewallMode? rollbackMode = null, CancellationToken cancellationToken = default) =>
            ApplyFirewallSettingsCoreAsync(
                targetMode: SelectedFirewallMode,
                firewallOnly: firewallOnly,
                rollbackMode: rollbackMode,
                syncUiConfigBeforeApply: false,
                notifyOnSuccess: true,
                notifyOnError: true,
                cancellationToken: cancellationToken);

        private static bool IsFirewallServiceMissingOrUnavailable(string? errorText)
        {
            if (string.IsNullOrWhiteSpace(errorText))
                return false;

            return errorText.Contains("ServiceNotInstalled", StringComparison.OrdinalIgnoreCase)
                || errorText.Contains("not installed", StringComparison.OrdinalIgnoreCase)
                || errorText.Contains("does not exist", StringComparison.OrdinalIgnoreCase)
                || errorText.Contains("1060", StringComparison.OrdinalIgnoreCase)
                || errorText.Contains("не установлена", StringComparison.OrdinalIgnoreCase)
                || errorText.Contains("не найдена", StringComparison.OrdinalIgnoreCase)
                || errorText.Contains("не запущена", StringComparison.OrdinalIgnoreCase)
                || errorText.Contains("не отвечает", StringComparison.OrdinalIgnoreCase)
                || errorText.Contains("offline", StringComparison.OrdinalIgnoreCase)
                || errorText.Contains("unavailable", StringComparison.OrdinalIgnoreCase)
                || errorText.Contains("pipe", StringComparison.OrdinalIgnoreCase);
        }

        private async Task<(bool Success, string ErrorMessage)> ApplyFirewallSettingsCoreAsync(
            FirewallMode targetMode,
            bool firewallOnly,
            FirewallMode? rollbackMode,
            bool syncUiConfigBeforeApply,
            bool notifyOnSuccess,
            bool notifyOnError,
            long? applySeq = null,
            CancellationToken cancellationToken = default)
        {
            bool IsLatestApply() => !applySeq.HasValue || applySeq.Value == Volatile.Read(ref _firewallModeApplySeq);

            // Snapshot UI state on caller thread before awaiting so ThreadPool continuations never touch UI collections
            AppConfig? runtimeConfigSnapshot = syncUiConfigBeforeApply ? CreateRuntimeConfig() : null;
            List<ProxyItem>? proxiesSnapshot = syncUiConfigBeforeApply ? Proxies.ToList() : null;
            bool allowDhcpSnapshot = AllowSystemDhcp;
            bool allowDnsSnapshot = AllowSystemDns;

            PolicyDocument? savedDraft = null;
            SetTrayFirewallBusy(true);
            try
            {
                cancellationToken.ThrowIfCancellationRequested();
                PolicyApplyResponseDto applyResult;
                await _policyDraftSyncGate.WaitAsync(cancellationToken).ConfigureAwait(false);
                try
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    PolicyStateEnvelopeDto state = await _networkCoordinator.GetPolicyStateAsync(cancellationToken).ConfigureAwait(false);
                    PolicyDocument baseDoc = DeserializePolicyDocument(state.DraftPolicyJson, state.ActivePolicyJson);

                    PolicyDocument preparedDoc = syncUiConfigBeforeApply && runtimeConfigSnapshot != null && proxiesSnapshot != null
                        ? BuildPolicyDocumentFromUi(baseDoc, runtimeConfigSnapshot, proxiesSnapshot)
                        : baseDoc;

                    if (!syncUiConfigBeforeApply)
                    {
                        var mergedExceptions = (preparedDoc.EnabledSystemExceptions ?? Array.Empty<FirewallSystemException>())
                            .Where(e => e is not (FirewallSystemException.Dhcp or FirewallSystemException.Dns))
                            .ToList();
                        if (allowDhcpSnapshot) mergedExceptions.Add(FirewallSystemException.Dhcp);
                        if (allowDnsSnapshot) mergedExceptions.Add(FirewallSystemException.Dns);

                        preparedDoc = preparedDoc with
                        {
                            EnabledSystemExceptions = mergedExceptions
                        };
                    }

                    preparedDoc = preparedDoc with
                    {
                        ProtectionMode = MapToProtectionMode(targetMode)
                    };

                    await _networkCoordinator.SaveDraftAsync(
                        new PolicySaveRequestDto { PolicyJson = JsonSerializer.Serialize(preparedDoc, CoordinatorJsonOptions) },
                        cancellationToken: cancellationToken).ConfigureAwait(false);
                    savedDraft = preparedDoc;

                    applyResult = firewallOnly
                        ? await _networkCoordinator.ApplyFirewallOnlyAsync(cancellationToken: cancellationToken).ConfigureAwait(false)
                        : await _networkCoordinator.ApplyAndRestartAsync(cancellationToken: cancellationToken).ConfigureAwait(false);

                    if (!applyResult.Success && rollbackMode.HasValue && IsLatestApply() && !cancellationToken.IsCancellationRequested
                        && !(targetMode == FirewallMode.Disabled && (!FirewallMonitorVm.IsFirewallServiceRunning || IsFirewallServiceMissingOrUnavailable(applyResult.ErrorMessage))))
                    {
                        await TryRollbackDraftProtectionModeAsync(preparedDoc, rollbackMode.Value, cancellationToken).ConfigureAwait(false);
                    }
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception) when (rollbackMode.HasValue && IsLatestApply() && !cancellationToken.IsCancellationRequested)
                {
                    if (savedDraft != null)
                    {
                        await TryRollbackDraftProtectionModeAsync(savedDraft, rollbackMode.Value, CancellationToken.None).ConfigureAwait(false);
                    }
                    throw;
                }
                finally
                {
                    _policyDraftSyncGate.Release();
                }

                if (!IsLatestApply() || cancellationToken.IsCancellationRequested)
                {
                    return (false, string.Empty);
                }

                string safeErr = applyResult.Success
                    ? string.Empty
                    : SecretSanitizer.Sanitize(applyResult.ErrorMessage ?? applyResult.ErrorCode.ToString());

                if (applyResult.Success)
                {
                    _appLogger.LogFirewallAudit(
                        "FirewallMode",
                        $"ProtectionMode applied: {targetMode} (firewallOnly={firewallOnly}, previous={rollbackMode?.ToString() ?? "n/a"})");
                }
                else
                {
                    _appLogger.LogFirewallAudit(
                        "FirewallMode",
                        $"ProtectionMode apply failed for {targetMode} (rolled back to {rollbackMode?.ToString() ?? "n/a"}): {safeErr}",
                        LogLevel.Warning);
                }

                await RunOnUiThreadAsync(() =>
                {
                    if (!IsLatestApply() || cancellationToken.IsCancellationRequested)
                    {
                        return;
                    }
                    if (applyResult.State != null)
                    {
                        HasPendingRestart = applyResult.State.HasPendingRestart;
                        if (applyResult.Success)
                        {
                            SyncUiIndicatorsFromEnvelope(applyResult.State);
                        }
                    }
                    bool disableWithoutService = targetMode == FirewallMode.Disabled
                        && !applyResult.Success
                        && (!FirewallMonitorVm.IsFirewallServiceRunning || IsFirewallServiceMissingOrUnavailable(safeErr));

                    if (disableWithoutService)
                    {
                        SetSelectedFirewallModeWithoutApply(FirewallMode.Disabled);
                        RequestSaveSettings();
                    }
                    else if (!applyResult.Success && rollbackMode.HasValue)
                    {
                        SetSelectedFirewallModeWithoutApply(rollbackMode.Value);
                    }
                    UpdateFirewallServiceStatusFromApplyResponse(applyResult);
                    if (applyResult.Success && notifyOnSuccess)
                    {
                        RequestShowNotification?.Invoke(
                            GetLocalizedString("MainVm_FirewallTitle", "Firewall"),
                            string.Format(
                                System.Globalization.CultureInfo.CurrentUICulture,
                                GetLocalizedString("MainVm_FirewallModeAppliedFormat", "Mode applied: {0}"),
                                targetMode),
                            0);
                    }
                    else if (disableWithoutService && notifyOnSuccess)
                    {
                        RequestShowNotification?.Invoke(
                            GetLocalizedString("MainVm_FirewallTitle", "Firewall"),
                            GetLocalizedString("MainVm_FirewallDisabledOffline", "FireWall disabled (service is not installed or unavailable)."),
                            0);
                    }
                    else if (!applyResult.Success && notifyOnError)
                    {
                        RequestShowNotification?.Invoke(
                            GetLocalizedString("MainVm_FirewallErrorTitle", "Firewall Error"),
                            string.IsNullOrWhiteSpace(safeErr) ? GetLocalizedString("MainVm_FirewallApplyFailed", "Apply failed") : safeErr,
                            0);
                    }
                }).ConfigureAwait(false);

                return (applyResult.Success, safeErr);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                AppLoggerService.Instance.Debug("Firewall", $"Firewall mode apply cancelled ({targetMode}).");
                return (false, string.Empty);
            }
            catch (Exception ex)
            {
                if (rollbackMode.HasValue && IsLatestApply() && !cancellationToken.IsCancellationRequested)
                {
                    await RunOnUiThreadAsync(() => SetSelectedFirewallModeWithoutApply(rollbackMode.Value)).ConfigureAwait(false);
                }
                string sanitized = SecretSanitizer.Sanitize(ex.Message);
                _appLogger.LogFirewallAudit("FirewallMode", $"Failed to apply firewall settings ({targetMode}): {sanitized}", LogLevel.Warning);
                if (notifyOnError)
                {
                    await RunOnUiThreadAsync(() =>
                        RequestShowNotification?.Invoke(
                            GetLocalizedString("MainVm_FirewallErrorTitle", "Firewall Error"),
                            sanitized,
                            0)).ConfigureAwait(false);
                }
                return (false, sanitized);
            }
            finally
            {
                SetTrayFirewallBusy(false);
            }
        }

        private async Task TryRollbackDraftProtectionModeAsync(
            PolicyDocument preparedDoc,
            FirewallMode rollbackMode,
            CancellationToken cancellationToken)
        {
            try
            {
                PolicyDocument rolledBackDraft = preparedDoc with
                {
                    ProtectionMode = MapToProtectionMode(rollbackMode)
                };
                await _networkCoordinator.SaveDraftAsync(
                    new PolicySaveRequestDto { PolicyJson = JsonSerializer.Serialize(rolledBackDraft, CoordinatorJsonOptions) },
                    cancellationToken: cancellationToken).ConfigureAwait(false);
            }
            catch (Exception rollbackEx)
            {
                AppLoggerService.Instance.Warning("Firewall", SecretSanitizer.Sanitize($"Failed to roll back coordinator draft mode: {rollbackEx.Message}"));
            }
        }

        internal async Task ManageFirewallServiceAsync(bool register, CancellationToken cancellationToken = default)
        {
            if (register)
            {
                await EnableFirewallServiceFromUiAsync(cancellationToken).ConfigureAwait(false);
                return;
            }

            try
            {
                bool hadActiveTunnel = _isProxyRunning || _isTunMode || IsTunMode || _tunService.IsRunning;
                bool hadManagedDnsOrTunnel = hadActiveTunnel || _dnsProxyService.IsRunning;
                bool hasActivePolicy = _networkCoordinator.HasActivePolicy;
                _proxyService.Stop();
                _dnsProxyService.Stop();
                if (_tunService.IsRunning || IsTunMode)
                {
                    try
                    {
                        await _tunService.StopAsync().ConfigureAwait(false);
                    }
                    catch (Exception tunEx)
                    {
                        AppLoggerService.Instance.Warning("TUN", SecretSanitizer.Sanitize($"TUN stop warning during firewall service removal: {tunEx.Message}"));
                    }
                }

                if (hadActiveTunnel || hasActivePolicy)
                {
                    try
                    {
                        await _networkCoordinator.StopProtectionAsync(new ProtectionStopRequestDto
                        {
                            KeepWfpPolicy = false,
                            FullCleanup = false
                        }, cancellationToken: cancellationToken).ConfigureAwait(false);
                    }
                    catch (Exception stopEx)
                    {
                        AppLoggerService.Instance.Warning("Firewall", SecretSanitizer.Sanitize($"Coordinator stop warning during firewall service removal: {stopEx.Message}"));
                    }
                }

                _lifecycleOps.StopOrphanedManagedProcesses();
                _lifecycleOps.RestoreSystemProxy();
                if (hadManagedDnsOrTunnel && _lifecycleOps.IsAdministrator)
                {
                    _lifecycleOps.RestoreSystemDnsIfManagedByProxyControl();
                    _lifecycleOps.FlushSystemDnsCache();
                }

                await _lifecycleOps.RemoveTunAdaptersAsync().ConfigureAwait(false);
                int exitCode = await _lifecycleOps.UnregisterFirewallServiceAsync(cancellationToken).ConfigureAwait(false);
                var removedStatus = exitCode == 0
                    ? GetLocalizedString("Loc_Cleanup_RemovedStatus", "Removed")
                    : string.Format(
                        System.Globalization.CultureInfo.CurrentUICulture,
                        GetLocalizedString("MainVm_ExitCodeFormat", "Exit code {0}"),
                        exitCode);
                await RunOnUiThreadAsync(() =>
                {
                    if (_isProxyRunning || _isTunMode)
                    {
                        _isProxyRunning = false;
                        _isTunMode = false;
                        _config.IsTunMode = false;
                        OnPropertyChanged(nameof(IsProxyRunning));
                        OnPropertyChanged(nameof(IsProxyRunningToggle));
                        OnPropertyChanged(nameof(ToggleProxyMenuText));
                        OnPropertyChanged(nameof(ProxyStatusText));
                        OnPropertyChanged(nameof(ProxyStatusColor));
                        OnPropertyChanged(nameof(IsTunMode));
                        OnPropertyChanged(nameof(TunModeStatus));
                    }
                    FirewallServiceStatusText = removedStatus;
                }).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                AppLoggerService.Instance.Debug("Firewall", "Service removal cancelled.");
            }
            catch (Exception ex)
            {
                var sanitized = SecretSanitizer.Sanitize(ex.Message);
                await RunOnUiThreadAsync(() => FirewallServiceStatusText = sanitized).ConfigureAwait(false);
                AppLoggerService.Instance.Warning("Firewall", $"Service removal failed: {sanitized}");
            }
        }

        internal Func<string, string?>? EssentialExecutableResolverForTest { get; set; }
        internal IReadOnlyList<string> LastMissingEssentialBinaries { get; private set; } = Array.Empty<string>();

        internal Task AllowFirewallEssentialsAsync() => AllowFirewallEssentialsAsync(CancellationToken.None);

        internal async Task AllowFirewallEssentialsAsync(CancellationToken cancellationToken)
        {
            var missingBinaries = new List<string>();
            var essentialTargets = new (string RuleId, string ExeName)[]
            {
                (EssentialRuleConventions.ProxyControlRuleId, "ProxyControl.exe"),
                (EssentialRuleConventions.SingBoxRuleId, "sing-box.exe"),
                (EssentialRuleConventions.XrayRuleId, "xray.exe")
            };

            var resolvedEssentials = new List<(string RuleId, string ExePath)>();
            foreach (var (ruleId, exeName) in essentialTargets)
            {
                string? resolvedPath = ResolveEssentialExecutablePath(exeName);
                if (resolvedPath != null)
                {
                    resolvedEssentials.Add((ruleId, resolvedPath));
                }
                else
                {
                    missingBinaries.Add(exeName);
                }
            }
            LastMissingEssentialBinaries = missingBinaries;

            if (missingBinaries.Count > 0)
            {
                AppLoggerService.Instance.Warning("Firewall", $"Allow Essentials skipped missing binary/binaries: {string.Join(", ", missingBinaries)}");
            }

            PolicyDocument updated;
            PolicyApplyResponseDto applyResp;
            await _policyDraftSyncGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                PolicyStateEnvelopeDto currentState = await _networkCoordinator.GetPolicyStateAsync(cancellationToken).ConfigureAwait(false);
                PolicyDocument draftDoc = DeserializePolicyDocument(currentState.DraftPolicyJson, currentState.ActivePolicyJson);

                var firewallRules = (draftDoc.FirewallRules ?? Array.Empty<PolicyRule>()).ToList();
                var resolvedExeNames = new HashSet<string>(
                    resolvedEssentials.Select(e => Path.GetFileName(e.ExePath)),
                    StringComparer.OrdinalIgnoreCase);
                firewallRules.RemoveAll(r =>
                    EssentialRuleConventions.IsEssentialRuleId(r.RuleId) ||
                    (r.ScopeKind == RuleScopeKind.App &&
                     !string.IsNullOrWhiteSpace(r.ScopeId) &&
                     resolvedExeNames.Contains(Path.GetFileName(r.ScopeId))));
                foreach (var (ruleId, exePath) in resolvedEssentials)
                {
                    firewallRules.Add(new PolicyRule(
                        ruleId,
                        RuleScopeKind.App,
                        exePath,
                        DestinationMatchKind.Any,
                        "*",
                        new RouteDecision(RouteAction.Direct, null, false),
                        Direction: TrafficDirection.Both,
                        Origin: PolicyRuleOrigin.Firewall,
                        ExpectedFileHashSha256: ExecutableHashHelper.ComputeSha256Safe(exePath)));
                }

                var exceptions = new HashSet<FirewallSystemException>(
                    draftDoc.EnabledSystemExceptions ?? Array.Empty<FirewallSystemException>())
                {
                    FirewallSystemException.Dns,
                    FirewallSystemException.Dhcp,
                    FirewallSystemException.Icmp,
                    FirewallSystemException.Ncsi
                };
                updated = draftDoc with
                {
                    Rules = Array.Empty<PolicyRule>(),
                    FirewallRules = firewallRules,
                    EnabledSystemExceptions = exceptions.ToList()
                };
                await _networkCoordinator.SaveDraftAsync(
                    new PolicySaveRequestDto { PolicyJson = JsonSerializer.Serialize(updated, CoordinatorJsonOptions) },
                    cancellationToken: cancellationToken).ConfigureAwait(false);
                applyResp = await _networkCoordinator.ApplyFirewallOnlyAsync(
                    new PolicyApplyRestartRequestDto(),
                    cancellationToken: cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _policyDraftSyncGate.Release();
            }

            if (!applyResp.Success)
            {
                bool isServiceOrAdminIssue =
                    applyResp.ErrorCode is IpcErrorCode.DependencyUnavailable or IpcErrorCode.Timeout or IpcErrorCode.Unauthorized;

                if (isServiceOrAdminIssue)
                {
                    string statusText = !_lifecycleOps.IsAdministrator || applyResp.ErrorCode == IpcErrorCode.Unauthorized
                        ? GetLocalizedString("Fw_AdminRequiredStatus", FirewallServiceInstaller.AdminRequiredStatus)
                        : GetLocalizedString("Fw_ServiceOfflineStatus", "Offline (Firewall.Service unavailable)");

                    RunOnUiThreadIfAvailable(() =>
                    {
                        FirewallServiceStatusText = statusText;
                        ShowUacElevationPrompt();
                    });
                }

                string errorDetail = !string.IsNullOrWhiteSpace(applyResp.ErrorMessage)
                    ? applyResp.ErrorMessage!
                    : GetLocalizedString("Fw_ServiceOfflineError", "Firewall.Service is unavailable or administrator privileges are required. Start the service via UAC to apply WFP rules.");
                string safeErrorDetail = SecretSanitizer.Sanitize(errorDetail);
                _appLogger.LogFirewallAudit("AllowEssentials", $"AllowEssentials failed: {safeErrorDetail}", LogLevel.Warning);
                throw new InvalidOperationException(safeErrorDetail);
            }

            _appLogger.LogFirewallAudit(
                "AllowEssentials",
                $"AllowEssentials applied ({resolvedEssentials.Count} rules, mode={updated.ProtectionMode}).");

            RunOnUiThreadIfAvailable(() =>
            {
                FirewallServiceStatusText = GetLocalizedString("Fw_ServiceRunningStatus", "Running");
                if (applyResp.State != null)
                {
                    SyncUiIndicatorsFromEnvelope(applyResp.State);
                }
            });
            SyncFirewallRulesToConfig(updated);

            if (updated.ProtectionMode is FirewallProtectionMode.BlockAll or FirewallProtectionMode.Disabled)
            {
                throw new InvalidOperationException(string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    GetLocalizedString("Fw_EssentialsSavedModeInactiveFormat", "Essential rules saved, but Firewall mode is '{0}' — switch to Normal or AllowOutgoing to permit essential traffic in WFP."),
                    updated.ProtectionMode));
            }
        }

        private string? ResolveEssentialExecutablePath(string exeName)
        {
            if (EssentialExecutableResolverForTest != null)
            {
                string? testResolved = EssentialExecutableResolverForTest(exeName);
                return !string.IsNullOrWhiteSpace(testResolved) && Path.IsPathRooted(testResolved) && File.Exists(testResolved)
                    ? testResolved
                    : null;
            }

            if (string.Equals(exeName, "ProxyControl.exe", StringComparison.OrdinalIgnoreCase))
            {
                string? procPath = Environment.ProcessPath;
                return !string.IsNullOrWhiteSpace(procPath) && Path.IsPathRooted(procPath) && File.Exists(procPath)
                    ? procPath
                    : null;
            }

            string? corePath = EssentialRuleConventions.FindCoreExecutable(exeName);
            return !string.IsNullOrWhiteSpace(corePath) && Path.IsPathRooted(corePath) && File.Exists(corePath)
                ? corePath
                : null;
        }

        private void ShowUacElevationPrompt()
        {
            ShowConfirmation(
                GetLocalizedString("Fw_UacPromptTitle", "Firewall.Service / UAC Elevation Required"),
                GetLocalizedString("Fw_UacPromptMessage", "ProxyControl.Firewall.Service is offline or requires Administrator privileges to apply WFP rules. Start the service / restart as Administrator via UAC now?"),
                () => _ = StartFirewallServiceWithUacAndRetryEssentialsAsync(CancellationToken.None));
        }

        private void RunOnUiThreadIfAvailable(Action action)
        {
            var app = Application.Current;
            if (app?.Dispatcher != null && !app.Dispatcher.CheckAccess())
            {
                app.Dispatcher.BeginInvoke(action);
            }
            else
            {
                action();
            }
        }

        private async Task StartFirewallServiceWithUacAndRetryEssentialsAsync(CancellationToken cancellationToken)
        {
            try
            {
                if (!_lifecycleOps.IsAdministrator)
                {
                    if (_lifecycleOps.RestartAsAdmin())
                    {
                        _lifecycleOps.ShutdownApplication();
                    }
                    return;
                }

                await EnsureFirewallServiceRunningAsync(allowUacElevation: true, cancellationToken).ConfigureAwait(false);
                if (FirewallMonitorVm.IsFirewallServiceRunning)
                {
                    await FirewallMonitorVm.ExecuteAllowEssentialsSafeAsync().ConfigureAwait(false);
                }
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Warning("Firewall", SecretSanitizer.Sanitize($"UAC service start failed: {ex.Message}"));
            }
        }

        private Task EnableFirewallServiceFromUiAsync() => EnableFirewallServiceFromUiAsync(CancellationToken.None);

        private async Task EnableFirewallServiceFromUiAsync(CancellationToken cancellationToken)
        {
            if (!_lifecycleOps.IsAdministrator)
            {
                RunOnUiThreadIfAvailable(ShowUacElevationPrompt);
                return;
            }

            await EnsureFirewallServiceRunningAsync(allowUacElevation: true, cancellationToken).ConfigureAwait(false);
            if (FirewallMonitorVm?.IsFirewallServiceRunning == true)
            {
                var applyResp = await _networkCoordinator.ApplyFirewallOnlyAsync(new PolicyApplyRestartRequestDto(), cancellationToken: cancellationToken).ConfigureAwait(false);
                RunOnUiThreadIfAvailable(() => UpdateFirewallServiceStatusFromApplyResponse(applyResp));
                await FirewallMonitorVm.LoadActiveRulesAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        private Task EnsureFirewallServiceRunningAsync() => EnsureFirewallServiceRunningAsync(allowUacElevation: false, CancellationToken.None);

        private async Task EnsureFirewallServiceRunningAsync(bool allowUacElevation, CancellationToken cancellationToken)
        {
            try
            {
                var status = await _lifecycleOps.EnsureFirewallServiceRunningAsync(allowUacElevation, cancellationToken).ConfigureAwait(false);
                string displayStatus = string.Equals(status, FirewallServiceInstaller.AdminRequiredStatus, StringComparison.OrdinalIgnoreCase)
                    ? GetLocalizedString("Fw_AdminRequiredStatus", FirewallServiceInstaller.AdminRequiredStatus)
                    : (string.Equals(status, "Running", StringComparison.OrdinalIgnoreCase)
                        ? GetLocalizedString("Fw_ServiceRunningStatus", "Running")
                        : status);
                RunOnUiThreadIfAvailable(() => FirewallServiceStatusText = displayStatus);
            }
            catch (Exception ex)
            {
                var safeMsg = SecretSanitizer.Sanitize(ex.Message);
                AppLoggerService.Instance.Warning("Firewall", $"Service check failed: {safeMsg}");
                RunOnUiThreadIfAvailable(() =>
                    FirewallServiceStatusText = !_lifecycleOps.IsAdministrator
                        ? GetLocalizedString("Fw_AdminRequiredStatus", FirewallServiceInstaller.AdminRequiredStatus)
                        : GetLocalizedString("Fw_ServiceOfflineStatus", "Offline (Firewall.Service unavailable)"));
            }
        }

        private void UpdateFirewallServiceStatusFromApplyResponse(PolicyApplyResponseDto applyResp)
        {
            if (applyResp.Success)
            {
                FirewallServiceStatusText = GetLocalizedString("Fw_ServiceRunningStatus", "Running");
                return;
            }

            if (applyResp.ErrorCode is IpcErrorCode.DependencyUnavailable or IpcErrorCode.Timeout or IpcErrorCode.Unauthorized)
            {
                FirewallServiceStatusText = !_lifecycleOps.IsAdministrator || applyResp.ErrorCode == IpcErrorCode.Unauthorized
                    ? GetLocalizedString("Fw_AdminRequiredStatus", FirewallServiceInstaller.AdminRequiredStatus)
                    : GetLocalizedString("Fw_ServiceOfflineStatus", "Offline (Firewall.Service unavailable)");
            }
        }

        private void StartHostsStatusPolling()
        {
            _hostsPollCts?.Cancel();
            _hostsPollCts?.Dispose();
            var cts = new CancellationTokenSource();
            _hostsPollCts = cts;
            _ = Task.Run(async () =>
            {
                try
                {
                    while (!cts.Token.IsCancellationRequested)
                    {
                        await Task.Delay(TimeSpan.FromSeconds(10), cts.Token).ConfigureAwait(false);
                        var status = await _networkCoordinator.GetHostsStatusAsync(cts.Token).ConfigureAwait(false);
                        if (status != null)
                        {
                            await RunOnUiThreadAsync(() =>
                                ApplyHostsStatus(status, emitStartupAlerts: !_hostsHistorySeeded, emitNewHistoryToasts: true)).ConfigureAwait(false);
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                }
                catch (Exception ex)
                {
                    AppLoggerService.Instance.Debug("Hosts", SecretSanitizer.Sanitize($"Hosts background status poll stopped: {ex.Message}"));
                }
            }, cts.Token);
        }

        internal async Task InitializeHostsProtectionOnStartupAsync(CancellationToken cancellationToken = default)
        {
            try
            {
                var status = await _networkCoordinator.GetHostsStatusAsync(cancellationToken).ConfigureAwait(false);
                if (status == null)
                {
                    await RunOnUiThreadAsync(() => ApplyHostsStatus(null, emitStartupAlerts: false, emitNewHistoryToasts: false)).ConfigureAwait(false);
                    return;
                }

                if (!status.HasApprovedBaseline && !_config.HostsProtectionInitialized)
                {
                    var approved = await _networkCoordinator.ApproveHostsBaselineAsync(cancellationToken).ConfigureAwait(false);
                    var protectedStatus = await _networkCoordinator.SetHostsPolicyAsync(new SetHostsPolicyRequestDto
                    {
                        Policy = HostsProtectionPolicy.RestoreBaseline
                    }, cancellationToken).ConfigureAwait(false);

                    status = protectedStatus ?? approved ?? status;
                    if (approved != null && protectedStatus != null && status.HasApprovedBaseline)
                    {
                        await RunOnUiThreadAsync(() =>
                        {
                            _config.HostsProtectionInitialized = true;
                            RequestSaveSettings();
                        }).ConfigureAwait(false);
                    }
                }
                else if (status.HasApprovedBaseline && !_config.HostsProtectionInitialized)
                {
                    await RunOnUiThreadAsync(() =>
                    {
                        _config.HostsProtectionInitialized = true;
                        RequestSaveSettings();
                    }).ConfigureAwait(false);
                }

                await RunOnUiThreadAsync(() => ApplyHostsStatus(status, emitStartupAlerts: true, emitNewHistoryToasts: false)).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex)
            {
                var sanitized = SecretSanitizer.Sanitize(ex.Message);
                AppLoggerService.Instance.Warning("Hosts", $"Startup hosts status check failed: {sanitized}");
            }
        }

        internal async Task RefreshHostsStatusAsync(CancellationToken cancellationToken = default)
        {
            try
            {
                var status = await _networkCoordinator.GetHostsStatusAsync(cancellationToken).ConfigureAwait(false);
                await RunOnUiThreadAsync(() => ApplyHostsStatus(status, emitStartupAlerts: !_hostsHistorySeeded, emitNewHistoryToasts: true)).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex)
            {
                var sanitized = SecretSanitizer.Sanitize(ex.Message);
                AppLoggerService.Instance.Warning("Hosts", $"Failed to get hosts status: {sanitized}");
                await RunOnUiThreadAsync(() => ApplyHostsStatus(null, emitStartupAlerts: false, emitNewHistoryToasts: false)).ConfigureAwait(false);
            }
        }

        internal Task SetHostsPolicyAsync(HostsProtectionPolicy policy, CancellationToken cancellationToken = default) =>
            ExecuteHostsActionAsync(
                ct => _networkCoordinator.SetHostsPolicyAsync(new SetHostsPolicyRequestDto { Policy = policy }, ct),
                status => string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    GetLocalizedString("Hosts_ToastPolicyFormat", "Hosts protection policy: {0}"),
                    GetLocalizedHostsPolicyLabel(status.Policy)),
                "set hosts policy",
                cancellationToken);

        internal Task ApproveHostsBaselineAsync(CancellationToken cancellationToken = default) =>
            ExecuteHostsActionAsync(
                ct => _networkCoordinator.ApproveHostsBaselineAsync(ct),
                status =>
                {
                    if (!_config.HostsProtectionInitialized)
                    {
                        _config.HostsProtectionInitialized = true;
                        RequestSaveSettings();
                    }
                    return status.IsLocked
                        ? GetLocalizedString("Hosts_ToastApproved", "Baseline approved and hosts locked.")
                        : GetLocalizedString("Hosts_ToastApprovedNotifyOnly", "Baseline approved (Notify Only mode).");
                },
                "approve hosts baseline",
                cancellationToken);

        internal Task RestoreHostsBaselineAsync(CancellationToken cancellationToken = default) =>
            ExecuteHostsActionAsync(
                ct => _networkCoordinator.RestoreHostsBaselineAsync(ct),
                _ => GetLocalizedString("Hosts_ToastRestored", "Hosts file restored from baseline."),
                "restore hosts baseline",
                cancellationToken);

        internal Task TemporaryUnlockHostsAsync(CancellationToken cancellationToken = default) =>
            ExecuteHostsActionAsync(
                ct => _networkCoordinator.TemporaryUnlockHostsAsync(ct),
                _ => GetLocalizedString("Hosts_ToastUnlocked", "Hosts temporarily unlocked for editing."),
                "temporarily unlock hosts",
                cancellationToken);

        internal Task RelockHostsAsync(CancellationToken cancellationToken = default) =>
            ExecuteHostsActionAsync(
                ct => _networkCoordinator.RelockHostsAsync(ct),
                _ => GetLocalizedString("Hosts_ToastRelocked", "Hosts protection re-locked."),
                "relock hosts",
                cancellationToken);

        private async Task ExecuteHostsActionAsync(
            Func<CancellationToken, Task<HostsStatusDto?>> action,
            Func<HostsStatusDto, string> successToastSelector,
            string actionDescription,
            CancellationToken cancellationToken = default)
        {
            try
            {
                var status = await action(cancellationToken).ConfigureAwait(false);
                await RunOnUiThreadAsync(() =>
                {
                    if (status != null)
                    {
                        ApplyHostsStatus(status, emitStartupAlerts: false, emitNewHistoryToasts: false);
                        string message = successToastSelector(status);
                        _appLogger.LogFirewallAudit("Hosts", $"Hosts action '{actionDescription}' succeeded: {message} (policy={status.Policy}, locked={status.IsLocked}, matchesBaseline={status.MatchesBaseline})");
                        RequestShowNotification?.Invoke(GetLocalizedString("Hosts_ToastTitle", "Hosts Protection"), message, 0);
                    }
                    else
                    {
                        ApplyHostsStatus(null, emitStartupAlerts: false, emitNewHistoryToasts: false);
                    }
                }).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex)
            {
                var sanitized = SecretSanitizer.Sanitize(ex.Message);
                _appLogger.LogFirewallAudit("Hosts", $"Failed to {actionDescription}: {sanitized}", LogLevel.Warning);
                await RunOnUiThreadAsync(() => ShowHostsErrorToast(sanitized)).ConfigureAwait(false);
            }
        }

        private void ApplyHostsStatus(HostsStatusDto? status, bool emitStartupAlerts, bool emitNewHistoryToasts)
        {
            if (status == null)
            {
                _isHostsServiceAvailable = false;
                IsHostsLocked = false;
                IsHostsTemporarilyUnlocked = false;
                HostsMatchesBaseline = false;
                HostsHasApprovedBaseline = false;
                HostsHasConflict = false;
                HostsStatusText = GetLocalizedString("Hosts_StateUnavailable", "Unavailable (Firewall.Service stopped)");
                OnPropertyChanged(nameof(CanTemporaryUnlockHosts));
                OnPropertyChanged(nameof(CanRelockHosts));
                return;
            }

            _isHostsServiceAvailable = true;
            _selectedHostsPolicy = status.Policy;
            OnPropertyChanged(nameof(SelectedHostsPolicy));

            IsHostsLocked = status.IsLocked;
            IsHostsTemporarilyUnlocked = status.IsTemporarilyUnlocked;
            HostsMatchesBaseline = status.MatchesBaseline;
            HostsHasApprovedBaseline = status.HasApprovedBaseline;
            HostsHasConflict = status.ExternalConflictDetected;

            string lockPart = status.IsTemporarilyUnlocked
                ? GetLocalizedString("Hosts_StateTempUnlocked", "Temporarily Unlocked")
                : (status.IsLocked
                    ? GetLocalizedString("Hosts_StateLocked", "Locked")
                    : GetLocalizedString("Hosts_StateUnlocked", "Unlocked"));

            string baselinePart = !status.HasApprovedBaseline
                ? GetLocalizedString("Hosts_BaselineMissing", "No baseline")
                : (status.MatchesBaseline
                    ? GetLocalizedString("Hosts_BaselineMatches", "Matches baseline")
                    : GetLocalizedString("Hosts_BaselineModified", "Modified"));

            string policyPart = GetLocalizedHostsPolicyLabel(status.Policy);
            string summary = $"{lockPart} • {baselinePart} • {policyPart}";
            if (status.ExternalConflictDetected)
            {
                summary += $" • {GetLocalizedString("Hosts_ConflictTag", "Conflict")}";
            }

            HostsStatusText = summary;
            OnPropertyChanged(nameof(CanTemporaryUnlockHosts));
            OnPropertyChanged(nameof(CanRelockHosts));

            var historyItems = status.History ?? new List<HostsChangeRecordDto>();
            HostsHistory.Clear();
            foreach (var rec in historyItems.AsEnumerable().Reverse().Take(50))
            {
                HostsHistory.Add(new HostsHistoryEntryViewModel
                {
                    TimeText = rec.TimestampUtc.ToLocalTime().ToString("HH:mm:ss"),
                    Action = rec.Action,
                    Details = rec.Details
                });
            }
            OnPropertyChanged(nameof(HasHostsHistory));

            var newEntries = new List<HostsChangeRecordDto>();
            foreach (var rec in historyItems)
            {
                string key = $"{rec.TimestampUtc.ToUnixTimeMilliseconds()}|{rec.Action}|{rec.Details}";
                if (_seenHostsHistoryKeys.Count >= 4096)
                {
                    _seenHostsHistoryKeys.Clear();
                }
                if (_seenHostsHistoryKeys.Add(key))
                {
                    newEntries.Add(rec);
                }
            }

            if (!_hostsHistorySeeded)
            {
                _hostsHistorySeeded = true;
                if (emitStartupAlerts)
                {
                    string title = GetLocalizedString("Hosts_ToastTitle", "Hosts Protection");
                    if (status.ExternalConflictDetected)
                    {
                        _appLogger.LogFirewallAudit("Hosts", "Startup status: External hosts conflict detected.", LogLevel.Warning);
                        RequestShowNotification?.Invoke(title, GetLocalizedString("Hosts_ToastConflict", "External hosts conflict detected!"), 0);
                    }
                    else if (newEntries.Any(e => string.Equals(e.Action, "Restored", StringComparison.OrdinalIgnoreCase)))
                    {
                        _appLogger.LogFirewallAudit("Hosts", "Startup status: Unauthorized hosts change was automatically restored.", LogLevel.Warning);
                        RequestShowNotification?.Invoke(title, GetLocalizedString("Hosts_ToastAutoRestored", "Unauthorized hosts change was automatically restored."), 0);
                    }
                    else if (status.HasApprovedBaseline && !status.MatchesBaseline && !status.IsTemporarilyUnlocked)
                    {
                        _appLogger.LogFirewallAudit("Hosts", "Startup status: External modification of hosts file detected.", LogLevel.Warning);
                        RequestShowNotification?.Invoke(title, GetLocalizedString("Hosts_ToastExternalDetected", "External modification of hosts file detected."), 0);
                    }
                }
                return;
            }

            foreach (var entry in newEntries)
            {
                LogLevel entryLevel = FirewallHistoryLogFormatter.IsWarningHostsAction(entry.Action)
                    ? LogLevel.Warning
                    : LogLevel.Info;
                _appLogger.LogFirewallAudit("Hosts", $"{entry.Action}: {entry.Details}", entryLevel, entry.TimestampUtc);
            }

            if (emitNewHistoryToasts && newEntries.Count > 0)
            {
                EmitHostsHistoryToast(newEntries);
            }
        }

        private void EmitHostsHistoryToast(IEnumerable<HostsChangeRecordDto> newEntries)
        {
            string title = GetLocalizedString("Hosts_ToastTitle", "Hosts Protection");
            foreach (var entry in newEntries)
            {
                string? msg = entry.Action switch
                {
                    "ConflictDetected" or "LockConflict" or "ReadConflict" or "SecurityBlocked" =>
                        GetLocalizedString("Hosts_ToastConflict", "External hosts conflict detected!"),
                    "Restored" =>
                        GetLocalizedString("Hosts_ToastAutoRestored", "Unauthorized hosts change was automatically restored."),
                    "Detected" =>
                        GetLocalizedString("Hosts_ToastExternalDetected", "External modification of hosts file detected."),
                    "Error" =>
                        string.Format(
                            System.Globalization.CultureInfo.CurrentUICulture,
                            GetLocalizedString("Hosts_ToastErrorFormat", "Hosts operation failed: {0}"),
                            SecretSanitizer.Sanitize(entry.Details)),
                    _ => null
                };

                if (!string.IsNullOrWhiteSpace(msg))
                {
                    RequestShowNotification?.Invoke(title, msg!, 0);
                }
            }
        }

        private string GetLocalizedHostsPolicyLabel(HostsProtectionPolicy policy) => policy switch
        {
            HostsProtectionPolicy.RestoreBaseline => GetLocalizedString("HostsPolicyRestoreBaseline", "Restore Baseline"),
            _ => GetLocalizedString("HostsPolicyNotifyOnly", "Notify Only")
        };

        private void ShowHostsErrorToast(string errorMessage)
        {
            string msg = string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                GetLocalizedString("Hosts_ToastErrorFormat", "Hosts operation failed: {0}"),
                errorMessage);
            RequestShowNotification?.Invoke(GetLocalizedString("Hosts_ToastTitle", "Hosts Protection"), msg, 0);
        }

        private async Task RunOnUiThreadAsync(Action action)
        {
            var dispatcher = Application.Current?.Dispatcher;
            if (dispatcher != null && !dispatcher.CheckAccess())
            {
                await dispatcher.InvokeAsync(action);
                return;
            }
            action();
        }

        internal Task FullFirewallCleanupAsync()
        {
            ShowConfirmation(
                GetLocalizedString("Loc_Cleanup_ConfirmTitle", "Full Cleanup"),
                GetLocalizedString("Loc_Cleanup_ConfirmMessage", "Stop proxy/DNS/TUN, remove all WFP firewall rules and TUN adapters, restore WinINet, DNS, and hosts baseline, and remove ProxyControl.Firewall.Service?"),
                () => _ = ExecuteFullFirewallCleanupAsync());
            return Task.CompletedTask;
        }

        internal async Task ExecuteFullFirewallCleanupAsync()
        {
            try
            {
                _proxyService.Stop();
                _dnsProxyService.Stop();
                if (_tunService.IsRunning || IsTunMode)
                {
                    try
                    {
                        await _tunService.StopAsync().ConfigureAwait(false);
                    }
                    catch (Exception tunEx)
                    {
                        AppLoggerService.Instance.Warning("TUN", SecretSanitizer.Sanitize($"TUN stop warning during full cleanup: {tunEx.Message}"));
                    }
                }
                _lifecycleOps.StopOrphanedManagedProcesses();

                _lifecycleOps.DisableSafetyNet();
                _lifecycleOps.RestoreSystemProxy();
                if (_lifecycleOps.IsAdministrator)
                {
                    _lifecycleOps.RestoreSystemDnsIfManagedByProxyControl();
                    _lifecycleOps.FlushSystemDnsCache();
                }

                bool hostsRestored = false;
                try
                {
                    hostsRestored = await _networkCoordinator.RestoreHostsBaselineAsync().ConfigureAwait(false) != null;
                }
                catch (Exception hostsEx)
                {
                    AppLoggerService.Instance.Warning("Hosts", SecretSanitizer.Sanitize($"Hosts restore IPC warning during full cleanup: {hostsEx.Message}"));
                }

                if (!hostsRestored)
                {
                    _lifecycleOps.RestoreHostsBaselineFallback();
                }

                await _networkCoordinator.StopProtectionAsync(new ProtectionStopRequestDto
                {
                    KeepWfpPolicy = false,
                    FullCleanup = true
                }).ConfigureAwait(false);

                await _lifecycleOps.RemoveTunAdaptersAsync().ConfigureAwait(false);
                await _lifecycleOps.CleanupFirewallServiceAndWfpAsync().ConfigureAwait(false);

                _settingsService.SetAutoStart(false);

                await RunOnUiThreadAsync(() =>
                {
                    _config.FirewallRules.Clear();
                    _isProxyRunning = false;
                    _isTunMode = false;
                    _config.IsTunMode = false;
                    _isAutoStart = false;
                    HasPendingRestart = false;
                    FirewallServiceStatusText = GetLocalizedString("Loc_Cleanup_RemovedStatus", "Removed");
                    OnPropertyChanged(nameof(IsProxyRunning));
                    OnPropertyChanged(nameof(IsProxyRunningToggle));
                    OnPropertyChanged(nameof(ToggleProxyMenuText));
                    OnPropertyChanged(nameof(ProxyStatusText));
                    OnPropertyChanged(nameof(ProxyStatusColor));
                    OnPropertyChanged(nameof(IsTunMode));
                    OnPropertyChanged(nameof(TunModeStatus));
                    OnPropertyChanged(nameof(IsAutoStart));
                    SaveSettingsCore();
                    RequestShowNotification?.Invoke(
                        GetLocalizedString("Loc_Cleanup_DoneTitle", "Firewall"),
                        GetLocalizedString("Loc_Cleanup_DoneMessage", "Full cleanup completed"),
                        0);
                }).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                var sanitized = SecretSanitizer.Sanitize(ex.Message);
                AppLoggerService.Instance.Error("Firewall", $"Full cleanup failed: {sanitized}");
                await RunOnUiThreadAsync(() =>
                    RequestShowNotification?.Invoke(GetLocalizedString("Loc_Cleanup_ErrorTitle", "Cleanup Error"), sanitized, 0)).ConfigureAwait(false);
            }
        }

        private bool _isExitingApp;
        public bool IsExitingApp
        {
            get => _isExitingApp;
            private set
            {
                if (_isExitingApp == value) return;
                _isExitingApp = value;
                OnPropertyChanged();
            }
        }

        private string _exitStatusText = string.Empty;
        public string ExitStatusText
        {
            get => _exitStatusText;
            private set
            {
                if (_exitStatusText == value) return;
                _exitStatusText = value;
                OnPropertyChanged();
            }
        }

        private string _exitStepCounterText = string.Empty;
        public string ExitStepCounterText
        {
            get => _exitStepCounterText;
            private set
            {
                if (_exitStepCounterText == value) return;
                _exitStepCounterText = value;
                OnPropertyChanged();
            }
        }

        private double _exitProgressValue;
        public double ExitProgressValue
        {
            get => _exitProgressValue;
            private set
            {
                if (Math.Abs(_exitProgressValue - value) < 0.01) return;
                _exitProgressValue = value;
                OnPropertyChanged();
            }
        }

        private void SetExitStep(int step, int totalSteps, string statusText)
        {
            void Apply()
            {
                string counterFormat = GetLocalizedString("Hub_Exit_StepCounter", "Step {0} of {1}");
                ExitStepCounterText = string.Format(System.Globalization.CultureInfo.CurrentUICulture, counterFormat, step, totalSteps);
                ExitStatusText = statusText;
                ExitProgressValue = Math.Clamp((double)step / totalSteps * 100.0, 0.0, 100.0);
            }

            var dispatcher = Application.Current?.Dispatcher;
            if (dispatcher != null && !dispatcher.CheckAccess())
                dispatcher.BeginInvoke(Apply);
            else
                Apply();
        }

        internal async Task ExitApplicationAsync()
        {
            if (_isExitInProgress)
            {
                return;
            }

            _isExitInProgress = true;
            bool shouldShutdown = true;
            bool keepWfp = KeepWfpOnExit;
            try
            {
                if (AskWfpOnExit)
                {
                    var promptResult = await _lifecycleOps.ShowWfpExitPromptAsync().ConfigureAwait(true);
                    if (promptResult.Choice == ExitWfpChoice.CancelExit)
                    {
                        shouldShutdown = false;
                        return;
                    }

                    keepWfp = promptResult.Choice == ExitWfpChoice.KeepWfpAndExit;
                    if (promptResult.DontAskAgain)
                    {
                        KeepWfpOnExit = keepWfp;
                        AskWfpOnExit = false;
                        _saveDebounceCts?.Cancel();
                        SaveSettingsNow();
                    }
                }

                IsExitingApp = true;
                SetExitStep(1, 5, GetLocalizedString("Hub_Exit_StepWfp", "Removing FireWall (WFP) rules..."));
                await Task.Yield();

                bool needsCoreStopOnly = keepWfp;
                if (!keepWfp)
                {
                    bool serviceMissing = !FirewallMonitorVm.IsFirewallServiceRunning
                        && IsFirewallServiceMissingOrUnavailable(FirewallServiceStatusText);
                    if (serviceMissing)
                    {
                        AppLoggerService.Instance.Warning("Lifecycle", "Firewall service is missing/unavailable on exit; skipping WFP IPC cleanup and proceeding with local shutdown.");
                        needsCoreStopOnly = true;
                    }
                    else
                    {
                        using var cleanupCts = new CancellationTokenSource(TimeSpan.FromSeconds(25));
                        try
                        {
                            var stopState = await Task.Run(
                                () => _networkCoordinator.StopProtectionAsync(new ProtectionStopRequestDto
                                {
                                    KeepWfpPolicy = false,
                                    FullCleanup = false
                                }, cancellationToken: cleanupCts.Token),
                                cleanupCts.Token).ConfigureAwait(true);

                            if (!string.IsNullOrWhiteSpace(stopState?.LastError))
                            {
                                if (IsFirewallServiceMissingOrUnavailable(stopState!.LastError))
                                {
                                    AppLoggerService.Instance.Warning("Lifecycle", SecretSanitizer.Sanitize($"Firewall service unavailable during exit WFP cleanup ({stopState.LastError}); proceeding with exit."));
                                    needsCoreStopOnly = true;
                                }
                                else
                                {
                                    IsExitingApp = false;
                                    if (await ShouldAbortExitOnWfpCleanupFailureAsync(stopState!.LastError).ConfigureAwait(true))
                                    {
                                        shouldShutdown = false;
                                        return;
                                    }
                                    IsExitingApp = true;
                                    needsCoreStopOnly = true;
                                }
                            }
                        }
                        catch (OperationCanceledException)
                        {
                            IsExitingApp = false;
                            AppLoggerService.Instance.Warning("Lifecycle", "Exit WFP cleanup timed out after 25s.");
                            if (await ShouldAbortExitOnWfpCleanupFailureAsync("Таймаут снятия правил FireWall (служба не ответила за 25 сек).").ConfigureAwait(true))
                            {
                                shouldShutdown = false;
                                return;
                            }
                            IsExitingApp = true;
                            needsCoreStopOnly = true;
                        }
                    }
                }

                if (needsCoreStopOnly)
                {
                    SetExitStep(2, 5, GetLocalizedString("Hub_Exit_StepCore", "Stopping proxy and core..."));
                    await Task.Yield();
                    using var coreStopCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                    try
                    {
                        await Task.Run(
                            () => _networkCoordinator.StopProtectionAsync(new ProtectionStopRequestDto
                            {
                                KeepWfpPolicy = true,
                                FullCleanup = false
                            }, cancellationToken: coreStopCts.Token),
                            coreStopCts.Token).ConfigureAwait(true);
                    }
                    catch (Exception ex) when (IsFirewallServiceMissingOrUnavailable(ex.Message) || ex is OperationCanceledException)
                    {
                        AppLoggerService.Instance.Warning("Lifecycle", SecretSanitizer.Sanitize($"Core stop IPC skipped on exit: {ex.Message}"));
                    }
                }
            }
            catch (Exception ex)
            {
                if (!keepWfp && !IsFirewallServiceMissingOrUnavailable(ex.Message))
                {
                    IsExitingApp = false;
                    if (await ShouldAbortExitOnWfpCleanupFailureAsync(ex.Message).ConfigureAwait(true))
                    {
                        shouldShutdown = false;
                        return;
                    }
                }
                else
                {
                    AppLoggerService.Instance.Warning("Lifecycle", SecretSanitizer.Sanitize($"Exit cleanup skipped unavailable service error: {ex.Message}"));
                }
                IsExitingApp = true;
            }
            finally
            {
                if (shouldShutdown)
                {
                    IsExitingApp = true;
                    await CleanupLocalNetworkOnExitAsync().ConfigureAwait(true);
                    SetExitStep(5, 5, GetLocalizedString("Hub_Exit_StepDone", "Exiting..."));
                    await Task.Delay(150).ConfigureAwait(true);
                    MainWindow.AllowClose = true;
                    _lifecycleOps.ShutdownApplication();
                }
                else
                {
                    IsExitingApp = false;
                    ExitStatusText = string.Empty;
                    ExitStepCounterText = string.Empty;
                    ExitProgressValue = 0;
                }
                _isExitInProgress = false;
            }
        }

        private async Task CleanupLocalNetworkOnExitAsync()
        {
            SetExitStep(2, 5, GetLocalizedString("Hub_Exit_StepCore", "Stopping proxy and core..."));
            await Task.Run(() =>
            {
                try { _proxyService.Stop(); }
                catch (Exception ex) { AppLoggerService.Instance.Warning("Lifecycle", SecretSanitizer.Sanitize($"Proxy stop warning on exit: {ex.Message}")); }
            }).ConfigureAwait(true);

            SetExitStep(3, 5, GetLocalizedString("Hub_Exit_StepDnsTun", "Stopping DNS proxy and TUN..."));
            await Task.Run(async () =>
            {
                try { _dnsProxyService.Stop(); }
                catch (Exception ex) { AppLoggerService.Instance.Warning("Lifecycle", SecretSanitizer.Sanitize($"DNS proxy stop warning on exit: {ex.Message}")); }

                try { await _tunService.StopAsync().ConfigureAwait(false); }
                catch (Exception ex) { AppLoggerService.Instance.Warning("Lifecycle", SecretSanitizer.Sanitize($"TUN stop warning on exit: {ex.Message}")); }
            }).ConfigureAwait(true);

            SetExitStep(4, 5, GetLocalizedString("Hub_Exit_StepRestore", "Restoring system network settings..."));
            await Task.Run(() =>
            {
                try { _lifecycleOps.RestoreSystemProxy(); }
                catch (Exception ex) { AppLoggerService.Instance.Warning("Lifecycle", SecretSanitizer.Sanitize($"System proxy restore warning on exit: {ex.Message}")); }

                if (_lifecycleOps.IsAdministrator)
                {
                    try { _lifecycleOps.RestoreSystemDnsIfManagedByProxyControl(); }
                    catch (Exception ex) { AppLoggerService.Instance.Warning("Lifecycle", SecretSanitizer.Sanitize($"System DNS restore warning on exit: {ex.Message}")); }
                }
            }).ConfigureAwait(true);
        }

        private async Task<bool> ShouldAbortExitOnWfpCleanupFailureAsync(string? cleanupError)
        {
            if (string.IsNullOrWhiteSpace(cleanupError))
            {
                return false;
            }

            string safeCleanupErr = SecretSanitizer.Sanitize(cleanupError!);
            AppLoggerService.Instance.Warning("Lifecycle", $"Exit WFP cleanup returned error: {safeCleanupErr}");
            bool proceedExit = await _lifecycleOps.ShowWfpCleanupFailurePromptAsync(safeCleanupErr).ConfigureAwait(true);
            return !proceedExit;
        }

        internal int ExportFirewallHistoryToFile(string destinationPath)
        {
            _appLogger.FlushFirewallHistory();
            return _appLogger.ExportFirewallHistory(destinationPath);
        }

        private Task OpenFirewallLogsFolderAsync(CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string logsDir = _appLogger.LogsDirectory;
            Directory.CreateDirectory(logsDir);
            Process.Start(new ProcessStartInfo
            {
                FileName = logsDir,
                UseShellExecute = true
            });
            return Task.CompletedTask;
        }

        private async Task<string?> ExportFirewallHistoryInteractiveAsync(CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string? selectedPath = null;
            await RunOnUiThreadAsync(() =>
            {
                var dlg = new SaveFileDialog
                {
                    Title = GetLocalizedString("Fw_ExportHistoryDialogTitle", "Export Firewall History"),
                    Filter = GetLocalizedString("Fw_ExportHistoryFilter", "Log files (*.log)|*.log|Text files (*.txt)|*.txt|All files (*.*)|*.*"),
                    FileName = $"firewall-history-export_{DateTime.Now:yyyy-MM-dd}.log"
                };
                if (dlg.ShowDialog() == true)
                {
                    selectedPath = dlg.FileName;
                }
            }).ConfigureAwait(false);

            cancellationToken.ThrowIfCancellationRequested();
            if (string.IsNullOrWhiteSpace(selectedPath))
            {
                return null;
            }

            ExportFirewallHistoryToFile(selectedPath!);
            return selectedPath;
        }

        public async Task RefreshWfpBlockedEventsAsync()
        {
            try
            {
                var events = await _networkCoordinator.GetBlockedEventsAsync().ConfigureAwait(false);
                var chronological = events.OrderBy(e => e.TimestampUtc).ToList();
                _appLogger.RecordFirewallBlockedEventsDelta(chronological);

                var ordered = events.OrderByDescending(e => e.TimestampUtc).ToList();
                string fingerprint = BuildWfpSnapshotFingerprint(ordered);
                if (string.Equals(fingerprint, _lastWfpSnapshotFingerprint, StringComparison.Ordinal))
                {
                    return;
                }
                _lastWfpSnapshotFingerprint = fingerprint;

                var wfpLogs = new List<ConnectionLog>(ordered.Count);
                var wfpMonitorEvents = new List<FirewallMonitorEvent>(ordered.Count);
                foreach (var evt in ordered)
                {
                    var host = WfpPathAndEndpointHelper.FormatEndpoint(evt.Destination, evt.Port);
                    bool isExactForward = false;
                    string? resolvedDomain = System.Net.IPAddress.TryParse(evt.Destination, out _)
                        ? DnsDomainCorrelationService.ResolveDomainOrQueueLookup(evt.Destination, out isExactForward)
                        : null;
                    var reason = string.IsNullOrWhiteSpace(evt.Explanation)
                        ? evt.ReasonCode
                        : $"{evt.ReasonCode}: {evt.Explanation}";
                    var (procName, procPath) = WfpPathAndEndpointHelper.SplitProcessDisplayAndPath(evt.AppId);
                    var direction = WfpPathAndEndpointHelper.ParseTrafficDirection(evt.Direction, TrafficDirection.Outbound);

                    wfpLogs.Add(new ConnectionLog
                    {
                        TimestampUtc = evt.TimestampUtc,
                        Time = evt.TimestampUtc.ToLocalTime().ToString("HH:mm:ss"),
                        ProcessName = procName,
                        ProcessPath = procPath,
                        Host = host,
                        ResolvedDomain = resolvedDomain,
                        IsExactForwardDomain = isExactForward,
                        Result = "Blocked (WFP)",
                        Color = "#EF4444",
                        IsWfpBlocked = true,
                        BlockReason = reason,
                        Direction = direction
                    });

                    wfpMonitorEvents.Add(new FirewallMonitorEvent
                    {
                        Id = $"wfp:{evt.TimestampUtc.ToUnixTimeMilliseconds()}|{procName}|{evt.Destination}|{evt.Port}|{direction}|{reason}",
                        TimestampUtc = evt.TimestampUtc,
                        ProcessName = procName,
                        ProcessPath = procPath,
                        Destination = evt.Destination,
                        Port = evt.Port,
                        ResolvedDomain = resolvedDomain,
                        IsExactForwardDomain = isExactForward,
                        Transport = MonitorTransport.Wfp,
                        Direction = direction,
                        Decision = MonitorDecision.BlockedWfp,
                        RuleIdOrReason = reason
                    });
                }

                FirewallMonitorVm.EnqueueWfpEventsSnapshot(wfpMonitorEvents);
                Interlocked.Exchange(ref _pendingWfpLogsSnapshot, wfpLogs);
            }
            catch (Exception ex)
            {
                var sanitized = SecretSanitizer.Sanitize(ex.Message);
                AppLoggerService.Instance.Warning("Firewall", $"Failed to fetch WFP blocked events: {sanitized}");
            }
        }

        public async Task RefreshCoreConnectionLogsAsync()
        {
            try
            {
                long cursor = Interlocked.Read(ref _lastCoreLogSequence);
                var logs = await _networkCoordinator.GetRecentCoreConnectionLogsAsync(cursor).ConfigureAwait(false);
                if (logs == null || logs.Count == 0)
                {
                    return;
                }

                if (cursor > 0 && IsCoreLogSequenceRolledBack(logs, cursor))
                {
                    ResetCoreConnectionLogCursor();
                }

                bool isTun = RoutingMode is ProxyRoutingMode.Tun or ProxyRoutingMode.Mixed;
                foreach (var dto in logs)
                {
                    if (!TryRegisterCoreLogSeen(dto))
                    {
                        continue;
                    }

                    string host = WfpPathAndEndpointHelper.FormatEndpoint(dto.DestinationHost, dto.DestinationPort);
                    bool isExactForward = false;
                    string? resolvedDomain = System.Net.IPAddress.TryParse(dto.DestinationHost, out _)
                        ? DnsDomainCorrelationService.ResolveDomainOrQueueLookup(dto.DestinationHost, out isExactForward)
                        : null;

                    string suffix = isTun
                        ? "TUN"
                        : (string.IsNullOrWhiteSpace(dto.CoreName) ? "Core" : dto.CoreName);

                    string action = (dto.Action ?? string.Empty).Trim();
                    string resultText;
                    string colorHex;
                    string blockReason = string.Empty;
                    if (action.Equals("Block", StringComparison.OrdinalIgnoreCase))
                    {
                        resultText = $"Blocked ({suffix})";
                        colorHex = "#EF4444";
                        blockReason = dto.RawLine ?? string.Empty;
                    }
                    else if (action.Equals("Direct", StringComparison.OrdinalIgnoreCase))
                    {
                        resultText = $"Direct ({suffix})";
                        colorHex = "#AAAAAA";
                    }
                    else if (action.Equals("Inbound", StringComparison.OrdinalIgnoreCase))
                    {
                        resultText = $"Routed ({suffix})";
                        colorHex = "#AAAAAA";
                    }
                    else
                    {
                        resultText = $"Proxied ({suffix})";
                        colorHex = "#55FF55";
                    }

                    TrafficType trafficType = string.Equals(dto.Protocol, "UDP", StringComparison.OrdinalIgnoreCase)
                        ? TrafficType.UDP
                        : TrafficType.TCP;

                    OnLogReceived(new ConnectionLog
                    {
                        TimestampUtc = dto.TimestampUtc,
                        Time = dto.TimestampUtc.ToLocalTime().ToString("HH:mm:ss"),
                        ProcessName = string.IsNullOrWhiteSpace(dto.CoreName) ? "Core" : dto.CoreName,
                        ProcessPath = string.Empty,
                        Host = host,
                        ResolvedDomain = resolvedDomain,
                        IsExactForwardDomain = isExactForward,
                        Result = resultText,
                        Color = colorHex,
                        IsWfpBlocked = false,
                        BlockReason = blockReason,
                        Direction = TrafficDirection.Outbound,
                        Type = trafficType
                    });
                }
            }
            catch (Exception ex)
            {
                var sanitized = SecretSanitizer.Sanitize(ex.Message);
                AppLoggerService.Instance.Debug("CoreLogs", $"Failed to fetch core connection logs: {sanitized}");
            }
        }

        public void ResetCoreConnectionLogCursor()
        {
            lock (_coreLogDedupSync)
            {
                Interlocked.Exchange(ref _lastCoreLogSequence, 0);
                _seenCoreLogFallbackKeys.Clear();
                _seenCoreLogFallbackOrder.Clear();
            }
        }

        private static bool IsCoreLogSequenceRolledBack(IReadOnlyList<CoreConnectionLogDto> logs, long cursor)
        {
            if (cursor <= 0 || logs.Count == 0)
            {
                return false;
            }

            long maxPositiveSequence = 0;
            foreach (var dto in logs)
            {
                if (dto != null && dto.Sequence > maxPositiveSequence)
                {
                    maxPositiveSequence = dto.Sequence;
                }
            }

            return maxPositiveSequence > 0 && maxPositiveSequence < cursor;
        }

        private bool TryRegisterCoreLogSeen(CoreConnectionLogDto dto)
        {
            if (dto == null) return false;

            lock (_coreLogDedupSync)
            {
                if (dto.Sequence > 0)
                {
                    long lastSeq = Interlocked.Read(ref _lastCoreLogSequence);
                    if (dto.Sequence <= lastSeq)
                    {
                        return false;
                    }
                    Interlocked.Exchange(ref _lastCoreLogSequence, dto.Sequence);
                    return true;
                }

                string fallbackKey = $"{dto.TimestampUtc.UtcTicks}|{dto.CoreName}|{dto.Protocol}|{dto.DestinationHost}|{dto.DestinationPort}|{dto.Action}";
                if (!_seenCoreLogFallbackKeys.Add(fallbackKey))
                {
                    return false;
                }

                _seenCoreLogFallbackOrder.Enqueue(fallbackKey);
                while (_seenCoreLogFallbackOrder.Count > MaxSeenCoreLogFallbackKeys)
                {
                    string oldest = _seenCoreLogFallbackOrder.Dequeue();
                    _seenCoreLogFallbackKeys.Remove(oldest);
                }

                return true;
            }
        }

        private static string BuildWfpSnapshotFingerprint(IReadOnlyList<BlockedConnectionEventDto> ordered)
        {
            if (ordered.Count == 0) return "0";
            var first = ordered[0];
            var last = ordered[ordered.Count - 1];
            return $"{ordered.Count}|{first.TimestampUtc.UtcTicks}|{first.AppId}|{first.Destination}:{first.Port}|{first.Direction}|{last.TimestampUtc.UtcTicks}|{last.Destination}:{last.Port}|{last.Direction}";
        }

        private async Task ShowLocalizedNotificationAsync(string titleKey, string fallbackTitle, string message)
        {
            string title = GetLocalizedString(titleKey, fallbackTitle);
            await RunOnUiThreadAsync(() => RequestShowNotification?.Invoke(title, message, 0));
        }

        private bool TryEnsureSelectableDefaultProxy(ProxyItem proxy, string titleKey, string fallbackTitle)
        {
            if (CanSelectAsDefaultProxy(proxy))
                return true;

            ShowMessage(
                GetLocalizedString(titleKey, fallbackTitle),
                GetLocalizedString("MainVm_PinServerFirstMessage", "Pin this subscription server first before setting it as the default proxy."));
            return false;
        }

        private void AddRegularProxiesFromSettings(IEnumerable<ProxyItem>? source)
        {
            if (source == null) return;
            var regularProxies = source
                .Where(p => !p.IsSubscription && !p.Id.StartsWith("sub:", StringComparison.OrdinalIgnoreCase))
                .ToList();
            EnsureProxyNames(regularProxies);
            regularProxies.ForEach(p => { SubscribeToItem(p); Proxies.Add(p); });
        }

        internal int NormalizeOldProxyRulePaths()
        {
            int updatedEntries = 0;
            var unresolved = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            void ProcessList(IEnumerable<TrafficRule>? rules)
            {
                if (rules == null) return;
                foreach (var rule in rules)
                {
                    if (rule?.TargetApps == null || rule.TargetApps.Count == 0) continue;
                    bool ruleChanged = false;
                    var newApps = new List<string>(rule.TargetApps.Count);
                    foreach (var app in rule.TargetApps)
                    {
                        string trimmed = (app ?? string.Empty).Trim();
                        if (string.IsNullOrEmpty(trimmed)
                            || trimmed == "*"
                            || string.Equals(trimmed, "System", StringComparison.OrdinalIgnoreCase)
                            || string.Equals(trimmed, "Unknown", StringComparison.OrdinalIgnoreCase)
                            || Path.IsPathRooted(trimmed))
                        {
                            newApps.Add(app);
                            continue;
                        }

                        string resolved = ResolveFullAppPathForRule(trimmed);
                        if (Path.IsPathRooted(resolved))
                        {
                            newApps.Add(resolved);
                            updatedEntries++;
                            ruleChanged = true;
                        }
                        else
                        {
                            newApps.Add(app);
                            unresolved.Add(trimmed);
                        }
                    }

                    if (ruleChanged)
                    {
                        rule.TargetApps = newApps;
                    }
                }
            }

            ProcessList(_config.BlackListRules);
            ProcessList(_config.WhiteListRules);

            if (updatedEntries > 0)
            {
                ReloadRulesForCurrentMode(preserveSelection: true, loadIconsAsync: false);
                RefreshRuleGroups();
                RefreshProxyAndDnsFastRuleIndexes();
                SaveSettingsNow();
                ApplyConfig();
            }

            string title = GetLocalizedString("Hub_Settings_NormalizeRulePaths", "App paths in rules");
            string msg = unresolved.Count == 0
                ? string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    GetLocalizedString("Hub_Settings_NormalizeRulePathsDoneFormat", "Updated rule entries: {0}."),
                    updatedEntries)
                : string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    GetLocalizedString("Hub_Settings_NormalizeRulePathsPartialFormat", "Updated: {0}. Not found (app not running): {1}."),
                    updatedEntries,
                    string.Join(", ", unresolved.Take(5)));

            _appLogger.Info("Rules", msg);
            RequestShowNotification?.Invoke(title, msg, 4500);
            return updatedEntries;
        }

        internal async Task QuickCreateRuleFromLogAsync(ConnectionLog? log, bool viaProxy)
        {
            if (log == null) return;
            try
            {
                var (hostOnly, _) = WfpPathAndEndpointHelper.SplitEndpoint(log.PreferredRuleHost);
                string resolvedApp = ResolveFullAppPathForRule(log.ProcessName, log.ProcessPath);
                string targetApp = string.IsNullOrWhiteSpace(resolvedApp) ? "*" : resolvedApp;
                var icon = IconHelper.GetIconByProcessName(targetApp);

                var rule = new TrafficRule
                {
                    TargetApps = new List<string> { targetApp },
                    TargetHosts = string.IsNullOrWhiteSpace(hostOnly) ? new List<string>() : new List<string> { hostOnly },
                    Action = viaProxy ? RuleAction.Proxy : RuleAction.Direct,
                    GroupName = "QuickRules",
                    IsEnabled = true,
                    IsTemporary = false,
                    AppIcon = icon,
                    IconBase64 = icon != null ? IconHelper.ImageSourceToBase64(icon) : null
                };

                await RunOnUiThreadAsync(() =>
                {
                    StoreRule(rule, _config.CurrentMode, isTemporary: false);
                    SubscribeToItem(rule);
                    RulesList.Add(rule);
                    RequestSaveSettings();
                    ReloadRulesForCurrentMode(preserveSelection: true);
                    RefreshRuleGroups();
                    RefreshProxyAndDnsFastRuleIndexes();
                });

                string message = $"{targetApp} -> {hostOnly} ({(viaProxy ? "Proxy" : "Direct")})";
                await ShowLocalizedNotificationAsync("MainVm_RuleAddedTitle", "Rule Added", message);
            }
            catch (Exception ex)
            {
                var sanitized = SecretSanitizer.Sanitize(ex.Message);
                AppLoggerService.Instance.Error("Rules", $"Quick rule creation failed: {sanitized}");
                await ShowLocalizedNotificationAsync("MainVm_ErrorTitle", "Error", sanitized);
            }
        }

        private void ClearMonitorFilters()
        {
            MonitorSearchText = "";
            MonitorTypeFilter = "All";
            MonitorResultFilter = "All";
            MonitorProcessFilter = "";
            MonitorHostFilter = "";
            MonitorStatusFilter = "";
            MonitorDetailsFilter = "";
            MonitorCountryFilter = "";
        }

        internal void OnLogReceived(ConnectionLog log)
        {
            if (log == null) return;
            _pendingConnectionLogs.Enqueue(log);
            int count = Interlocked.Increment(ref _pendingConnectionLogCount);
            while (count > MaxPendingConnectionLogs && _pendingConnectionLogs.TryDequeue(out _))
            {
                count = Interlocked.Decrement(ref _pendingConnectionLogCount);
            }
            var monitorEvent = MapConnectionLogToMonitorEvent(log);
            if (!ShouldDeferViewUi("FirewallMonitor"))
            {
                QueueConnectionSiteIcon(monitorEvent);
            }
            FirewallMonitorVm.EnqueueEvent(monitorEvent);
        }

        public void SetHiddenTabUiPauseEnabled(bool enabled)
        {
            if (_pauseHiddenTabUiUpdates == enabled) return;
            _pauseHiddenTabUiUpdates = enabled;
            UpdateEffectiveUiPauseState();
        }

        private volatile bool _hasMainWindow;
        private volatile bool _isMainWindowMinimized;

        private bool ShouldDeferViewUi(string targetView)
        {
            var app = Application.Current;
            if (app?.Dispatcher != null && app.Dispatcher.CheckAccess())
            {
                var mainWindow = app.MainWindow;
                _hasMainWindow = mainWindow != null;
                _isMainWindowMinimized = mainWindow?.WindowState == WindowState.Minimized;
            }

            if (_isUiUpdatesPaused || _isMainWindowMinimized)
                return true;

            bool enforceTabPause = _pauseHiddenTabUiUpdates || _hasMainWindow;
            return enforceTabPause && !string.Equals(CurrentView, targetView, StringComparison.OrdinalIgnoreCase);
        }

        private bool _isLogsScrollPaused;
        private bool _hasPendingNewLogs;
        private bool _isActivityScrollPaused;
        private bool _hasPendingNewActivity;

        public bool HasPendingNewLogs
        {
            get => _hasPendingNewLogs;
            private set { if (_hasPendingNewLogs != value) { _hasPendingNewLogs = value; OnPropertyChanged(); } }
        }

        public bool HasPendingNewActivity
        {
            get => _hasPendingNewActivity;
            private set { if (_hasPendingNewActivity != value) { _hasPendingNewActivity = value; OnPropertyChanged(); } }
        }

        public void SetLogsScrollPaused(bool isPaused)
        {
            if (_isLogsScrollPaused == isPaused) return;
            _isLogsScrollPaused = isPaused;
            if (!isPaused && _logsDisplayDirty)
            {
                _logsDisplayDirty = false;
                HasPendingNewLogs = false;
                RebuildLogsDisplay();
            }
        }

        public void FlushPendingNewLogsFromScroll()
        {
            _isLogsScrollPaused = false;
            HasPendingNewLogs = false;
            if (_logsDisplayDirty)
            {
                _logsDisplayDirty = false;
                RebuildLogsDisplay();
            }
        }

        public void SetActivityScrollPaused(bool isPaused)
        {
            if (_isActivityScrollPaused == isPaused) return;
            _isActivityScrollPaused = isPaused;
            UpdateEffectiveUiPauseState();
            if (!isPaused)
            {
                HasPendingNewActivity = false;
            }
        }

        public void FlushPendingNewActivityFromScroll()
        {
            _isActivityScrollPaused = false;
            HasPendingNewActivity = false;
            UpdateEffectiveUiPauseState();
        }

        private void UpdateEffectiveUiPauseState()
        {
            bool monitorPaused = ShouldDeferViewUi("Monitor") || _isActivityScrollPaused;
            bool fwMonitorPaused = ShouldDeferViewUi("FirewallMonitor");
            bool logsDeferred = ShouldDeferViewUi("Logs") || _isLogsScrollPaused;

            _trafficMonitorService.SetUiRedrawPaused(monitorPaused);
            FirewallMonitorVm.SetUiUpdatesPaused(fwMonitorPaused);

            if (_isUiUpdatesPaused)
            {
                _uiBatchTimer.Stop();
            }
            else
            {
                if (!_skipStartupSideEffects)
                {
                    _uiBatchTimer.Start();
                }

                if (!logsDeferred && _logsDisplayDirty)
                {
                    _logsDisplayDirty = false;
                    RebuildLogsDisplay();
                }
            }
        }

        public void SetUiUpdatesPaused(bool isPaused)
        {
            if (_isUiUpdatesPaused == isPaused)
            {
                UpdateEffectiveUiPauseState();
                return;
            }
            _isUiUpdatesPaused = isPaused;
            UpdateEffectiveUiPauseState();
            if (!isPaused)
            {
                FlushPendingBatch();
            }
        }

        public void FlushPendingBatch()
        {
            var drainedChronological = new List<ConnectionLog>();
            while (_pendingConnectionLogs.TryDequeue(out var log))
            {
                Interlocked.Decrement(ref _pendingConnectionLogCount);
                drainedChronological.Add(log);
            }

            IReadOnlyList<ConnectionLog>? wfpSnapshot = Interlocked.Exchange(ref _pendingWfpLogsSnapshot, null);

            if (_isUiUpdatesPaused)
            {
                if (drainedChronological.Count > 0)
                {
                    _pausedLogsBuffer.AddRange(drainedChronological);
                    if (_pausedLogsBuffer.Count > MaxPendingConnectionLogs)
                    {
                        _pausedLogsBuffer.RemoveRange(0, _pausedLogsBuffer.Count - MaxPendingConnectionLogs);
                    }
                }

                if (wfpSnapshot != null)
                {
                    _pendingPausedWfpLogs = wfpSnapshot;
                }
            }
            else
            {
                bool hasStreamChanges = _pausedLogsBuffer.Count > 0 || drainedChronological.Count > 0;
                if (_pausedLogsBuffer.Count > 0)
                {
                    foreach (var paused in _pausedLogsBuffer)
                    {
                        AddConnectionLogToBuffers(paused);
                    }
                    _pausedLogsBuffer.Clear();
                }

                foreach (var item in drainedChronological)
                {
                    AddConnectionLogToBuffers(item);
                }

                IReadOnlyList<ConnectionLog>? effectiveWfp = wfpSnapshot ?? _pendingPausedWfpLogs;
                _pendingPausedWfpLogs = null;

                if (effectiveWfp != null)
                {
                    _latestWfpLogsSnapshot = effectiveWfp;
                    _logsDataVersion++;
                }

                if (hasStreamChanges || effectiveWfp != null)
                {
                    if (_isActivityScrollPaused && hasStreamChanges)
                    {
                        HasPendingNewActivity = true;
                    }

                    if (ShouldDeferViewUi("Logs") || _isLogsScrollPaused)
                    {
                        _logsDisplayDirty = true;
                        if (_isLogsScrollPaused)
                        {
                            HasPendingNewLogs = true;
                        }
                    }
                    else
                    {
                        _logsDisplayDirty = false;
                        HasPendingNewLogs = false;
                        RebuildLogsDisplay();
                    }
                }
            }

            if (!ShouldDeferViewUi("FirewallMonitor"))
            {
                FirewallMonitorVm.FlushPendingEvents();
            }
        }

        private void AddConnectionLogToBuffers(ConnectionLog log)
        {
            _logsBuffer.Add(log);
            _logsDataVersion++;
        }

        private static void MergeConnectionLogs(ConnectionLog target, ConnectionLog incoming)
        {
            target.RepeatCount += Math.Max(1, incoming.RepeatCount);
            if (incoming.TimestampUtc >= target.TimestampUtc)
            {
                target.TimestampUtc = incoming.TimestampUtc;
                if (!string.IsNullOrWhiteSpace(incoming.Time))
                {
                    target.Time = incoming.Time;
                }
                if (!string.IsNullOrWhiteSpace(incoming.BlockReason))
                {
                    target.BlockReason = incoming.BlockReason;
                }
            }
            if (target.AppIcon == null && incoming.AppIcon != null)
            {
                target.AppIcon = incoming.AppIcon;
            }
            if (target.SiteIcon == null && incoming.SiteIcon != null)
            {
                target.SiteIcon = incoming.SiteIcon;
            }
            if (string.IsNullOrWhiteSpace(target.CountryFlagUrl) && !string.IsNullOrWhiteSpace(incoming.CountryFlagUrl))
            {
                target.CountryFlagUrl = incoming.CountryFlagUrl;
            }
        }

        private void RebuildLogsDisplay()
        {
            if (_logsDataVersion == _lastRebuiltLogsVersion)
            {
                return;
            }
            _lastRebuiltLogsVersion = _logsDataVersion;
            LogsRebuildCountForTest++;

            var batchLogs = (BatchObservableCollection<ConnectionLog>)Logs;
            List<ConnectionLog> items;

            if (!HideDuplicates)
            {
                if (_latestWfpLogsSnapshot.Count == 0)
                {
                    items = _logsBuffer.GetRawNewestFirst();
                }
                else
                {
                    var combined = new PerAppQuotaRingBuffer<ConnectionLog>(MaxVisibleConnectionLogs);
                    foreach (var log in _logsBuffer.GetRawOldestFirst())
                    {
                        combined.Add(log.ProcessName, log);
                    }
                    for (int i = _latestWfpLogsSnapshot.Count - 1; i >= 0; i--)
                    {
                        var wfp = _latestWfpLogsSnapshot[i];
                        combined.Add(wfp.ProcessName, wfp);
                    }
                    items = combined.ToListNewestFirst()
                        .OrderByDescending(l => l.TimestampUtc)
                        .ToList();
                }
            }
            else
            {
                var streamNewestFirst = _logsBuffer.GetAggregatedNewestFirst();
                if (_latestWfpLogsSnapshot.Count == 0)
                {
                    items = streamNewestFirst;
                }
                else
                {
                    var wfpAggregated = new Dictionary<LogDuplicateKey, ConnectionLog>(LogDuplicateKeyComparer.Instance);
                    var wfpOrdered = new List<ConnectionLog>();
                    foreach (var wfp in _latestWfpLogsSnapshot)
                    {
                        var key = LogDuplicateKey.From(wfp);
                        if (wfpAggregated.TryGetValue(key, out var existing))
                        {
                            MergeConnectionLogs(existing, wfp);
                        }
                        else
                        {
                            var clone = wfp.CloneForAggregation();
                            wfpAggregated[key] = clone;
                            wfpOrdered.Add(clone);
                        }
                    }

                    items = wfpOrdered
                        .Concat(streamNewestFirst)
                        .OrderByDescending(l => l.TimestampUtc)
                        .Take(MaxVisibleConnectionLogs)
                        .ToList();
                }
            }

            ConnectionLog? previousSelection = _selectedLog;
            bool modeChanged = !_hasRebuiltLogsDisplay || _lastRebuiltHideDuplicates != HideDuplicates;
            _hasRebuiltLogsDisplay = true;
            _lastRebuiltHideDuplicates = HideDuplicates;

            bool usedFullReplace = modeChanged || batchLogs.Count == 0 || items.Count == 0
                || !TryApplyIncrementalLogsUpdate(batchLogs, items, MaxVisibleConnectionLogs);
            if (usedFullReplace)
            {
                batchLogs.ReplaceAll(items);
            }

            if (previousSelection != null && (usedFullReplace || !ReferenceEquals(_selectedLog, previousSelection)))
            {
                SelectedLog = ScrollAndSelectionPreserver.FindRestoredSelection(
                    items,
                    previousSelection,
                    (l, prev) =>
                        l.Type == prev.Type &&
                        l.Direction == prev.Direction &&
                        string.Equals(l.ProcessName, prev.ProcessName, StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(l.Host, prev.Host, StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(l.Result, prev.Result, StringComparison.OrdinalIgnoreCase));
            }

            EnqueueVisibleConnectionSiteIcons(items);
        }

        private static bool TryApplyIncrementalLogsUpdate(
            BatchObservableCollection<ConnectionLog> target,
            List<ConnectionLog> desired,
            int maxCount)
        {
            const int MaxIncrementalEdits = 128;

            int desiredCount = Math.Min(desired.Count, maxCount);
            if (target.Count == desiredCount)
            {
                bool identical = true;
                for (int i = 0; i < desiredCount; i++)
                {
                    if (!ReferenceEquals(target[i], desired[i]))
                    {
                        identical = false;
                        break;
                    }
                }
                if (identical)
                {
                    return true;
                }
            }

            var desiredSet = new HashSet<ConnectionLog>(desiredCount, ReferenceEqualityComparer.Instance);
            for (int i = 0; i < desiredCount; i++)
            {
                desiredSet.Add(desired[i]);
            }

            int removals = 0;
            for (int i = target.Count - 1; i >= 0; i--)
            {
                if (!desiredSet.Contains(target[i]))
                {
                    removals++;
                }
            }

            int additions = desiredCount - (target.Count - removals);
            if (removals + Math.Max(0, additions) > MaxIncrementalEdits)
            {
                return false;
            }

            for (int i = target.Count - 1; i >= 0; i--)
            {
                if (!desiredSet.Contains(target[i]))
                {
                    target.RemoveAt(i);
                }
            }

            int movesAndInserts = 0;
            for (int i = 0; i < desiredCount; i++)
            {
                ConnectionLog item = desired[i];
                if (i < target.Count && ReferenceEquals(target[i], item))
                {
                    continue;
                }

                int existingIdx = -1;
                for (int j = i + 1; j < target.Count; j++)
                {
                    if (ReferenceEquals(target[j], item))
                    {
                        existingIdx = j;
                        break;
                    }
                }

                if (existingIdx >= 0)
                {
                    target.Move(existingIdx, i);
                }
                else
                {
                    target.Insert(i, item);
                }

                movesAndInserts++;
                if (movesAndInserts > MaxIncrementalEdits)
                {
                    return false;
                }
            }

            while (target.Count > maxCount)
            {
                target.RemoveAt(target.Count - 1);
            }

            return true;
        }

        private void EnqueueVisibleConnectionSiteIcons(IEnumerable<ConnectionLog> items)
        {
            const int MaxVisibleIconBatch = 60;
            int queued = 0;
            foreach (ConnectionLog item in items)
            {
                if (queued >= MaxVisibleIconBatch)
                {
                    break;
                }

                if (item.SiteIcon != null || string.IsNullOrWhiteSpace(item.Host))
                {
                    continue;
                }

                if (FeedProcessFilterHelper.MatchesHiddenProcess(_hiddenProcessSet, item.ProcessName, item.ProcessPath))
                {
                    continue;
                }

                if (_queuedConnectionIconLogs.TryGetValue(item, out _))
                {
                    continue;
                }

                _queuedConnectionIconLogs.AddOrUpdate(item, item);
                QueueConnectionSiteIcon(item);
                queued++;
            }
        }

        private void HideProcessFromFeed(object? parameter)
        {
            string? processName = parameter switch
            {
                ConnectionLog log => log.ProcessName,
                ConnectionHistoryItem item => item.ProcessName,
                ProcessTrafficData proc => proc.ProcessName,
                FirewallMonitorEvent evt => evt.ProcessName,
                string s => s,
                _ => null
            };
            if (string.IsNullOrWhiteSpace(processName)) return;

            var trimmed = processName.Trim();
            if (!_hiddenProcessSet.Add(trimmed)) return;

            ApplyHiddenProcessesUpdate(syncToMonitor: true, saveSettings: true);
        }

        private void UnhideProcessFromFeed(string? processName)
        {
            if (string.IsNullOrWhiteSpace(processName)) return;
            if (!_hiddenProcessSet.Remove(processName.Trim())) return;

            ApplyHiddenProcessesUpdate(syncToMonitor: true, saveSettings: true);
        }

        private void ClearHiddenProcessesFromFeed()
        {
            if (_hiddenProcessSet.Count == 0) return;
            _hiddenProcessSet.Clear();
            ApplyHiddenProcessesUpdate(syncToMonitor: true, saveSettings: true);
        }

        private void SyncHiddenProcessesFromMonitor(IReadOnlyCollection<string> processes)
        {
            var next = new HashSet<string>(processes ?? Array.Empty<string>(), StringComparer.OrdinalIgnoreCase);
            if (_hiddenProcessSet.SetEquals(next)) return;

            _hiddenProcessSet.Clear();
            foreach (var p in next)
            {
                _hiddenProcessSet.Add(p);
            }

            ApplyHiddenProcessesUpdate(syncToMonitor: false, saveSettings: true);
        }

        private void ApplyHiddenProcessesUpdate(bool syncToMonitor, bool saveSettings)
        {
            var ordered = _hiddenProcessSet.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToList();
            _config.HiddenFeedProcesses = ordered;
            ((BatchObservableCollection<string>)HiddenProcesses).ReplaceAll(ordered);
            if (_hiddenProcessSet.Count == 0)
            {
                IsHiddenLogsPopupOpen = false;
                IsHiddenActivityPopupOpen = false;
            }
            OnPropertyChanged(nameof(HasHiddenProcesses));
            OnPropertyChanged(nameof(HiddenProcessesButtonText));

            LogsView?.Refresh();
            MonitoredProcessesView?.Refresh();
            MonitorConnectionsView?.Refresh();
            if (saveSettings)
            {
                RequestSaveSettings();
            }
        }

        private void StartFirewallMonitorPolling()
        {
            _fwPollCts?.Cancel();
            var cts = new CancellationTokenSource();
            _fwPollCts = cts;
            _ = Task.Run(async () =>
            {
                try
                {
                    while (!cts.Token.IsCancellationRequested)
                    {
                        await RefreshWfpBlockedEventsAsync().ConfigureAwait(false);
                        await RefreshCoreConnectionLogsAsync().ConfigureAwait(false);
                        await PollLiveOsConnectionsAsync().ConfigureAwait(false);
                        await Task.Delay(TimeSpan.FromSeconds(3), cts.Token).ConfigureAwait(false);
                    }
                }
                catch (OperationCanceledException ex)
                {
                    AppLoggerService.Instance.Debug("Monitor", SecretSanitizer.Sanitize($"Firewall monitor polling cancelled: {ex.Message}"));
                }
                catch (Exception ex)
                {
                    AppLoggerService.Instance.Debug("Monitor", SecretSanitizer.Sanitize($"Firewall monitor polling stopped: {ex.Message}"));
                }
            }, cts.Token);
        }

        internal static string ResolveOsConnectionAppId(string? processPath, string? processName)
        {
            if (!string.IsNullOrWhiteSpace(processPath))
            {
                return processPath!;
            }
            if (string.IsNullOrWhiteSpace(processName)
                || processName.StartsWith("pid:", StringComparison.OrdinalIgnoreCase))
            {
                return "Unknown";
            }
            return processName;
        }

        internal async Task PollLiveOsConnectionsAsync()
        {
            try
            {
                var isTun = RoutingMode is ProxyRoutingMode.Tun or ProxyRoutingMode.Mixed;
                var events = await Task.Run(() =>
                {
                    var conns = LiveOsConnectionScanner.GetActiveTcpConnections();
                    var result = new List<FirewallMonitorEvent>(conns.Count);
                    var iconBatchCache = new Dictionary<string, ImageSource?>(StringComparer.OrdinalIgnoreCase);

                    foreach (var c in conns)
                    {
                        var eval = _networkCoordinator.EvaluateConnection(new PolicySimulateRequestDto
                        {
                            AppId = ResolveOsConnectionAppId(c.ProcessPath, c.ProcessName),
                            Destination = c.RemoteIp,
                            Zone = TcpProxyService.ClassifyNetworkZone(c.RemoteIp),
                            ViaLocalProxyEndpoint = false
                        });

                        var decision = eval.Action switch
                        {
                            "Block" => eval.ReasonCode.Contains("DefaultDeny", StringComparison.OrdinalIgnoreCase)
                                ? MonitorDecision.BlockedDefaultDeny
                                : MonitorDecision.BlockedRule,
                            "Proxy" => MonitorDecision.AllowedProxy,
                            _ => MonitorDecision.AllowedDirect
                        };

                        var reason = string.IsNullOrWhiteSpace(eval.Explanation)
                            ? eval.ReasonCode
                            : $"{eval.ReasonCode}: {eval.Explanation}";

                        ImageSource? icon = null;
                        if (!string.IsNullOrWhiteSpace(c.ProcessPath))
                        {
                            if (!iconBatchCache.TryGetValue(c.ProcessPath, out icon))
                            {
                                icon = IconHelper.GetIconByPath(c.ProcessPath, c.ProcessName);
                                iconBatchCache[c.ProcessPath] = icon;
                            }
                        }

                        string? resolvedOsDomain = DnsDomainCorrelationService.ResolveDomainOrQueueLookup(c.RemoteIp, out bool isExactOsForward);

                        result.Add(new FirewallMonitorEvent
                        {
                            TimestampUtc = DateTimeOffset.UtcNow,
                            ProcessName = c.ProcessName,
                            ProcessPath = c.ProcessPath,
                            AppIcon = icon,
                            Destination = c.RemoteIp,
                            Port = c.RemotePort,
                            ResolvedDomain = resolvedOsDomain,
                            IsExactForwardDomain = isExactOsForward,
                            Transport = isTun ? MonitorTransport.Tun : MonitorTransport.Wfp,
                            Decision = decision,
                            RuleIdOrReason = reason,
                            IsActiveConnection = true
                        });
                    }

                    return result;
                }).ConfigureAwait(false);

                FirewallMonitorVm.EnqueueNewOsConnections(events);
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Debug("Monitor", SecretSanitizer.Sanitize($"OS connection polling warning: {ex.Message}"));
            }
        }

        private static FirewallMonitorEvent MapConnectionLogToMonitorEvent(ConnectionLog log)
        {
            var (host, port) = WfpPathAndEndpointHelper.SplitEndpoint(log.Host);

            var result = log.Result ?? string.Empty;
            var blockReason = log.BlockReason ?? string.Empty;
            var combined = string.IsNullOrWhiteSpace(blockReason) ? result : $"{result} {blockReason}";

            bool isTunTransport = !log.IsWfpBlocked && (
                string.Equals(result, "TUN", StringComparison.OrdinalIgnoreCase)
                || result.StartsWith("TUN ", StringComparison.OrdinalIgnoreCase)
                || result.StartsWith("TUN:", StringComparison.OrdinalIgnoreCase)
                || result.Contains(" TUN ", StringComparison.OrdinalIgnoreCase)
                || result.Contains("(TUN)", StringComparison.OrdinalIgnoreCase)
                || result.Contains("[TUN]", StringComparison.OrdinalIgnoreCase));

            var transport = log.IsWfpBlocked
                ? MonitorTransport.Wfp
                : isTunTransport
                    ? MonitorTransport.Tun
                    : MonitorTransport.Proxy;

            bool looksLikeNetworkError =
                result.StartsWith("Failed", StringComparison.OrdinalIgnoreCase)
                || combined.Contains("Upstream closed", StringComparison.OrdinalIgnoreCase)
                || combined.Contains("0 bytes received", StringComparison.OrdinalIgnoreCase)
                || combined.Contains("Empty Response", StringComparison.OrdinalIgnoreCase)
                || combined.Contains("неизвестен", StringComparison.OrdinalIgnoreCase)
                || combined.Contains("no such host", StringComparison.OrdinalIgnoreCase)
                || combined.Contains("Name or service not known", StringComparison.OrdinalIgnoreCase)
                || combined.Contains("timeout", StringComparison.OrdinalIgnoreCase)
                || combined.Contains("timed out", StringComparison.OrdinalIgnoreCase)
                || combined.Contains("refused", StringComparison.OrdinalIgnoreCase)
                || combined.Contains("reset", StringComparison.OrdinalIgnoreCase)
                || combined.Contains("unreachable", StringComparison.OrdinalIgnoreCase)
                || combined.Contains("aborted", StringComparison.OrdinalIgnoreCase)
                || combined.Contains("Failed", StringComparison.OrdinalIgnoreCase)
                || combined.Contains("Error", StringComparison.OrdinalIgnoreCase)
                || combined.Contains("Unknown", StringComparison.OrdinalIgnoreCase);

            var decision = log.IsWfpBlocked
                ? MonitorDecision.BlockedWfp
                : result.Contains("DefaultDeny", StringComparison.OrdinalIgnoreCase)
                    ? MonitorDecision.BlockedDefaultDeny
                    : looksLikeNetworkError
                        ? MonitorDecision.NetworkError
                        : result.Contains("Block", StringComparison.OrdinalIgnoreCase)
                            || result.Contains("Denied", StringComparison.OrdinalIgnoreCase)
                            || result.Contains("Forbidden", StringComparison.OrdinalIgnoreCase)
                            || result.Contains("403", StringComparison.OrdinalIgnoreCase)
                            ? MonitorDecision.BlockedRule
                            : result.Contains("Direct", StringComparison.OrdinalIgnoreCase)
                                ? MonitorDecision.AllowedDirect
                                : MonitorDecision.AllowedProxy;

            return new FirewallMonitorEvent
            {
                TimestampUtc = log.TimestampUtc,
                ProcessName = string.IsNullOrWhiteSpace(log.ProcessName) ? "System" : log.ProcessName,
                ProcessPath = log.ProcessPath ?? string.Empty,
                AppIcon = log.AppIcon,
                Destination = host,
                Port = port,
                Transport = transport,
                Direction = log.Direction,
                Decision = decision,
                RuleIdOrReason = !string.IsNullOrWhiteSpace(log.BlockReason) ? log.BlockReason : result
            };
        }

        private void OnMonitorConnectionCreated(ConnectionHistoryItem connection)
        {
            if (connection == null) return;
            if (!FeedProcessFilterHelper.MatchesHiddenProcess(_hiddenProcessSet, connection.ProcessName, connection.ProcessPath))
            {
                QueueConnectionSiteIcon(connection);
            }
        }

        private void OnOverallStatsUpdated()
        {
            Application.Current?.Dispatcher.BeginInvoke(DispatcherPriority.Background, new Action(() =>
            {
                OnPropertyChanged(nameof(HeaderDownloadSpeedText));
                OnPropertyChanged(nameof(HeaderUploadSpeedText));
                OnPropertyChanged(nameof(HeaderActiveConnectionsText));
            }));
        }

        private void QueueConnectionSiteIcon(ConnectionLog log)
        {
            string host = !string.IsNullOrWhiteSpace(log.ResolvedDomain) ? log.ResolvedDomain! : log.Host;
            if (string.IsNullOrWhiteSpace(host)) return;
            Interlocked.Increment(ref _queuedConnectionIconCount);
            _connectionIconQueue.Writer.TryWrite(new ConnectionIconRequest(host, icon =>
            {
                if (icon != null && (string.Equals(log.Host, host, StringComparison.Ordinal) || string.Equals(log.ResolvedDomain, host, StringComparison.Ordinal)))
                    log.SiteIcon = icon;
            }));
        }

        private void QueueConnectionSiteIcon(ConnectionHistoryItem connection)
        {
            string host = !string.IsNullOrWhiteSpace(connection.ResolvedDomain) ? connection.ResolvedDomain! : connection.Host;
            if (string.IsNullOrWhiteSpace(host)) return;
            _connectionIconQueue.Writer.TryWrite(new ConnectionIconRequest(host, icon =>
            {
                if (icon != null && (string.Equals(connection.Host, host, StringComparison.Ordinal) || string.Equals(connection.ResolvedDomain, host, StringComparison.Ordinal)))
                    connection.SiteIcon = icon;
            }));
        }

        private void EnqueueVisibleMonitorEventSiteIcons()
        {
            if (ShouldDeferViewUi("FirewallMonitor"))
            {
                return;
            }

            const int MaxVisibleMonitorIconBatch = 60;
            int queued = 0;
            foreach (FirewallMonitorEvent ev in FirewallMonitorVm.FilteredEvents)
            {
                if (queued >= MaxVisibleMonitorIconBatch)
                {
                    break;
                }

                if (ev == null || ev.SiteIcon != null)
                {
                    continue;
                }

                string host = !string.IsNullOrWhiteSpace(ev.ResolvedDomain) ? ev.ResolvedDomain! : ev.Destination;
                if (string.IsNullOrWhiteSpace(host) || System.Net.IPAddress.TryParse(host.Trim(), out _))
                {
                    continue;
                }

                if (FeedProcessFilterHelper.MatchesHiddenProcess(_hiddenProcessSet, ev.ProcessName, ev.ProcessPath))
                {
                    continue;
                }

                QueueConnectionSiteIcon(ev);
                queued++;
            }
        }

        private void QueueConnectionSiteIcon(FirewallMonitorEvent monitorEvent)
        {
            if (monitorEvent == null || monitorEvent.SiteIcon != null) return;
            string host = !string.IsNullOrWhiteSpace(monitorEvent.ResolvedDomain)
                ? monitorEvent.ResolvedDomain!
                : monitorEvent.Destination;
            if (string.IsNullOrWhiteSpace(host)) return;
            if (System.Net.IPAddress.TryParse(host.Trim(), out _)) return;
            if (FeedProcessFilterHelper.MatchesHiddenProcess(_hiddenProcessSet, monitorEvent.ProcessName, monitorEvent.ProcessPath)) return;
            _connectionIconQueue.Writer.TryWrite(new ConnectionIconRequest(host, icon =>
            {
                if (icon != null)
                    monitorEvent.SiteIcon = icon;
            }));
        }

        private async Task ProcessConnectionIconQueueAsync(CancellationToken token)
        {
            try
            {
                await foreach (ConnectionIconRequest request in
                    _connectionIconQueue.Reader.ReadAllAsync(token).ConfigureAwait(false))
                {
                    ImageSource? icon = await _siteIconCacheService
                        .GetFirstIconAsync(new[] { request.Host }, token)
                        .ConfigureAwait(false);

                    if (Application.Current == null || token.IsCancellationRequested)
                        continue;

                    await Application.Current.Dispatcher.InvokeAsync(
                        () => request.Assign(icon),
                        DispatcherPriority.Background,
                        token);
                }
            }
            catch (OperationCanceledException) { }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Debug("Icons", SecretSanitizer.Sanitize($"Connection icon queue stopped: {ex.Message}"));
            }
        }

        private void StartEnforcementLoop()
        {
            // Enforcement loop disabled for TUN mode
            // _enforceCts?.Cancel(); _enforceCts = new CancellationTokenSource();
            // Task.Run(async () => { while (!_enforceCts.Token.IsCancellationRequested) { await Task.Delay(5000); if (IsProxyRunning) _proxyService.EnforceSystemProxy(); } }, _enforceCts.Token);
        }

        private void OnItemPropertyChanged(object? sender, PropertyChangedEventArgs e)
        {
            if (sender is TrafficRule)
            {
                InvalidateRuleProjectionCaches();
            }

            if (sender is TrafficRule rule && e.PropertyName == nameof(TrafficRule.TargetHosts))
                QueueSiteIconLoad(rule);
            if (sender is TrafficRule dirRule && e.PropertyName == nameof(TrafficRule.BlockDirection) && !_suppressSave && dirRule.ExpandedDirections.Count > 0)
                dirRule.ExpandedDirections.Clear();

            var triggers = new HashSet<string> { nameof(TrafficRule.IsEnabled), nameof(TrafficRule.ProxyId), nameof(TrafficRule.TargetApps), nameof(TrafficRule.TargetHosts), nameof(TrafficRule.Action), nameof(TrafficRule.GroupName), nameof(TrafficRule.BlockDirection), nameof(ProxyItem.Name), nameof(ProxyItem.IsEnabled), nameof(ProxyItem.IpAddress), nameof(ProxyItem.Port), nameof(ProxyItem.Username), nameof(ProxyItem.Password), nameof(ProxyItem.CountryCode), nameof(ProxyItem.SpeedMBps), nameof(ProxyItem.UseTls), nameof(ProxyItem.UseSsl), nameof(TrafficRule.IconBase64), nameof(ProxyItem.Type) };

            // Warning removed as support is being implemented

            if (!string.IsNullOrEmpty(e.PropertyName) && triggers.Contains(e.PropertyName))
            {
                RequestSaveSettings();
                RefreshTunIfRunning();

                // If Proxy Type or IsEnabled changed, re-evaluate TUN eligibility
                if (e.PropertyName is nameof(ProxyItem.Type) or nameof(ProxyItem.IsEnabled))
                {
                    OnPropertyChanged(nameof(CanEnableTunMode));
                    if (!_isSyncingSubscriptions && IsTunMode && !CanEnableTunMode) IsTunMode = false;
                }
            }
        }

        private void OnCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
        {
            if (_suppressSave || _isSyncingSubscriptions) return;
            if (e.NewItems != null) foreach (INotifyPropertyChanged item in e.NewItems) SubscribeToItem(item);
            if (e.OldItems != null) foreach (INotifyPropertyChanged item in e.OldItems) item.PropertyChanged -= OnItemPropertyChanged;

            // Collection changed, re-evaluate TUN eligibility (TunProxy might have changed/removed)
            OnPropertyChanged(nameof(CanEnableTunMode));
            if (IsTunMode && !CanEnableTunMode) IsTunMode = false;

            RequestSaveSettings();
            RefreshTunIfRunning();
        }

        private void SubscribeToItem(INotifyPropertyChanged item, bool queueSiteIcon = true)
        {
            item.PropertyChanged -= OnItemPropertyChanged;
            item.PropertyChanged += OnItemPropertyChanged;
            if (queueSiteIcon && item is TrafficRule rule)
                QueueSiteIconLoad(rule);
        }

        private void QueueRuleIconsLoadAsync(IReadOnlyList<TrafficRule> rules)
        {
            if (_skipStartupSideEffects || rules == null || rules.Count == 0)
                return;

            _ruleIconsCts?.Cancel();
            var cts = new CancellationTokenSource();
            _ruleIconsCts = cts;
            var token = cts.Token;

            _ = Task.Run(async () =>
            {
                try
                {
                    bool anyNewBase64 = false;
                    var appIconUpdates = new List<(TrafficRule Rule, ImageSource? Icon, string? NewBase64)>();

                    foreach (var r in rules)
                    {
                        if (token.IsCancellationRequested) return;
                        if (r.AppIcon != null) continue;

                        ImageSource? loadedIcon = null;
                        string? newBase64 = null;

                        if (!string.IsNullOrEmpty(r.IconBase64))
                        {
                            loadedIcon = IconHelper.Base64ToImageSource(r.IconBase64);
                        }
                        else if (r.TargetApps.Any())
                        {
                            loadedIcon = IconHelper.GetIconByProcessName(r.TargetApps.First());
                            if (loadedIcon != null)
                            {
                                newBase64 = IconHelper.ImageSourceToBase64(loadedIcon);
                                if (!string.IsNullOrEmpty(newBase64))
                                {
                                    anyNewBase64 = true;
                                }
                            }
                        }

                        if (loadedIcon != null || !string.IsNullOrEmpty(newBase64))
                        {
                            appIconUpdates.Add((r, loadedIcon, newBase64));
                        }
                    }

                    if (appIconUpdates.Count > 0 && !token.IsCancellationRequested)
                    {
                        var dispatcher = Application.Current?.Dispatcher;
                        if (dispatcher != null)
                        {
                            await dispatcher.InvokeAsync(() =>
                            {
                                bool prevSuppress = _suppressSave;
                                _suppressSave = true;
                                try
                                {
                                    foreach (var (rule, icon, b64) in appIconUpdates)
                                    {
                                        if (icon != null) rule.AppIcon = icon;
                                        if (!string.IsNullOrEmpty(b64)) rule.IconBase64 = b64;
                                    }
                                    _cachedSelectedGroupApps = null;
                                    OnPropertyChanged(nameof(SelectedGroupApps));
                                }
                                finally
                                {
                                    _suppressSave = prevSuppress;
                                }
                                if (anyNewBase64)
                                {
                                    RequestSaveSettings();
                                }
                            }, DispatcherPriority.Background, token);
                        }
                    }

                    // Load site favicons with bounded concurrency so startup/mode switch stays smooth
                    var siteTasks = rules.Select(async rule =>
                    {
                        if (token.IsCancellationRequested) return;
                        string signature = GetSiteIconSignature(rule);
                        await _siteIconConcurrency.WaitAsync(token).ConfigureAwait(false);
                        try
                        {
                            if (token.IsCancellationRequested) return;
                            ImageSource? siteIcon = await _siteIconCacheService
                                .GetFirstIconAsync(rule.TargetHosts.ToArray())
                                .ConfigureAwait(false);
                            if (siteIcon == null || token.IsCancellationRequested) return;

                            var dispatcher = Application.Current?.Dispatcher;
                            if (dispatcher != null)
                            {
                                await dispatcher.InvokeAsync(() =>
                                {
                                    if (GetSiteIconSignature(rule) == signature)
                                    {
                                        rule.SiteIcon = siteIcon;
                                    }
                                }, DispatcherPriority.Background, token);
                            }
                        }
                        catch (OperationCanceledException ex)
                        {
                            AppLoggerService.Instance.Debug("Icons", SecretSanitizer.Sanitize($"Rule site icon cancelled: {ex.Message}"));
                        }
                        catch (Exception ex)
                        {
                            AppLoggerService.Instance.Debug("Icons", SecretSanitizer.Sanitize($"Rule site icon skipped: {ex.Message}"));
                        }
                        finally
                        {
                            _siteIconConcurrency.Release();
                        }
                    });

                    await Task.WhenAll(siteTasks).ConfigureAwait(false);
                }
                catch (OperationCanceledException ex)
                {
                    AppLoggerService.Instance.Debug("Icons", SecretSanitizer.Sanitize($"Background rule icon loader cancelled: {ex.Message}"));
                }
                catch (Exception ex)
                {
                    AppLoggerService.Instance.Debug("Icons", SecretSanitizer.Sanitize($"Background rule icon loader stopped: {ex.Message}"));
                }
            }, token);
        }

        private void QueueSiteIconLoad(TrafficRule rule)
        {
            string signature = GetSiteIconSignature(rule);
            rule.SiteIcon = null;
            _ = LoadSiteIconAsync(rule, signature);
        }

        private async Task LoadSiteIconAsync(TrafficRule rule, string signature)
        {
            try
            {
                ImageSource? icon = await _siteIconCacheService
                    .GetFirstIconAsync(rule.TargetHosts.ToArray())
                    .ConfigureAwait(false);

                if (Application.Current == null)
                    return;

                await Application.Current.Dispatcher.InvokeAsync(() =>
                {
                    if (GetSiteIconSignature(rule) == signature)
                    {
                        rule.SiteIcon = icon;
                    }
                }, DispatcherPriority.Background);
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Debug("Icons", SecretSanitizer.Sanitize($"Site icon load skipped: {ex.Message}"));
            }
        }

        private static string GetSiteIconSignature(TrafficRule rule) =>
            string.Join("\n", rule.TargetHosts);

        private void RequestSaveSettings()
        {
            if (_suppressSave) return;
            try
            {
                ApplyConfig();
            }
            catch (Exception ex)
            {
                ReportSanitizedError("Config", "MainVm_ConfigApplyFailedFormat", "Failed to apply configuration: {0}", ex);
            }
            _saveDebounceCts?.Cancel();
            _saveDebounceCts?.Dispose();
            _saveDebounceCts = new CancellationTokenSource();
            _ = SaveSettingsAfterDelayAsync(_saveDebounceCts.Token);
        }

        internal async Task SaveSettingsAfterDelayAsync(CancellationToken token)
        {
            try
            {
                await Task.Delay(500, token);
                AppSettings data;
                var dispatcher = Application.Current?.Dispatcher;
                if (dispatcher == null || dispatcher.CheckAccess())
                {
                    data = CreateSettingsSnapshot();
                }
                else
                {
                    data = await dispatcher.InvokeAsync(CreateSettingsSnapshot);
                }

                bool saved = await _settingsService.SaveAsync(data, token);
                if (!saved && !token.IsCancellationRequested)
                {
                    ReportSettingsSaveFailure("MainVm_SettingsSaveFailedFormat", "Failed to save settings: {0}", _settingsService.LastSaveError);
                }
            }
            catch (OperationCanceledException) { }
            catch (Exception ex)
            {
                ReportSanitizedError("Settings", "MainVm_SettingsSaveFailedFormat", "Failed to save settings: {0}", ex);
            }
        }

        private void SaveSettingsNow()
        {
            SaveSettingsCore();
        }

        internal bool SaveSettingsCore()
        {
            try
            {
                ApplyConfig();
                if (!_settingsService.TrySave(CreateSettingsSnapshot(), null, out string? errorMessage))
                {
                    ReportSettingsSaveFailure("MainVm_SettingsSaveFailedFormat", "Failed to save settings: {0}", errorMessage);
                    return false;
                }
                return true;
            }
            catch (Exception ex)
            {
                ReportSanitizedError("Settings", "MainVm_SettingsSaveFailedFormat", "Failed to save settings: {0}", ex);
                return false;
            }
        }

        private string? _lastSeenVersion;
        public string? LastSeenVersion
        {
            get => _lastSeenVersion;
            set { _lastSeenVersion = value; OnPropertyChanged(); }
        }

        private AppSettings CreateSettingsSnapshot()
        {
            EnsureProxyNames(Proxies);
            return new AppSettings
            {
                IsAutoStart = IsAutoStart,
                AutoStartProxyOnLaunch = AutoStartProxyOnLaunch,
                DisableFileLogging = DisableFileLogging,
                PreventScreenCapture = PreventScreenCapture,
                IsProxyRunning = IsProxyRunning,
                CheckUpdateOnStartup = CheckUpdateOnStartup,
                LastSeenVersion = _lastSeenVersion,
                Proxies = Proxies
                    .Where(p => !p.IsSubscription && !p.Id.StartsWith("sub:", StringComparison.OrdinalIgnoreCase))
                    .ToList(),
                Config = _config,
                Profiles = Profiles.ToList(),
                ActiveProfileId = _activeProfileId
            };
        }

        internal async Task<bool> SaveSettingsCoreAsync()
        {
            try
            {
                ApplyConfig();
                bool saved = await _settingsService.SaveAsync(CreateSettingsSnapshot());
                if (!saved)
                {
                    ReportSettingsSaveFailure("MainVm_SettingsSaveFailedFormat", "Failed to save settings: {0}", _settingsService.LastSaveError);
                }
                return saved;
            }
            catch (Exception ex)
            {
                ReportSanitizedError("Settings", "MainVm_SettingsSaveFailedFormat", "Failed to save settings: {0}", ex);
                return false;
            }
        }

        private void MarkDohSettingsChanged()
        {
            if (_suppressSave) return;
            DohSaveStatus = GetLocalizedString("MainVm_DohUnsaved", "Unsaved changes");
        }

        private async Task SaveDohSettingsNowAsync()
        {
            DohSaveStatus = GetLocalizedString("MainVm_DohSaving", "Saving DNS...");
            if (await _settingsService.SaveDnsAsync(_config))
            {
                // Apply the new upstreams to the already running DNS service before
                // clearing Windows' cached answers.
                ApplyConfig();

                if (IsDnsProtectionEnabled && IsProxyControlDnsManaged)
                {
                    DohSaveStatus = GetLocalizedString("MainVm_DohApplying", "Applying...");
                    var validationResult = await Task.Run(() =>
                    {
                        SystemProxyHelper.SetSystemDns(_config);
                        SystemProxyHelper.FlushSystemDnsCache();
                        return SystemProxyHelper.ValidateWindowsDohSettings(_config, out var validationMessage)
                            ? string.Empty
                            : validationMessage;
                    });

                    if (!string.IsNullOrWhiteSpace(validationResult))
                    {
                        DohSaveStatus = validationResult;
                        return;
                    }
                }
                else
                {
                    await Task.Run(() =>
                    {
                        _lifecycleOps.RestoreSystemDnsIfManagedByProxyControl();
                        _lifecycleOps.FlushSystemDnsCache();
                    });
                }

                DohSaveStatus = GetLocalizedString("MainVm_DohSavedCleared", "Saved · DNS cache cleared");
            }
            else
            {
                DohSaveStatus = GetLocalizedString("MainVm_DohSaveFailed", "Save failed");
                ReportSettingsSaveFailure("MainVm_SettingsSaveFailedFormat", "Failed to save settings: {0}", _settingsService.LastSaveError);
            }
        }

        private async Task CheckDnsServersAsync()
        {
            if (IsDnsCheckInProgress) return;

            IsDnsCheckInProgress = true;
            PrimaryDnsStatus = "Checking...";
            PrimaryDnsStatusDetails = GetLocalizedString("MainVm_DnsSending", "Sending DNS request...");
            FallbackDnsStatus = "Checking...";
            FallbackDnsStatusDetails = GetLocalizedString("MainVm_DnsSending", "Sending DNS request...");

            try
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(6));
                var primaryTask = DnsHealthCheckService.CheckAsync(_config, false, timeout.Token);
                var fallbackTask = DnsHealthCheckService.CheckAsync(_config, true, timeout.Token);
                await Task.WhenAll(primaryTask, fallbackTask);

                var primary = await primaryTask;
                PrimaryDnsStatus = primary.IsOnline ? "Online" : "Offline";
                PrimaryDnsStatusDetails = primary.Details;

                var fallback = await fallbackTask;
                FallbackDnsStatus = fallback.IsOnline ? "Online" : "Offline";
                FallbackDnsStatusDetails = fallback.Details;
            }
            finally
            {
                IsDnsCheckInProgress = false;
            }
        }

        private List<TrafficRule> GetRulesForMode(RuleMode mode)
        {
            var persistent = mode == RuleMode.BlackList ? _config.BlackListRules : _config.WhiteListRules;
            var temporary = mode == RuleMode.BlackList ? _temporaryBlackListRules : _temporaryWhiteListRules;
            // Temporary rules intentionally take precedence, so they can be used
            // as session-only overrides of an existing persistent rule.
            return temporary.Concat(persistent).ToList();
        }

        private RuleMode GetRuleMode(TrafficRule rule)
        {
            return _config.BlackListRules.Contains(rule) || _temporaryBlackListRules.Contains(rule)
                ? RuleMode.BlackList
                : RuleMode.WhiteList;
        }

        private void RemoveRuleFromStorage(TrafficRule rule)
        {
            _config.BlackListRules.Remove(rule);
            _config.WhiteListRules.Remove(rule);
            _temporaryBlackListRules.Remove(rule);
            _temporaryWhiteListRules.Remove(rule);
        }

        private void StoreRule(TrafficRule rule, RuleMode mode, bool isTemporary)
        {
            RemoveRuleFromStorage(rule);
            rule.IsTemporary = isTemporary;
            if (isTemporary)
            {
                if (mode == RuleMode.BlackList) _temporaryBlackListRules.Add(rule);
                else _temporaryWhiteListRules.Add(rule);
            }
            else
            {
                if (mode == RuleMode.BlackList) _config.BlackListRules.Add(rule);
                else _config.WhiteListRules.Add(rule);
            }
        }

        private AppConfig CreateRuntimeConfig()
        {
            return new AppConfig
            {
                CurrentMode = _config.CurrentMode,
                BlackListSelectedProxyId = _config.BlackListSelectedProxyId,
                DefaultProxyProfileId = _selectedBlackListProfileId ?? _config.DefaultProxyProfileId,
                TunProxyId = _config.TunProxyId,
                EnableDnsProtection = _config.EnableDnsProtection,
                DnsManager = _config.DnsManager,
                IsWebRtcBlockingEnabled = _config.IsWebRtcBlockingEnabled,
                IsTunMode = _config.IsTunMode,
                IsSystemProxyEnabled = _config.IsSystemProxyEnabled,
                LocalProxyPort = LocalProxyPort,
                UseImmediateRuleReapplyV350 = UseImmediateRuleReapplyV350,
                RoutingMode = _config.RoutingMode,
                UseAdvancedLogFilters = _config.UseAdvancedLogFilters,
                HideDuplicates = _config.HideDuplicates,
                HiddenFeedProcesses = _config.HiddenFeedProcesses?.ToList() ?? new List<string>(),
                DnsProvider = _config.DnsProvider,
                DnsHost = _config.DnsHost,
                DnsFallbackHost = _config.DnsFallbackHost,
                PreferPrimaryDns = _config.PreferPrimaryDns,
                DisableIpv6Dns = _config.DisableIpv6Dns,
                EnableDoh = _config.EnableDoh,
                DohProvider = _config.DohProvider,
                AutoDetectDohEndpoint = _config.AutoDetectDohEndpoint,
                DohEndpoint = _config.DohEndpoint,
                EnableDohFallback = _config.EnableDohFallback,
                AutoDetectDohFallbackEndpoint = _config.AutoDetectDohFallbackEndpoint,
                DohFallbackEndpoint = _config.DohFallbackEndpoint,
                BlackListRules = GetRulesForMode(RuleMode.BlackList),
                WhiteListRules = GetRulesForMode(RuleMode.WhiteList),
                FirewallRules = _config.FirewallRules?.ToList() ?? new List<SavedFirewallRule>(),
                KeepWfpOnExit = KeepWfpOnExit,
                AskWfpOnExit = AskWfpOnExit,
                Presets = _config.Presets
            };
        }

        private void ApplyConfig()
        {
            var runtimeConfig = CreateRuntimeConfig();
            var proxies = Proxies.ToList();

            // During startup load (_suppressSave) or ImmediateV350 mode, apply rules to local proxy/DNS immediately.
            // In default PendingRestart mode (ADR 0002), Direct/Proxy edits are staged in INetworkCoordinator
            // and wait for "Apply & Restart Tunnel" (while Block rules apply immediately via BlockOverlay).
            if (_suppressSave || UseImmediateRuleReapplyV350)
            {
                _proxyService.UpdateConfig(runtimeConfig, proxies);
                _dnsProxyService.UpdateConfig(runtimeConfig, proxies);
            }
            else
            {
                _proxyService.SyncProxies(proxies);
                _dnsProxyService.UpdateDnsSettings(runtimeConfig);
                if (LocalProxyPort != _proxyService.LocalPort)
                {
                    // Port changes should rebind immediately without prematurely activating unapplied Direct/Proxy rules.
                    _proxyService.UpdatePortOnly(LocalProxyPort);
                }
            }

            if (!_suppressSave)
            {
                _ = SyncUiPolicyToCoordinatorAsync(runtimeConfig, proxies);
            }
        }

        private void RefreshTunIfRunning()
        {
            if (!IsTunMode || !_tunService.IsRunning) return;

            var tunConfig = CreateTunRulesConfig();
            _tunRefreshCts?.Cancel();
            _tunRefreshCts?.Dispose();
            _tunRefreshCts = new CancellationTokenSource();
            var token = _tunRefreshCts.Token;
            _ = Task.Run(async () =>
            {
                try
                {
                    // A queued refresh must never resurrect TUN after it was turned off.
                    if (!IsTunMode || token.IsCancellationRequested) return;
                    // Legacy TunService disabled: PolicyCoordinator owns sing-box / Xray TUN lifecycle
                    await _tunService.StopAsync();
                }
                catch (OperationCanceledException) { }
            }, token);
        }

        private TunService.TunRulesConfig CreateTunRulesConfig()
        {
            return new TunService.TunRulesConfig
            {
                Mode = _config.CurrentMode,
                Rules = GetRulesForMode(_config.CurrentMode),
                ProtectionMode = SelectedFirewallMode,
                FirewallRules = _config.FirewallRules?.ToList() ?? new List<SavedFirewallRule>(),
                ProxyType = (_config.CurrentMode == RuleMode.BlackList)
                    ? (SelectedBlackListMainProxy?.Type ?? ProxyType.Http)
                    : ProxyType.Http
            };
        }

        private static void EnsureProxyNames(IEnumerable<ProxyItem> proxies)
        {
            foreach (var proxy in proxies)
            {
                if (string.IsNullOrWhiteSpace(proxy.Name)) proxy.Name = proxy.Id;
            }
        }

        private void AddProxy() { var p = new ProxyItem { IpAddress = "", Port = 8080, IsEnabled = true, Status = "New" }; Proxies.Add(p); SelectedProxy = p; }

        internal async Task PasteProxyAsync()
        {
            try
            {
                if (!Clipboard.ContainsText()) return;
                var lines = Clipboard.GetText().Trim().Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                bool added = false;
                var checkTasks = new List<Task>();
                foreach (var line in lines)
                {
                    var parts = line.Trim().Split(':');
                    if (parts.Length >= 2 && int.TryParse(parts[1], out int port))
                    {
                        var p = new ProxyItem { IpAddress = parts[0], Port = port, IsEnabled = true, Status = "Pasted" };
                        if (parts.Length >= 4)
                        {
                            p.Username = parts[2];
                            p.Password = parts[3];
                        }
                        Proxies.Add(p);
                        checkTasks.Add(CheckSingleProxy(p));
                        if (!added)
                        {
                            SelectedProxy = p;
                            added = true;
                        }
                    }
                }
                if (checkTasks.Count > 0)
                {
                    await Task.WhenAll(checkTasks);
                }
            }
            catch (Exception ex)
            {
                ReportSanitizedError("Proxy", "MainVm_PasteProxyFailedFormat", "Failed to paste proxy from clipboard: {0}", ex);
            }
        }

        private void RemoveProxy()
        {
            if (SelectedProxy != null)
            {
                if (SelectedProxy.IsSubscription && SubscriptionsVm != null && !string.IsNullOrEmpty(SelectedProxy.SubscriptionId))
                {
                    var group = SubscriptionsVm.Subscriptions.FirstOrDefault(s => string.Equals(s.SubscriptionId, SelectedProxy.SubscriptionId, StringComparison.OrdinalIgnoreCase));
                    if (group != null)
                    {
                        ShowConfirmation(
                            GetLocalizedString("MainVm_DeleteSubscriptionTitle", "Delete Subscription?"),
                            string.Format(
                                System.Globalization.CultureInfo.CurrentUICulture,
                                GetLocalizedString("MainVm_DeleteSubscriptionConfirmFormat", "Are you sure you want to delete subscription '{0}'?"),
                                SelectedProxy.Name),
                            () => _ = RunBackgroundSafeAsync(async () =>
                            {
                                await SubscriptionsVm.RemoveSubscriptionAsync(group);
                                SyncSubscriptionsToProxies();
                            }, "Subscriptions", "Sub_RemoveErrorFormat", "Remove error: {0}"));
                    }
                    return;
                }

                ShowConfirmation(
                    GetLocalizedString("MainVm_DeleteProxyTitle", "Delete Proxy?"),
                    string.Format(
                        System.Globalization.CultureInfo.CurrentUICulture,
                        GetLocalizedString("MainVm_DeleteProxyConfirmFormat", "Are you sure you want to delete proxy '{0}' ({1})?"),
                        SelectedProxy.Name,
                        SelectedProxy.Endpoint),
                    () =>
                    {
                        string pid = SelectedProxy.Id;
                        var bl = _config.BlackListRules.Where(r => r.ProxyId == pid).ToList();
                        bl.ForEach(r => _config.BlackListRules.Remove(r));
                        var wl = _config.WhiteListRules.Where(r => r.ProxyId == pid).ToList();
                        wl.ForEach(r => _config.WhiteListRules.Remove(r));
                        _temporaryBlackListRules.RemoveAll(r => r.ProxyId == pid);
                        _temporaryWhiteListRules.RemoveAll(r => r.ProxyId == pid);
                        if (string.Equals(GetEffectiveDefaultProxyId(), pid, StringComparison.OrdinalIgnoreCase))
                        {
                            _selectedBlackListProfileId = null;
                            _config.DefaultProxyProfileId = null;
                            _config.BlackListSelectedProxyId = null;
                            OnPropertyChanged(nameof(AvailableRuleProxies));
                            OnPropertyChanged(nameof(SelectedBlackListMainProxy));
                        }
                        Proxies.Remove(SelectedProxy);
                        SelectedProxy = null;
                        ReloadRulesForCurrentMode();
                        RequestSaveSettings();
                    });
            }
        }

        private void DuplicateRule(TrafficRule? rule)
        {
            if (rule == null) return;
            var clone = new TrafficRule
            {
                GroupName = rule.GroupName,
                Action = rule.Action,
                BlockDirection = rule.BlockDirection,
                ProxyId = rule.ProxyId,
                IsEnabled = rule.IsEnabled,
                TrafficType = rule.TrafficType,
                AppIcon = rule.AppIcon,
                SiteIcon = rule.SiteIcon,
                IconBase64 = rule.IconBase64,
                IsTemporary = rule.IsTemporary,
                TargetHosts = new List<string>(rule.TargetHosts ?? new List<string>()),
                TargetApps = new List<string>(rule.TargetApps ?? new List<string>())
            };

            if (IsBlackListMode)
            {
                _config.BlackListRules.Add(clone);
            }
            else
            {
                _config.WhiteListRules.Add(clone);
            }

            ReloadRulesForCurrentMode();
            SelectedRule = clone;
            RequestSaveSettings();
            string ruleDesc = clone.TargetHosts.Count > 0 ? string.Join(", ", clone.TargetHosts) : (clone.TargetApps.Count > 0 ? string.Join(", ", clone.TargetApps) : "Rule");
            ShowMessage(
                GetLocalizedString("MainVm_RuleDuplicatedTitle", "Rule Duplicated"),
                string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    GetLocalizedString("MainVm_RuleDuplicatedFormat", "Rule for '{0}' has been duplicated."),
                    ruleDesc));
        }

        private void ToggleRuleEnabled(TrafficRule? rule)
        {
            if (rule == null) return;
            rule.IsEnabled = !rule.IsEnabled;
            ApplyConfig();
            RequestSaveSettings();
        }

        private void SetRuleAction(object? parameter)
        {
            string? actionStr = parameter as string;
            var targetRule = SelectedRule;
            if (targetRule == null || string.IsNullOrWhiteSpace(actionStr)) return;

            if (Enum.TryParse<RuleAction>(actionStr, true, out var parsedAction))
            {
                targetRule.Action = parsedAction;
                ApplyConfig();
                RequestSaveSettings();
            }
        }

        private void CopyRuleHosts(TrafficRule? rule)
        {
            if (rule == null || rule.TargetHosts == null || rule.TargetHosts.Count == 0) return;
            TryCopyToClipboard(string.Join(", ", rule.TargetHosts), "rule hosts");
        }

        private void CopyRuleApps(TrafficRule? rule)
        {
            if (rule == null || rule.TargetApps == null || rule.TargetApps.Count == 0) return;
            TryCopyToClipboard(string.Join(", ", rule.TargetApps), "rule apps");
        }

        private async Task CheckSpecificProxy(ProxyItem? proxy)
        {
            if (proxy == null) return;
            if (proxy.IsSubscription || proxy.Id.StartsWith("sub:", StringComparison.OrdinalIgnoreCase))
            {
                await CheckSelectedSubscriptionAsync(proxy);
                return;
            }
            await CheckSingleProxy(proxy);
        }

        private void SetAsMainProxy(ProxyItem? proxy)
        {
            if (proxy == null || !TryEnsureSelectableDefaultProxy(proxy, "MainProxyTitle", "Main Proxy")) return;
            SelectedBlackListMainProxy = proxy;
            RequestSaveSettings();
            ShowMessage(
                GetLocalizedString("MainProxyTitle", "Main Proxy"),
                string.Format(System.Globalization.CultureInfo.CurrentCulture, GetLocalizedString("MainVm_MainProxySetFormat", "'{0}' ({1}) is now the default BlackList proxy."), proxy.Name, proxy.Endpoint));
        }

        private void SetAsTunProxy(ProxyItem? proxy)
        {
            if (proxy == null || !TryEnsureSelectableDefaultProxy(proxy, "TunProxyTitle", "TUN Proxy")) return;
            TunProxy = proxy;
            SelectedBlackListMainProxy = proxy;
            RequestSaveSettings();
            ShowMessage(
                GetLocalizedString("TunProxyTitle", "TUN Proxy"),
                string.Format(System.Globalization.CultureInfo.CurrentCulture, GetLocalizedString("MainVm_TunProxySetFormat", "'{0}' ({1}) is now the default & TUN proxy."), proxy.Name, proxy.Endpoint));
        }

        private void CopyProxyEndpoint(ProxyItem? proxy)
        {
            if (proxy == null) return;
            TryCopyToClipboard(proxy.Endpoint, "proxy endpoint");
        }

        private void CopyProxyIp(ProxyItem? proxy)
        {
            if (proxy == null) return;
            TryCopyToClipboard(proxy.IpAddress, "proxy IP");
        }

        private void CopyProxyFull(ProxyItem? proxy)
        {
            if (proxy == null) return;
            string scheme = proxy.Type == ProxyType.Socks5 ? "socks5" : (proxy.UseTls || proxy.UseSsl ? "https" : "http");
            string formatted = !string.IsNullOrEmpty(proxy.Username)
                ? $"{scheme}://{proxy.Username}:{proxy.Password}@{proxy.IpAddress}:{proxy.Port}"
                : $"{scheme}://{proxy.IpAddress}:{proxy.Port}";
            TryCopyToClipboard(formatted, "proxy URL");
        }

        private void ToggleProxyEnabled(ProxyItem? proxy)
        {
            if (proxy == null) return;
            proxy.IsEnabled = !proxy.IsEnabled;
            ApplyConfig();
            RequestSaveSettings();
        }

        private void RemoveSpecificProxy(ProxyItem? proxy)
        {
            if (proxy == null) return;
            SelectedProxy = proxy;
            RemoveProxy();
        }

        private async Task<(bool Ok, long PingMs)> ProbeSubscriptionServerTcpAsync(ProxyItem p, CancellationToken cancellationToken = default)
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            bool ok = false;
            try
            {
                using var tcp = new System.Net.Sockets.TcpClient();
                await tcp.ConnectAsync(p.IpAddress, p.Port, cancellationToken).AsTask().WaitAsync(TimeSpan.FromSeconds(5), cancellationToken);
                ok = tcp.Connected;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                ok = false;
                AppLoggerService.Instance.Debug("ProxyCheck", SecretSanitizer.Sanitize($"TCP probe failed for {p.Endpoint}: {ex.Message}", GetKnownSubscriptionUrls(p.SubscriptionUrl)));
            }
            sw.Stop();
            return (ok, ok ? Math.Max(1, sw.ElapsedMilliseconds) : 0);
        }

        private async Task CheckSingleProxy(ProxyItem p)
        {
            RunOnUiThread(() =>
            {
                p.Status = "Checking...";
                p.IsSpeedChecking = true;
            });
            try
            {
                if (!string.IsNullOrEmpty(p.SubscriptionId))
                {
                    var (ok, pingMs) = await ProbeSubscriptionServerTcpAsync(p);
                    RunOnUiThread(() =>
                    {
                        p.Status = ok ? "Online" : "Offline";
                        p.PingMs = pingMs;
                    });
                    return;
                }

                var res = await Task.Run(() => _proxyService.CheckProxy(p));
                RunOnUiThread(() => { p.Status = res.IsSuccess ? "Online" : "Offline"; p.PingMs = res.Ping; p.SpeedMBps = res.Speed; if (!string.IsNullOrEmpty(res.CountryCode)) p.CountryCode = res.CountryCode; });
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Warning("ProxyCheck", SecretSanitizer.Sanitize($"Proxy check failed for {p.Endpoint}: {ex.Message}", GetKnownSubscriptionUrls(p.SubscriptionUrl)));
                RunOnUiThread(() => p.Status = "Offline");
            }
            finally
            {
                RunOnUiThread(() => p.IsSpeedChecking = false);
            }
        }

        internal async Task CheckSelectedSubscriptionAsync(ProxyItem proxy)
        {
            if (SubscriptionsVm == null || string.IsNullOrEmpty(proxy.SubscriptionId) || IsProxyCheckInProgress) return;
            var group = SubscriptionsVm.Subscriptions.FirstOrDefault(
                s => string.Equals(s.SubscriptionId, proxy.SubscriptionId, StringComparison.OrdinalIgnoreCase));
            if (group == null) return;

            IsProxyCheckInProgress = true;
            ProxyCheckStatus = "Checking";
            ProxyCheckSummary = string.Format(
                System.Globalization.CultureInfo.CurrentCulture,
                GetLocalizedString("Sub_RefreshingFormat", "Refreshing '{0}'..."),
                proxy.Name);
            ProxyCheckDetails = group.MaskedUrl;
            try
            {
                bool refreshed = await SubscriptionsVm.RefreshSubscriptionAsync(group);
                if (refreshed)
                {
                    SyncSubscriptionsToProxies();
                    var updatedGroup = SubscriptionsVm.Subscriptions.FirstOrDefault(
                        s => string.Equals(s.SubscriptionId, proxy.SubscriptionId, StringComparison.OrdinalIgnoreCase));

                    int serverCount = updatedGroup?.Servers.Count ?? group.Servers.Count;
                    ProxyCheckStatus = "Online";
                    ProxyCheckSummary = string.Format(
                        System.Globalization.CultureInfo.CurrentCulture,
                        GetLocalizedString("Sub_UpdatedFormat", "Subscription '{0}' updated."),
                        updatedGroup?.Name ?? proxy.Name);
                    ProxyCheckDetails = string.Format(
                        System.Globalization.CultureInfo.CurrentCulture,
                        GetLocalizedString("Sub_ServerCountFormat", "{0} servers"),
                        serverCount);
                }
                else
                {
                    SyncSubscriptionsToProxies();
                    string safeDetails = SecretSanitizer.Sanitize(
                        SubscriptionsVm.StatusMessage ?? GetLocalizedString("Sub_RefreshFailedPreserve", "Refresh failed; existing servers preserved."),
                        GetKnownSubscriptionUrls(group.Url, proxy.SubscriptionUrl));
                    AppLoggerService.Instance.Warning("Subscriptions", $"Subscription check failed for '{proxy.Name}': {safeDetails}");
                    ProxyCheckStatus = "Error";
                    ProxyCheckSummary = string.Format(
                        System.Globalization.CultureInfo.CurrentCulture,
                        GetLocalizedString("Sub_RefreshFailedSummaryFormat", "Subscription '{0}' refresh failed"),
                        proxy.Name);
                    ProxyCheckDetails = safeDetails;
                }
            }
            catch (Exception ex)
            {
                string safe = SecretSanitizer.Sanitize(ex.Message, GetKnownSubscriptionUrls(group.Url, proxy.SubscriptionUrl));
                AppLoggerService.Instance.Warning("Subscriptions", $"Subscription check failed for '{proxy.Name}': {safe}");
                ProxyCheckStatus = "Error";
                ProxyCheckSummary = string.Format(
                    System.Globalization.CultureInfo.CurrentCulture,
                    GetLocalizedString("Sub_RefreshFailedSummaryFormat", "Subscription '{0}' refresh failed"),
                    proxy.Name);
                ProxyCheckDetails = safe;
            }
            finally
            {
                IsProxyCheckInProgress = false;
            }
        }

        internal async Task CheckSelectedProxyAsync()
        {
            var proxy = SelectedProxy;
            if (proxy == null || IsProxyCheckInProgress) return;
            if (proxy.IsSubscription || proxy.Id.StartsWith("sub:", StringComparison.OrdinalIgnoreCase))
            {
                await CheckSelectedSubscriptionAsync(proxy);
                return;
            }
            if (!string.IsNullOrEmpty(proxy.SubscriptionId))
            {
                IsProxyCheckInProgress = true;
                ProxyCheckStatus = "Checking";
                ProxyCheckSummary = $"Checking {proxy.Name}...";
                ProxyCheckDetails = proxy.Endpoint;
                try
                {
                    await CheckSingleProxy(proxy);
                    ProxyCheckStatus = proxy.Status;
                    ProxyCheckSummary = proxy.Status == "Online" ? $"{proxy.Name} is reachable" : $"{proxy.Name} is unreachable";
                    ProxyCheckDetails = proxy.Status == "Online" ? $"{proxy.Endpoint} • {proxy.PingFormatted}" : $"{proxy.Endpoint} • TCP connect failed";
                }
                catch (Exception ex)
                {
                    string safe = SecretSanitizer.Sanitize(ex.Message, GetKnownSubscriptionUrls(proxy.SubscriptionUrl));
                    AppLoggerService.Instance.Warning("ProxyCheck", $"Subscription server check failed for {proxy.Endpoint}: {safe}");
                    ProxyCheckStatus = "Offline";
                    ProxyCheckSummary = $"{proxy.Name} could not be checked";
                    ProxyCheckDetails = safe;
                }
                finally
                {
                    IsProxyCheckInProgress = false;
                }
                return;
            }

            IsProxyCheckInProgress = true;
            ProxyCheckStatus = "Checking...";
            ProxyCheckSummary = $"Testing {proxy.Name}";
            ProxyCheckDetails = proxy.Endpoint;
            proxy.Status = "Checking...";
            proxy.IsSpeedChecking = true;

            try
            {
                var result = await Task.Run(() => _proxyService.CheckProxy(proxy));
                proxy.Status = result.IsSuccess ? "Online" : "Offline";
                proxy.PingMs = result.Ping;
                proxy.SpeedMBps = result.Speed;
                if (!string.IsNullOrEmpty(result.CountryCode)) proxy.CountryCode = result.CountryCode;

                if (ReferenceEquals(SelectedProxy, proxy))
                {
                    ProxyCheckStatus = proxy.Status;
                    ProxyCheckSummary = result.IsSuccess
                        ? $"{proxy.Name} is reachable"
                        : $"{proxy.Name} is unavailable";
                    ProxyCheckDetails = result.IsSuccess
                        ? $"{proxy.Endpoint}  •  Ping {proxy.PingFormatted}  •  Speed {proxy.SpeedFormatted}"
                        : $"{proxy.Endpoint}  •  {SecretSanitizer.Sanitize(result.SslError)}";
                }
            }
            catch (Exception ex)
            {
                string safe = SecretSanitizer.Sanitize(ex.Message);
                AppLoggerService.Instance.Warning("ProxyCheck", $"Proxy check error for {proxy.Endpoint}: {safe}");
                proxy.Status = "Offline";
                if (ReferenceEquals(SelectedProxy, proxy))
                {
                    ProxyCheckStatus = "Offline";
                    ProxyCheckSummary = string.Format(
                        System.Globalization.CultureInfo.CurrentUICulture,
                        GetLocalizedString("MainVm_ProxyCheckFailedSummaryFormat", "{0} could not be checked"),
                        proxy.Name);
                    ProxyCheckDetails = safe;
                }
            }
            finally
            {
                proxy.IsSpeedChecking = false;
                IsProxyCheckInProgress = false;
            }
        }

        private void OpenProcessPickerModal()
        {
            var picker = new Views.ProcessPickerWindow
            {
                Owner = Application.Current?.MainWindow
            };
            if (picker.ShowDialog() == true && picker.SelectedProcess != null)
            {
                var proc = picker.SelectedProcess;
                ModalProcessName = !string.IsNullOrWhiteSpace(proc.FilePath) ? proc.FilePath : proc.ProcessName;
                ModalProcessSearch = proc.ProcessName;
            }
        }

        private void AddRule()
        {
            var appsList = NewRuleApps.Split(new[] { ';', ',' }, StringSplitOptions.RemoveEmptyEntries).Select(s => s.Trim()).Where(s => !string.IsNullOrEmpty(s)).ToList();
            var hostsList = NewRuleHosts.Split(new[] { ';', ',' }, StringSplitOptions.RemoveEmptyEntries).Select(s => s.Trim()).Where(s => !string.IsNullOrEmpty(s)).ToList();
            if (!appsList.Any()) appsList.Add("*"); if (!hostsList.Any()) hostsList.Add("*");
            string group = string.IsNullOrWhiteSpace(NewRuleGroup) ? "General" : NewRuleGroup;
            string? pid = null;
            if (NewRuleAction == RuleAction.Proxy) { if (IsBlackListMode) { if (NewRuleSelectedProxy != null) pid = NewRuleSelectedProxy.Id; } else { if (NewRuleSelectedProxy == null) { ShowMessage(GetLocalizedString("MainVm_ErrorTitle", "Error"), GetLocalizedString("MainVm_SelectProxyMsg", "Select a proxy server first.")); return; } pid = NewRuleSelectedProxy.Id; } }
            foreach (var app in appsList) { var icon = IconHelper.GetIconByProcessName(app); string? ib64 = icon != null ? IconHelper.ImageSourceToBase64(icon) : null; foreach (var host in hostsList) { if (RulesList.Any(r => r.GroupName == group && r.TargetApps.Contains(app, StringComparer.OrdinalIgnoreCase) && r.TargetHosts.Contains(host, StringComparer.OrdinalIgnoreCase))) continue; var rule = new TrafficRule { TargetApps = new List<string> { app }, TargetHosts = new List<string> { host }, IsEnabled = true, Action = NewRuleAction, BlockDirection = NewRuleBlockDirection, GroupName = group, ProxyId = pid, AppIcon = icon, IconBase64 = ib64, TimeStart = NewRuleTimeStart, TimeEnd = NewRuleTimeEnd }; if (IsBlackListMode) _config.BlackListRules.Add(rule); else _config.WhiteListRules.Add(rule); SubscribeToItem(rule); RulesList.Add(rule); } }
        }

        private void RemoveRule(TrafficRule? rule)
        {
            var r = rule ?? SelectedRule;
            if (r != null)
            {
                RemoveRuleFromStorage(r);
                RulesList.Remove(r);
                if (ReferenceEquals(SelectedRule, r)) SelectedRule = null;

                if (!string.IsNullOrEmpty(_selectedAppName) && !RulesList.Any(rl => (rl.GroupName ?? "General") == _selectedGroupName && (rl.TargetApps?.Contains(_selectedAppName, StringComparer.OrdinalIgnoreCase) ?? false)))
                {
                    SelectedAppName = null;
                }

                if (!string.IsNullOrEmpty(_selectedGroupName) && !RulesList.Any(rl => (rl.GroupName ?? "General") == _selectedGroupName))
                {
                    SelectedGroupName = null;
                }

                RefreshRuleGroups();
                OnPropertyChanged(nameof(SelectedGroupApps));
                OnPropertyChanged(nameof(SelectedGroupRules));
                ApplyConfig();
                RequestSaveSettings();
            }
        }

        private void DeleteRules(bool byApp)
        {
            var rulesToDelete = new List<TrafficRule>();

            if (byApp && !string.IsNullOrEmpty(_selectedAppName))
            {
                rulesToDelete = RulesList.Where(r => r.TargetApps != null && r.TargetApps.Contains(_selectedAppName, StringComparer.OrdinalIgnoreCase)).ToList();
            }
            else if (!byApp && !string.IsNullOrEmpty(_selectedGroupName))
            {
                rulesToDelete = RulesList.Where(r => (r.GroupName ?? "General") == _selectedGroupName).ToList();
            }

            if (rulesToDelete.Any())
            {
                rulesToDelete.ForEach(RemoveRuleFromStorage);

                rulesToDelete.ForEach(r => RulesList.Remove(r));

                // If deleted app rules, reset app selection, keep group if it still has rules
                if (byApp)
                {
                    SelectedAppName = null;
                    if (!RulesList.Any(r => (r.GroupName ?? "General") == _selectedGroupName))
                    {
                        SelectedGroupName = null;
                    }
                }
                else
                {
                    SelectedGroupName = null;
                    SelectedAppName = null;
                }

                RefreshRuleGroups();
                OnPropertyChanged(nameof(SelectedGroupApps));
                OnPropertyChanged(nameof(SelectedGroupRules));
                ApplyConfig();
                RequestSaveSettings();
            }
            IsDeleteModalVisible = false;
        }


        private void ReloadRulesForCurrentMode(bool preserveSelection = false, bool loadIconsAsync = true)
        {
            _suppressSave = true;
            string? prevGroup = preserveSelection ? _selectedGroupName : null;
            string? prevApp = preserveSelection ? _selectedAppName : null;

            RulesList.Clear();

            if (!preserveSelection)
            {
                // Reset selected group when switching modes
                _selectedGroupName = null;
                _selectedAppName = null;
                OnPropertyChanged(nameof(SelectedGroupName));
                OnPropertyChanged(nameof(IsGroupSelected));
                OnPropertyChanged(nameof(SelectedAppName));
                OnPropertyChanged(nameof(IsAppSelected));
            }

            var src = GetRulesForMode(IsBlackListMode ? RuleMode.BlackList : RuleMode.WhiteList);
            foreach (var r in src)
            {
                SubscribeToItem(r, queueSiteIcon: false);
                RulesList.Add(r);
            }
            _suppressSave = false;

            if (loadIconsAsync)
            {
                QueueRuleIconsLoadAsync(src.ToList());
            }

            if (preserveSelection)
            {
                if (!string.IsNullOrEmpty(prevGroup) && RulesList.Any(r => (r.GroupName ?? "General") == prevGroup))
                {
                    _selectedGroupName = prevGroup;
                    OnPropertyChanged(nameof(SelectedGroupName));
                    OnPropertyChanged(nameof(IsGroupSelected));

                    if (!string.IsNullOrEmpty(prevApp) && RulesList.Any(r => (r.GroupName ?? "General") == prevGroup && (r.TargetApps?.Contains(prevApp) ?? false)))
                    {
                        _selectedAppName = prevApp;
                        OnPropertyChanged(nameof(SelectedAppName));
                        OnPropertyChanged(nameof(IsAppSelected));
                    }
                    else
                    {
                        _selectedAppName = null;
                        OnPropertyChanged(nameof(SelectedAppName));
                        OnPropertyChanged(nameof(IsAppSelected));
                    }

                    OnPropertyChanged(nameof(SelectedGroupApps));
                    OnPropertyChanged(nameof(SelectedGroupRules));
                }
                else
                {
                    _selectedGroupName = null;
                    _selectedAppName = null;
                    OnPropertyChanged(nameof(SelectedGroupName));
                    OnPropertyChanged(nameof(IsGroupSelected));
                    OnPropertyChanged(nameof(SelectedAppName));
                    OnPropertyChanged(nameof(IsAppSelected));
                    OnPropertyChanged(nameof(SelectedGroupApps));
                    OnPropertyChanged(nameof(SelectedGroupRules));
                }
            }

            RulesView.Refresh();
            RefreshRuleGroups();
            OnPropertyChanged(nameof(IsBlackListMode));
        }

        private static void DeferTrayAction(Action action)
        {
            var dispatcher = Application.Current?.Dispatcher;
            if (dispatcher != null && !dispatcher.HasShutdownStarted)
            {
                _ = dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Normal, action);
            }
            else
            {
                action();
            }
        }

        private int _trayProxyBusyCount;
        private bool _isTrayProxyBusy;
        public bool IsTrayProxyBusy
        {
            get => _isTrayProxyBusy;
            private set { if (_isTrayProxyBusy != value) { _isTrayProxyBusy = value; OnPropertyChanged(); } }
        }

        private int _trayFirewallBusyCount;
        private bool _isTrayFirewallBusy;
        public bool IsTrayFirewallBusy
        {
            get => _isTrayFirewallBusy;
            private set { if (_isTrayFirewallBusy != value) { _isTrayFirewallBusy = value; OnPropertyChanged(); } }
        }

        private void SetTrayProxyBusy(bool busy)
        {
            int count = busy ? Interlocked.Increment(ref _trayProxyBusyCount) : Interlocked.Decrement(ref _trayProxyBusyCount);
            if (count < 0)
            {
                Interlocked.Exchange(ref _trayProxyBusyCount, 0);
                count = 0;
            }
            bool next = count > 0;
            var dispatcher = Application.Current?.Dispatcher;
            if (dispatcher != null && !dispatcher.CheckAccess())
            {
                _ = dispatcher.BeginInvoke(new Action(() => IsTrayProxyBusy = next));
            }
            else
            {
                IsTrayProxyBusy = next;
            }
        }

        private void SetTrayFirewallBusy(bool busy)
        {
            int count = busy ? Interlocked.Increment(ref _trayFirewallBusyCount) : Interlocked.Decrement(ref _trayFirewallBusyCount);
            if (count < 0)
            {
                Interlocked.Exchange(ref _trayFirewallBusyCount, 0);
                count = 0;
            }
            bool next = count > 0;
            var dispatcher = Application.Current?.Dispatcher;
            if (dispatcher != null && !dispatcher.CheckAccess())
            {
                _ = dispatcher.BeginInvoke(new Action(() => IsTrayFirewallBusy = next));
            }
            else
            {
                IsTrayFirewallBusy = next;
            }
        }

        private void ToggleService()
        {
            bool targetRunning = !IsProxyRunning;
            IsProxyRunning = targetRunning;
            SetTrayProxyBusy(true);
            if (targetRunning)
            {
                _ = Task.Run(async () =>
                {
                    try
                    {
                        _proxyService.Start();
                        UpdateDnsServiceState();
                        // Legacy TunService disabled: PolicyCoordinator owns sing-box / Xray lifecycle in all modes
                        await _tunService.StopAsync().ConfigureAwait(false);
                        await ApplyPendingRestartAsync().ConfigureAwait(false);
                    }
                    catch (Exception ex)
                    {
                        var dispatcher = Application.Current?.Dispatcher;
                        if (dispatcher != null && !dispatcher.CheckAccess())
                        {
                            _ = dispatcher.BeginInvoke(new Action(() => IsProxyRunning = false));
                        }
                        else
                        {
                            IsProxyRunning = false;
                        }
                        ReportSanitizedError("Proxy", "MainVm_ProxyServiceStartFailedFormat", "Failed to start proxy service: {0}", ex);
                    }
                    finally
                    {
                        SetTrayProxyBusy(false);
                    }
                });
            }
            else
            {
                _ = Task.Run(async () =>
                {
                    try
                    {
                        _proxyService.Stop();
                        _dnsProxyService.Stop();
                        await _tunService.StopAsync().ConfigureAwait(false);
                        await StopCoordinatorProtectionOnToggleOffAsync().ConfigureAwait(false);
                    }
                    catch (Exception ex)
                    {
                        AppLoggerService.Instance.Warning("Proxy", SecretSanitizer.Sanitize($"Failed to stop proxy service: {ex.Message}"));
                    }
                    finally
                    {
                        SetTrayProxyBusy(false);
                    }
                });
            }
        }

        internal async Task StopCoordinatorProtectionOnToggleOffAsync()
        {
            try
            {
                // Proxy toggle off stops only proxy/DNS/TUN and NEVER modifies WFP/FireWall (Exit handles KeepWfpOnExit).
                await _networkCoordinator.StopProtectionAsync(new ProtectionStopRequestDto
                {
                    KeepWfpPolicy = true,
                    FullCleanup = false
                });
                _lastCoreError = null;
                _isActivePolicyTun = false;
                TunStatusDescription = GetLocalizedString("OffStatus", "Off");
                OnPropertyChanged(nameof(TunModeStatus));
                OnPropertyChanged(nameof(ProxyStatusText));
                OnPropertyChanged(nameof(ProxyStatusColor));
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Warning("Coordinator", SecretSanitizer.Sanitize($"Failed to stop core on toggle off: {ex.Message}"));
            }
        }

        private void UpdateDnsServiceState()
        {
            _ = Task.Run(() =>
            {
                try
                {
                    if (IsProxyRunning && IsDnsProtectionEnabled && IsProxyControlDnsManaged) _dnsProxyService.Start();
                    else _dnsProxyService.Stop();
                }
                catch (Exception ex)
                {
                    ReportSanitizedError("DNS", "MainVm_DnsServiceUpdateFailedFormat", "Failed to update DNS service state: {0}", ex);
                }
            });
        }

        private void ImportConfig()
        {
            var dlg = new OpenFileDialog { Filter = "JSON|*.json" };
            if (dlg.ShowDialog() != true) return;
            try
            {
                var d = _settingsService.Load(dlg.FileName);
                ImportSettingsSnapshot(d);
                ShowMessage(
                    GetLocalizedString("NavSettings", "Settings"),
                    GetLocalizedString("MainVm_ImportedMessage", "Imported!"));
            }
            catch (Exception ex)
            {
                _suppressSave = false;
                ReportSanitizedError("Settings", "MainVm_ImportFailedFormat", "Failed to import settings: {0}", ex);
            }
        }

        internal void ImportSettingsSnapshot(AppSettings d)
        {
            _suppressSave = true;
            try
            {
                _temporaryBlackListRules.Clear();
                _temporaryWhiteListRules.Clear();
                _config = AppConfig.Normalize(d.Config);
                _allowLocalTraffic = _config.AllowLocalTraffic;
                bool filledOldFirewallHashes = UiPolicySynchronizer.EnsureMissingFirewallRuleHashes(_config);
                NormalizeRoutingMode();
                IsAutoStart = d.IsAutoStart;
                CheckUpdateOnStartup = d.CheckUpdateOnStartup;
                Proxies.Clear();
                AddRegularProxiesFromSettings(d.Proxies);
                LoadProfilesFromSettings(d);
                OnPropertyChanged(nameof(SelectedBlackListMainProxy));
                OnPropertyChanged(nameof(AvailableRuleProxies));
                OnPropertyChanged(nameof(IsBlackListMode));
                OnPropertyChanged(nameof(RoutingMode));
                OnPropertyChanged(nameof(IsTunMode));
                OnPropertyChanged(nameof(IsSystemProxyEnabled));
                OnPropertyChanged(nameof(IsSystemProxyMode));
                OnPropertyChanged(nameof(IsTunOnlyMode));
                OnPropertyChanged(nameof(IsMixedMode));
                OnPropertyChanged(nameof(IsDnsProtectionEnabled));
                OnPropertyChanged(nameof(IsProxyControlDnsManaged));
                OnPropertyChanged(nameof(IsCoreEngineDnsManaged));
                OnPropertyChanged(nameof(ActiveDnsEngineLabel));
                OnPropertyChanged(nameof(IsWebRtcBlockingEnabled));
                OnPropertyChanged(nameof(LocalProxyPort));
                OnPropertyChanged(nameof(UseImmediateRuleReapplyV350));
                OnPropertyChanged(nameof(AllowLocalTraffic));
                OnPropertyChanged(nameof(TunModeStatus));
                ReloadRulesForCurrentMode();
                SyncMonitorAntiFloodSettingsFromConfig();
            }
            finally
            {
                _suppressSave = false;
            }

            if (IsProxyRunning)
            {
                UpdateDnsServiceState();
            }
            ApplyConfig();
            RequestSaveSettings();
        }

        private void ExportConfig()
        {
            var dlg = new SaveFileDialog { Filter = "JSON|*.json", FileName = "settings.json" };
            if (dlg.ShowDialog() != true) return;
            try
            {
                if (_settingsService.TrySave(CreateSettingsSnapshot(), dlg.FileName, out string? errorMessage))
                {
                    ShowMessage(
                        GetLocalizedString("NavSettings", "Settings"),
                        GetLocalizedString("MainVm_ExportedMessage", "Exported!"));
                }
                else
                {
                    ReportSettingsSaveFailure("MainVm_ExportFailedFormat", "Failed to export settings: {0}", errorMessage);
                }
            }
            catch (Exception ex)
            {
                ReportSanitizedError("Settings", "MainVm_ExportFailedFormat", "Failed to export settings: {0}", ex);
            }
        }

        private void SyncMonitorAntiFloodSettingsFromConfig()
        {
            FirewallMonitorVm.SetHideDuplicatesFromHost(_config.HideDuplicates);
            OnPropertyChanged(nameof(HideDuplicates));
            _hiddenProcessSet.Clear();
            if (_config.HiddenFeedProcesses != null)
            {
                foreach (var p in _config.HiddenFeedProcesses)
                {
                    if (!string.IsNullOrWhiteSpace(p))
                    {
                        _hiddenProcessSet.Add(p.Trim());
                    }
                }
            }
            ApplyHiddenProcessesUpdate(syncToMonitor: true, saveSettings: false);
        }

        private void LoadSettings(bool skipFirstRunPopup = false)
        {
            _suppressSave = true;
            bool isFirstRunForNewVersion = false;
            try
            {
                var d = _settingsService.Load();
                _lastSeenVersion = d.LastSeenVersion;
                isFirstRunForNewVersion = string.IsNullOrEmpty(d.LastSeenVersion) || d.LastSeenVersion != CurrentVersion;
                _temporaryBlackListRules.Clear();
                _temporaryWhiteListRules.Clear();
                _config = AppConfig.Normalize(d.Config);
                _selectedBlackListProfileId = !string.IsNullOrWhiteSpace(_config.DefaultProxyProfileId)
                    ? _config.DefaultProxyProfileId
                    : _config.BlackListSelectedProxyId?.ToString();
                var nowUtc = DateTimeOffset.UtcNow;
                var currentBootTimeUtc = nowUtc - TimeSpan.FromMilliseconds(Environment.TickCount64);

                _config.FirewallRules?.RemoveAll(r => IsStartupRuleExpired(r.ExpirationMode, r.ExpiresAtUtc, nowUtc, currentBootTimeUtc));
                _config.BlackListRules?.RemoveAll(r => IsStartupRuleExpired(r.ExpirationMode, r.ExpiresAtUtc ?? r.ExpiresAt, nowUtc, currentBootTimeUtc));
                _config.WhiteListRules?.RemoveAll(r => IsStartupRuleExpired(r.ExpirationMode, r.ExpiresAtUtc ?? r.ExpiresAt, nowUtc, currentBootTimeUtc));
                _allowLocalTraffic = _config.AllowLocalTraffic;
                NormalizeRoutingMode();
                CheckUpdateOnStartup = d.CheckUpdateOnStartup;

                Proxies.Clear();
                AddRegularProxiesFromSettings(d.Proxies);

                LoadProfilesFromSettings(d);

                var restoredMainProxy = SelectedBlackListMainProxy;
                if (restoredMainProxy != null)
                {
                    SelectedProxy = restoredMainProxy;
                }

                OnPropertyChanged(nameof(SelectedBlackListMainProxy));
                OnPropertyChanged(nameof(AllowLocalTraffic));
                ReloadRulesForCurrentMode(preserveSelection: false, loadIconsAsync: false);
                OnPropertyChanged(nameof(IsDnsProtectionEnabled));
                OnPropertyChanged(nameof(SelectedDnsProvider));
                OnPropertyChanged(nameof(DnsHost));
                OnPropertyChanged(nameof(DnsFallbackHost));
                OnPropertyChanged(nameof(PreferPrimaryDns));
                OnPropertyChanged(nameof(IsDohEnabled));
                OnPropertyChanged(nameof(IsDohFallbackEnabled));
                OnPropertyChanged(nameof(IsDohPrimaryAuto));
                OnPropertyChanged(nameof(DohEndpoint));
                OnPropertyChanged(nameof(DohEndpointInput));
                OnPropertyChanged(nameof(IsDohFallbackAuto));
                OnPropertyChanged(nameof(DohFallbackEndpoint));
                OnPropertyChanged(nameof(DohFallbackEndpointInput));
                OnPropertyChanged(nameof(DohEndpointValidationMessage));
                OnPropertyChanged(nameof(DohFallbackEndpointValidationMessage));
                QueueDohTransportStatusRefresh(0);
                OnPropertyChanged(nameof(DohSaveStatus));
                OnPropertyChanged(nameof(UseAdvancedLogFilters));
                SyncMonitorAntiFloodSettingsFromConfig();

                // Restore state without starting services from inside loading.
                OnPropertyChanged(nameof(IsTunMode));
                OnPropertyChanged(nameof(RoutingMode));
                OnPropertyChanged(nameof(IsSystemProxyEnabled));
                OnPropertyChanged(nameof(TunModeStatus));

                Presets.Clear();
                if (_config.Presets != null) _config.Presets.ForEach(p => Presets.Add(p));

                if (_proxyService != null)
                {
                    _proxyService.ProxyCheckUrl = ProxyCheckUrl;
                    _proxyService.ProxySpeedTestUrl = ProxySpeedTestUrl;
                    _proxyService.LocalPort = LocalProxyPort;
                    _proxyService.UseImmediateRuleReapplyV350 = UseImmediateRuleReapplyV350;
                }
                _networkCoordinator.LocalProxyPort = LocalProxyPort;
                _networkCoordinator.RuleApplicationMode = UseImmediateRuleReapplyV350
                    ? RuleApplicationMode.ImmediateV350
                    : RuleApplicationMode.PendingRestart;
                OnPropertyChanged(nameof(ProxyCheckUrl));
                OnPropertyChanged(nameof(ProxySpeedTestUrl));
                OnPropertyChanged(nameof(LocalProxyPort));
                OnPropertyChanged(nameof(UseImmediateRuleReapplyV350));
                OnPropertyChanged(nameof(KeepWfpOnExit));
                OnPropertyChanged(nameof(AskWfpOnExit));

                var initialRuntimeConfig = CreateRuntimeConfig();
                var initialProxies = Proxies.ToList();
                _proxyService?.UpdateConfig(initialRuntimeConfig, initialProxies);
                _dnsProxyService?.UpdateConfig(initialRuntimeConfig, initialProxies);

                AutoStartProxyOnLaunch = d.AutoStartProxyOnLaunch;
                DisableFileLogging = d.DisableFileLogging;
                PreventScreenCapture = d.PreventScreenCapture;
                IsProxyRunning = d.AutoStartProxyOnLaunch && d.IsProxyRunning;
            }
            finally
            {
                _suppressSave = false;
            }

            if (isFirstRunForNewVersion && !skipFirstRunPopup)
            {
                _lastSeenVersion = CurrentVersion;
                if (!_settingsService.TrySave(CreateSettingsSnapshot(), null, out string? saveError))
                {
                    AppLoggerService.Instance.Warning("Settings", SecretSanitizer.Sanitize($"Failed to persist LastSeenVersion: {saveError}"));
                }
                Application.Current?.Dispatcher?.BeginInvoke(new Action(() =>
                {
                    OpenWhatsNewModal(CurrentVersion);
                }), DispatcherPriority.Loaded);
            }
        }



        internal int TunToggleExecutionCountForTest { get; private set; }
        internal int EnforceSystemProxyOnModeSwitchCountForTest { get; private set; }

        private void UpdatePendingRoutingStatus()
        {
            TunStatusDescription = RoutingMode != _activePolicyRoutingMode
                ? GetLocalizedString("PendingApplyStatus", "Pending apply")
                : UsesTun(_activePolicyRoutingMode)
                    ? GetLocalizedString("TunActiveManagedStatus", "Active (Managed by PolicyCoordinator)")
                    : "Inactive";
            OnPropertyChanged(nameof(TunModeStatus));
        }

        private async Task ToggleTunModeAsync()
        {
            if (!UseImmediateRuleReapplyV350)
            {
                HasPendingRestart = true;
                UpdatePendingRoutingStatus();
                return;
            }

            TunToggleExecutionCountForTest++;
            if (_isTunMode)
            {
                // Ensure the main proxy service is running (as SOCKS5 receiver)
                if (!IsProxyRunning)
                {
                    try
                    {
                        _proxyService.Start();
                        IsProxyRunning = true;
                        UpdateDnsServiceState();
                    }
                    catch (Exception ex)
                    {
                        ShowMessage(
                            GetLocalizedString("MainVm_ErrorTitle", "Error"),
                            string.Format(
                                System.Globalization.CultureInfo.CurrentUICulture,
                                GetLocalizedString("MainVm_LocalProxyStartErrorFormat", "Failed to start local proxy service: {0}"),
                                SecretSanitizer.Sanitize(ex.Message)));
                        IsTunMode = false; // Revert
                        return;
                    }
                }

                // Start TUN (sing-box) pointing to local proxy
                var tunConfig = new TunService.TunRulesConfig
                {
                    Mode = _config.CurrentMode,
                    Rules = GetRulesForMode(_config.CurrentMode),
                    ProxyType = (_config.CurrentMode == RuleMode.BlackList) ? (SelectedBlackListMainProxy?.Type ?? ProxyType.Http) : ProxyType.Http
                };
                _tunRefreshCts?.Cancel();
                _tunRefreshCts?.Dispose();
                _tunRefreshCts = new CancellationTokenSource();
                var token = _tunRefreshCts.Token;
                // Legacy TunService disabled: PolicyCoordinator owns sing-box / Xray TUN lifecycle
                await _tunService.StopAsync();
                if (!IsSystemProxyEnabled)
                {
                    try
                    {
                        _lifecycleOps.RestoreSystemProxy();
                    }
                    catch (Exception ex)
                    {
                        AppLoggerService.Instance.Debug("SystemProxy", SecretSanitizer.Sanitize($"Failed to clear system proxy on TunOnly switch: {ex.Message}"));
                    }
                }
                UpdatePendingRoutingStatus();
                OnPropertyChanged(nameof(TunModeStatus));
            }
            else
            {
                _tunRefreshCts?.Cancel();
                await _tunService.StopAsync();
                TunStatusDescription = "Inactive";
                OnPropertyChanged(nameof(TunModeStatus));
                OnPropertyChanged(nameof(TunStatusDescription));

                // Re-enable System Proxy
                try
                {
                    // We need to ensure logic knows we are back to System Proxy
                    EnforceSystemProxyOnModeSwitchCountForTest++;
                    _proxyService.EnforceSystemProxy();
                }
                catch (Exception ex)
                {
                    ReportSanitizedError("SystemProxy", "MainVm_ConfigApplyFailedFormat", "Failed to apply configuration: {0}", ex);
                }
            }
        }


        private string _tunStatusDescription = "Off";
        public string TunStatusDescription
        {
            get => _tunStatusDescription;
            set { _tunStatusDescription = value; OnPropertyChanged(); }
        }

        private void OpenBatchEditModal(string target, string value)
        {
            if (string.IsNullOrEmpty(value)) return;

            _isBatchEditMode = true;
            _batchEditTarget = target;
            _batchEditValue = value;

            if (target == "Group")
            {
                IsRenameGroupMode = true;
                ModalTitle = GetLocalizedString("MainVm_RenameGroupTitle", "Rename Group");
                ModalSubtitle = string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    GetLocalizedString("MainVm_RenameGroupSubtitleFormat", "Enter a new name for '{0}'"),
                    value);
                ModalGroupName = value;
                OnPropertyChanged(nameof(ModalGroupName));
                OnPropertyChanged(nameof(IsRenameGroupMode));

                // Clear other fields to avoid confusion (though UI will hide them)
                ModalProcessName = "";
                ModalHost = "";
            }
            else
            {
                IsRenameGroupMode = false;
                ModalTitle = string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    GetLocalizedString("MainVm_BatchEditTitleFormat", "Batch Edit {0}: {1}"),
                    target,
                    value);
                ModalSubtitle = GetLocalizedString("MainVm_BatchEditSubtitle", "Apply changes to all rules in this group/app");

                OnPropertyChanged(nameof(IsRenameGroupMode));

                var matchingRules = RulesList.Where(r =>
                    (target == "Group" && r.GroupName == value) ||
                    (target == "App" && r.TargetApps != null && r.TargetApps.Any(a => a.Equals(value, StringComparison.OrdinalIgnoreCase)))
                ).ToList();

                // Aggregate Apps and Hosts for display
                var distinctApps = matchingRules.SelectMany(r => r.TargetApps ?? Enumerable.Empty<string>()).Distinct().ToList();
                var distinctHosts = matchingRules.SelectMany(r => r.TargetHosts ?? Enumerable.Empty<string>()).Distinct().ToList();

                ModalProcessName = string.Join("; ", distinctApps);
                ModalHost = string.Join("; ", distinctHosts);

                var exemplar = matchingRules.FirstOrDefault();

                if (exemplar != null)
                {
                    ModalAction = exemplar.Action;
                    ModalBlockDirection = exemplar.BlockDirection;
                    ModalSelectedProxy = !string.IsNullOrWhiteSpace(exemplar.ProxyId)
                        ? AvailableRuleProxies.FirstOrDefault(p => string.Equals(p.Id, exemplar.ProxyId, StringComparison.OrdinalIgnoreCase))
                        : SelectedBlackListMainProxy;
                    ModalTargetMode = GetRuleMode(exemplar);
                    ModalIsTemporary = exemplar.IsTemporary;

                    ModalIsScheduleEnabled = exemplar.IsScheduleEnabled;
                    ModalTimeStart = exemplar.TimeStart ?? "";
                    ModalTimeEnd = exemplar.TimeEnd ?? "";
                }
                else
                {
                    ModalAction = RuleAction.Proxy;
                    ModalBlockDirection = BlockDirection.Both;
                    ModalSelectedProxy = SelectedBlackListMainProxy;

                    ModalIsScheduleEnabled = false;
                    ModalTimeStart = "";
                    ModalTimeEnd = "";
                    ModalIsTemporary = false;
                }
            }

            OnPropertyChanged(nameof(ModalProcessName));
            OnPropertyChanged(nameof(ModalHost));

            IsModalVisible = true;
            OnPropertyChanged(nameof(IsEditMode));
        }

        private void RequestConfirmDelete(string target, string value)
        {
            _batchEditTarget = target;
            _batchEditValue = value;
            ShowConfirmation(
                GetLocalizedString("MainVm_DeleteRulesTitle", "Delete Rules"),
                string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    GetLocalizedString("MainVm_DeleteRulesConfirmFormat", "Are you sure you want to delete all rules for {0} '{1}'?"),
                    target,
                    value),
                () => ExecuteConfirmAction());
        }

        private void ExecuteConfirmAction()
        {
            if (_batchEditTarget == "Group")
            {
                var targets = RulesList.Where(r => r.GroupName == _batchEditValue).ToList();
                foreach (var r in targets)
                {
                    RemoveRuleFromStorage(r);
                    RulesList.Remove(r);
                }
                SelectedAppName = null;
                SelectedGroupName = null;
            }
            else if (_batchEditTarget == "App")
            {
                var targets = RulesList.Where(r => r.TargetApps.Contains(_batchEditValue, StringComparer.OrdinalIgnoreCase)).ToList();
                foreach (var r in targets)
                {
                    RemoveRuleFromStorage(r);
                    RulesList.Remove(r);
                }
                SelectedAppName = null;
            }

            IsConfirmModalVisible = false;
            RequestSaveSettings();
            RefreshRuleGroups();
        }

        public event PropertyChangedEventHandler? PropertyChanged;
        protected void OnPropertyChanged([CallerMemberName] string? name = null) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        private string _latestVersion;
        public string LatestVersion
        {
            get => _latestVersion;
            set
            {
                _latestVersion = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(UpdateToastVersionText));
            }
        }

        public string UpdateToastVersionText => string.Format(
            System.Globalization.CultureInfo.CurrentUICulture,
            GetLocalizedString("Update_ToastVersionFormat", "Version {0} is ready"),
            LatestVersion);

        private static T DeepClone<T>(T value)
        {
            var json = JsonSerializer.Serialize(value);
            return JsonSerializer.Deserialize<T>(json)
                ?? throw new InvalidOperationException($"Could not clone {typeof(T).Name}.");
        }

        private AppProfile CreateProfileSnapshot(string name, string? existingId = null)
        {
            EnsureProxyNames(Proxies);
            _config.Presets = Presets.ToList();
            return new AppProfile
            {
                Id = existingId ?? Guid.NewGuid().ToString(),
                Name = name,
                CurrentMode = _config.CurrentMode,
                BlackListSelectedProxyId = _config.BlackListSelectedProxyId,
                DefaultProxyProfileId = _selectedBlackListProfileId ?? _config.DefaultProxyProfileId,
                TunProxyId = _config.TunProxyId,
                RoutingMode = _config.RoutingMode,
                Proxies = DeepClone(Proxies.ToList()),
                BlackListRules = DeepClone(_config.BlackListRules),
                WhiteListRules = DeepClone(_config.WhiteListRules),
                Presets = DeepClone(Presets.ToList())
            };
        }

        private void LoadProfilesFromSettings(AppSettings settings)
        {
            Profiles.Clear();
            foreach (var profile in settings.Profiles ?? new List<AppProfile>())
            {
                profile.Proxies ??= new List<ProxyItem>();
                profile.BlackListRules ??= new List<TrafficRule>();
                profile.WhiteListRules ??= new List<TrafficRule>();
                profile.Presets ??= new List<RulePreset>();
                EnsureProxyNames(profile.Proxies);
                Profiles.Add(profile);
            }

            _activeProfileId = settings.ActiveProfileId;
            if (!Profiles.Any(p => p.Id == _activeProfileId)) _activeProfileId = null;
            SelectedProfile = Profiles.FirstOrDefault(p => p.Id == _activeProfileId) ?? Profiles.FirstOrDefault();
            OnPropertyChanged(nameof(ActiveProfileName));
        }

        private void SaveProfile()
        {
            string name = ProfileName.Trim();
            if (name.Length == 0)
            {
                ShowMessage(
                    GetLocalizedString("MainVm_ProfileNameRequiredTitle", "Profile Name Required"),
                    GetLocalizedString("MainVm_ProfileNameRequiredMsg", "Enter a name for the profile."));
                return;
            }

            var existing = Profiles.FirstOrDefault(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
            var snapshot = CreateProfileSnapshot(name, existing?.Id);
            if (existing == null)
            {
                Profiles.Add(snapshot);
            }
            else
            {
                Profiles[Profiles.IndexOf(existing)] = snapshot;
            }

            SelectedProfile = snapshot;
            _activeProfileId = snapshot.Id;
            OnPropertyChanged(nameof(ActiveProfileName));
            RequestSaveSettings();
            ShowMessage(
                GetLocalizedString("MainVm_ProfileSavedTitle", "Profile Saved"),
                string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    GetLocalizedString("MainVm_ProfileSavedFormat", "Profile '{0}' now contains {1} proxies, {2} rules and {3} presets."),
                    name,
                    snapshot.Proxies.Count,
                    snapshot.BlackListRules.Count + snapshot.WhiteListRules.Count,
                    snapshot.Presets.Count));
        }

        private bool HasUnsavedProfileChanges(out AppProfile? targetProfile)
        {
            targetProfile = Profiles.FirstOrDefault(p => !string.IsNullOrEmpty(_activeProfileId) && p.Id == _activeProfileId)
                ?? SelectedProfile
                ?? Profiles.FirstOrDefault();

            var currentSnapshot = CreateProfileSnapshot(targetProfile?.Name ?? "current", targetProfile?.Id);
            bool hasAnyContent = currentSnapshot.Proxies.Count > 0
                || currentSnapshot.BlackListRules.Count > 0
                || currentSnapshot.WhiteListRules.Count > 0
                || currentSnapshot.Presets.Count > 0;

            if (targetProfile == null)
            {
                return hasAnyContent;
            }

            string currentJson = JsonSerializer.Serialize(new
            {
                currentSnapshot.CurrentMode,
                currentSnapshot.Proxies,
                currentSnapshot.BlackListRules,
                currentSnapshot.WhiteListRules,
                currentSnapshot.Presets
            }, CoordinatorJsonOptions);

            string targetJson = JsonSerializer.Serialize(new
            {
                targetProfile.CurrentMode,
                targetProfile.Proxies,
                targetProfile.BlackListRules,
                targetProfile.WhiteListRules,
                targetProfile.Presets
            }, CoordinatorJsonOptions);

            return !string.Equals(currentJson, targetJson, StringComparison.Ordinal);
        }

        private void CreateEmptyProfileCore()
        {
            string defaultName = GetLocalizedString("MainVm_DefaultNewProfileName", "New Profile");
            string baseName = string.IsNullOrWhiteSpace(ProfileName) ? defaultName : ProfileName.Trim();
            string name = baseName;
            int suffix = 2;
            while (Profiles.Any(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase)))
            {
                name = $"{baseName} ({suffix++})";
            }

            var profile = new AppProfile
            {
                Name = name,
                CurrentMode = RuleMode.BlackList,
                Proxies = new List<ProxyItem>(),
                BlackListRules = new List<TrafficRule>(),
                WhiteListRules = new List<TrafficRule>(),
                Presets = new List<RulePreset>()
            };

            Profiles.Add(profile);
            SelectedProfile = profile;
            ProfileName = name;
            ApplyProfile(profile);
        }

        private void CreateEmptyProfile()
        {
            if (HasUnsavedProfileChanges(out var targetProfile) && targetProfile != null)
            {
                ShowConfirmation(
                    GetLocalizedString("MainVm_UnsavedProfileTitle", "Unsaved Changes"),
                    string.Format(
                        System.Globalization.CultureInfo.CurrentUICulture,
                        GetLocalizedString("MainVm_UnsavedProfileConfirmFormat", "Current changes are not saved. Save them into profile '{0}' before creating a new empty profile?"),
                        targetProfile.Name),
                    () =>
                    {
                        var saved = CreateProfileSnapshot(targetProfile.Name, targetProfile.Id);
                        int idx = Profiles.IndexOf(targetProfile);
                        if (idx >= 0) Profiles[idx] = saved;
                        CreateEmptyProfileCore();
                    });
                return;
            }

            CreateEmptyProfileCore();
        }

        private void LoadProfile()
        {
            var selected = SelectedProfile;
            if (selected == null) return;
            ShowConfirmation(
                GetLocalizedString("MainVm_ActivateProfileTitle", "Activate Profile"),
                string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    GetLocalizedString("MainVm_ActivateProfileConfirmFormat", "Activate profile '{0}'? Current proxies, rules and presets will be replaced."),
                    selected.Name),
                () => ApplyProfile(selected));
        }

        private void ApplyProfile(AppProfile source)
        {
            var profile = DeepClone(source);
            bool restoreSystemProxy = false;
            _suppressSave = true;
            try
            {
                _temporaryBlackListRules.Clear();
                _temporaryWhiteListRules.Clear();

                Proxies.Clear();
                EnsureProxyNames(profile.Proxies);
                foreach (var proxy in profile.Proxies)
                {
                    SubscribeToItem(proxy);
                    Proxies.Add(proxy);
                }

                _config.CurrentMode = profile.CurrentMode;
                _config.BlackListRules = profile.BlackListRules;
                _config.WhiteListRules = profile.WhiteListRules;
                _config.Presets = profile.Presets;
                _config.BlackListSelectedProxyId = profile.BlackListSelectedProxyId;
                if (_config.BlackListSelectedProxyId.HasValue &&
                    !Proxies.Any(p => p.Id == _config.BlackListSelectedProxyId.Value.ToString()))
                {
                    _config.BlackListSelectedProxyId = null;
                }

                _config.TunProxyId = Proxies.Any(p => p.Id == profile.TunProxyId) ? profile.TunProxyId : null;
                // Older profiles did not own the routing mode, so preserve the
                // currently selected mode when their field is absent.
                if (profile.RoutingMode.HasValue)
                    _config.RoutingMode = profile.RoutingMode;
                NormalizeRoutingMode();
                _tunProxy = Proxies.FirstOrDefault(p => p.Id == _config.TunProxyId);

                Presets.Clear();
                foreach (var preset in profile.Presets) Presets.Add(preset);
                SelectedPreset = Presets.FirstOrDefault();

                SelectedProxy = Proxies.FirstOrDefault();
                _activeProfileId = source.Id;
                ProfileName = source.Name;
                ReloadRulesForCurrentMode();
            }
            finally
            {
                _suppressSave = false;
            }

            SelectedProfile = Profiles.FirstOrDefault(p => p.Id == source.Id);
            OnPropertyChanged(nameof(ActiveProfileName));
            OnPropertyChanged(nameof(SelectedBlackListMainProxy));
            OnPropertyChanged(nameof(TunProxy));
            OnPropertyChanged(nameof(CanEnableTunMode));
            OnPropertyChanged(nameof(ExistingGroups));

            if (IsTunMode && !CanEnableTunMode)
            {
                _ = _tunService.StopAsync();
                _isTunMode = false;
                _config.IsTunMode = false;
                _config.RoutingMode = ProxyRoutingMode.SystemProxy;
                _config.IsSystemProxyEnabled = true;
                TunStatusDescription = "Inactive";
                OnPropertyChanged(nameof(IsTunMode));
                OnPropertyChanged(nameof(TunModeStatus));
                OnPropertyChanged(nameof(TunStatusDescription));
            }

            ApplyConfig();

            if (restoreSystemProxy && IsProxyRunning) _proxyService.EnforceSystemProxy();

            if (IsTunMode)
            {
                _ = _tunService.StopAsync();
                var tunConfig = CreateTunRulesConfig();
                // Legacy TunService disabled: PolicyCoordinator owns sing-box / Xray TUN lifecycle
                _ = _tunService.StopAsync();
            }

            RequestSaveSettings();
            ShowMessage(
                GetLocalizedString("MainVm_ProfileActivatedTitle", "Profile Activated"),
                string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    GetLocalizedString("MainVm_ProfileActivatedFormat", "Profile '{0}' is active."),
                    source.Name));
        }

        private void DeleteProfile()
        {
            var selected = SelectedProfile;
            if (selected == null) return;
            ShowConfirmation(
                GetLocalizedString("MainVm_DeleteProfileTitle", "Delete Profile"),
                string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    GetLocalizedString("MainVm_DeleteProfileConfirmFormat", "Delete profile '{0}'?"),
                    selected.Name),
                () =>
            {
                Profiles.Remove(selected);
                if (_activeProfileId == selected.Id) _activeProfileId = null;
                SelectedProfile = Profiles.FirstOrDefault();
                OnPropertyChanged(nameof(ActiveProfileName));
                RequestSaveSettings();
            });
        }



        private static TrafficRule CloneTrafficRule(TrafficRule r) => new()
        {
            Id = r.Id,
            Action = r.Action,
            BlockDirection = r.BlockDirection,
            GroupName = r.GroupName,
            IsEnabled = r.IsEnabled,
            ProxyId = r.ProxyId,
            TrafficType = r.TrafficType,
            IconBase64 = r.IconBase64,
            TargetApps = new List<string>(r.TargetApps ?? new List<string>()),
            TargetHosts = new List<string>(r.TargetHosts ?? new List<string>()),
            IsScheduleEnabled = r.IsScheduleEnabled,
            ScheduleStart = r.ScheduleStart,
            ScheduleEnd = r.ScheduleEnd,
            ScheduleDays = r.ScheduleDays != null ? r.ScheduleDays.ToArray() : Array.Empty<DayOfWeek>(),
            TimeStart = r.TimeStart,
            TimeEnd = r.TimeEnd,
            ExpiresAt = r.ExpiresAt
        };

        private bool HasUnsavedPresetChanges(out RulePreset? targetPreset)
        {
            targetPreset = SelectedPreset ?? Presets.FirstOrDefault(p => p.Mode == _config.CurrentMode) ?? Presets.FirstOrDefault();
            var sourceRules = _config.CurrentMode == RuleMode.BlackList ? _config.BlackListRules : _config.WhiteListRules;

            if (targetPreset == null)
            {
                return sourceRules.Count > 0;
            }

            if (targetPreset.Mode != _config.CurrentMode)
            {
                return sourceRules.Count > 0;
            }

            string currentJson = JsonSerializer.Serialize(sourceRules, CoordinatorJsonOptions);
            string targetJson = JsonSerializer.Serialize(targetPreset.Rules ?? new List<TrafficRule>(), CoordinatorJsonOptions);
            return !string.Equals(currentJson, targetJson, StringComparison.Ordinal);
        }

        private void CreateEmptyPresetCore()
        {
            string defaultName = GetLocalizedString("MainVm_DefaultNewPresetName", "New Preset");
            string baseName = string.IsNullOrWhiteSpace(PresetName) ? defaultName : PresetName.Trim();
            string name = baseName;
            int suffix = 2;
            while (Presets.Any(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase)))
            {
                name = $"{baseName} ({suffix++})";
            }

            var preset = new RulePreset
            {
                Name = name,
                Mode = _config.CurrentMode,
                Rules = new List<TrafficRule>()
            };

            Presets.Add(preset);
            SelectedPreset = preset;
            PresetName = name;
            _config.Presets = Presets.ToList();

            if (_config.CurrentMode == RuleMode.BlackList)
                _config.BlackListRules = new List<TrafficRule>();
            else
                _config.WhiteListRules = new List<TrafficRule>();

            ReloadRulesForCurrentMode();
            ApplyConfig();
            RequestSaveSettings();
            RefreshRuleGroups();
            RefreshTunIfRunning();
        }

        private void CreateEmptyPreset()
        {
            if (HasUnsavedPresetChanges(out var targetPreset) && targetPreset != null)
            {
                ShowConfirmation(
                    GetLocalizedString("MainVm_UnsavedPresetTitle", "Unsaved Rules"),
                    string.Format(
                        System.Globalization.CultureInfo.CurrentUICulture,
                        GetLocalizedString("MainVm_UnsavedPresetConfirmFormat", "Current rules are not saved. Save them into preset '{0}' before creating a new empty preset?"),
                        targetPreset.Name),
                    () =>
                    {
                        var sourceRules = _config.CurrentMode == RuleMode.BlackList ? _config.BlackListRules : _config.WhiteListRules;
                        var updated = new RulePreset
                        {
                            Name = targetPreset.Name,
                            Mode = _config.CurrentMode,
                            Rules = sourceRules.Select(CloneTrafficRule).ToList()
                        };
                        int idx = Presets.IndexOf(targetPreset);
                        if (idx >= 0) Presets[idx] = updated;
                        CreateEmptyPresetCore();
                    });
                return;
            }

            CreateEmptyPresetCore();
        }

        private void SavePreset()
        {
            if (string.IsNullOrWhiteSpace(PresetName)) return;

            var sourceRules = _config.CurrentMode == RuleMode.BlackList ? _config.BlackListRules : _config.WhiteListRules;
            var preset = new RulePreset
            {
                Name = PresetName,
                Mode = _config.CurrentMode,
                Rules = sourceRules.Select(CloneTrafficRule).ToList()
            };

            // Check if name exists, update if so
            var existing = Presets.FirstOrDefault(p => p.Name.Equals(PresetName, StringComparison.OrdinalIgnoreCase));
            if (existing != null)
            {
                // Update implementation
                int idx = Presets.IndexOf(existing);
                Presets[idx] = preset;
            }
            else
            {
                Presets.Add(preset);
            }

            // Sync with Config
            _config.Presets = Presets.ToList();
            RequestSaveSettings();
            ShowMessage(
                GetLocalizedString("MainVm_PresetSavedTitle", "Preset Saved"),
                string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    GetLocalizedString("MainVm_PresetSavedFormat", "Rules saved to preset '{0}'"),
                    PresetName));
        }

        private void LoadPreset()
        {
            if (SelectedPreset == null) return;

            bool modeMismatch = SelectedPreset.Mode != _config.CurrentMode;
            string currentModeLabel = _config.CurrentMode == RuleMode.BlackList
                ? GetLocalizedString("Loc_Val_BlackList", "Blacklist")
                : GetLocalizedString("Loc_Val_WhiteList", "Whitelist");
            string presetModeLabel = SelectedPreset.Mode == RuleMode.BlackList
                ? GetLocalizedString("Loc_Val_BlackList", "Blacklist")
                : GetLocalizedString("Loc_Val_WhiteList", "Whitelist");
            string message = modeMismatch
                ? string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    GetLocalizedString("MainVm_LoadPresetMismatchFormat", "Preset '{0}' is for {1} mode (currently {2}). Loading it will switch mode to {1} and replace current {1} rules. Continue?"),
                    SelectedPreset.Name,
                    presetModeLabel,
                    currentModeLabel)
                : string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    GetLocalizedString("MainVm_LoadPresetConfirmFormat", "Load preset '{0}'? This will replace current {1} rules."),
                    SelectedPreset.Name,
                    currentModeLabel);

            ShowConfirmation(GetLocalizedString("MainVm_LoadPresetTitle", "Load Preset"), message, () =>
            {
                bool modeChanged = SelectedPreset.Mode != _config.CurrentMode;
                if (modeChanged)
                {
                    _config.CurrentMode = SelectedPreset.Mode;
                    OnPropertyChanged(nameof(IsBlackListMode));
                    OnPropertyChanged(nameof(CanEnableTunMode));
                }

                var newRules = (SelectedPreset.Rules ?? new List<TrafficRule>())
                    .Select(CloneTrafficRule)
                    .ToList();

                // Update Config
                if (_config.CurrentMode == RuleMode.BlackList)
                    _config.BlackListRules = newRules;
                else
                    _config.WhiteListRules = newRules;

                ReloadRulesForCurrentMode();
                ApplyConfig();
                RequestSaveSettings();
                RefreshRuleGroups();
                if (modeChanged)
                {
                    RefreshTunIfRunning();
                }
            });
        }

        private void DeletePreset(RulePreset? preset)
        {
            if (preset == null) return;
            ShowConfirmation(
                GetLocalizedString("MainVm_DeletePresetTitle", "Delete Preset"),
                string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    GetLocalizedString("MainVm_DeletePresetConfirmFormat", "Are you sure you want to delete preset '{0}'?"),
                    preset.Name),
                () =>
            {
                Presets.Remove(preset);
                _config.Presets = Presets.ToList();
                RequestSaveSettings();
            });
        }



        private static TimeSpan? ParseTime(string? t)
        {
            if (string.IsNullOrWhiteSpace(t)) return null;
            if (TimeSpan.TryParse(t.Trim(), out var ts)) return ts;
            // Fallback: try DateTime parsing just in case locale is weird
            if (DateTime.TryParse(t.Trim(), out var dt)) return dt.TimeOfDay;
            return null;
        }

        private void ToggleGroupRules(object? param)
        {
            string? groupName = param as string ?? (param as RuleGroupInfo)?.GroupName;
            if (string.IsNullOrEmpty(groupName) || RulesList == null) return;

            var rules = RulesList.Where(r => (r.GroupName ?? "General") == groupName).ToList();
            if (!rules.Any()) return;

            bool targetState = !rules.Any(r => r.IsEnabled);
            foreach (var r in rules)
            {
                r.IsEnabled = targetState;
            }
            RefreshRuleGroups();
            OnPropertyChanged(nameof(SelectedGroupApps));
            OnPropertyChanged(nameof(SelectedGroupRules));
            ApplyConfig();
            RequestSaveSettings();
        }

        private void ToggleAppRules(object? param)
        {
            string? appName = param as string ?? (param as AppRuleInfo)?.AppName;
            if (string.IsNullOrEmpty(appName) || string.IsNullOrEmpty(_selectedGroupName) || RulesList == null) return;

            var rules = RulesList.Where(r => (r.GroupName ?? "General") == _selectedGroupName && (r.TargetApps?.Contains(appName) ?? false)).ToList();
            if (!rules.Any()) return;

            bool targetState = !rules.Any(r => r.IsEnabled);
            foreach (var r in rules)
            {
                r.IsEnabled = targetState;
            }
            RefreshRuleGroups();
            OnPropertyChanged(nameof(SelectedGroupApps));
            OnPropertyChanged(nameof(SelectedGroupRules));
            ApplyConfig();
            RequestSaveSettings();
        }

        private void OnTunTrafficObserved(TunService.TunTrafficEvent e)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(e.Host)) return;

                string cleanHost = e.Host.Trim();
                int colonIndex = cleanHost.LastIndexOf(':');
                if (colonIndex > 0)
                {
                    if (cleanHost.StartsWith("[") && cleanHost.Contains("]"))
                    {
                        int closeBracket = cleanHost.IndexOf(']');
                        if (colonIndex > closeBracket)
                            cleanHost = cleanHost.Substring(1, closeBracket - 1);
                    }
                    else if (!cleanHost.Contains("::"))
                    {
                        cleanHost = cleanHost.Substring(0, colonIndex);
                    }
                }

                if (string.IsNullOrWhiteSpace(cleanHost)) return;

                // Filter noise
                if (cleanHost.Equals("127.0.0.1", StringComparison.OrdinalIgnoreCase) ||
                    cleanHost.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
                    cleanHost.Equals("0.0.0.0", StringComparison.OrdinalIgnoreCase) ||
                    cleanHost.Equals("::1", StringComparison.OrdinalIgnoreCase) ||
                    cleanHost.StartsWith("172.19.0.", StringComparison.OrdinalIgnoreCase) ||
                    cleanHost.StartsWith("224.0.0.", StringComparison.OrdinalIgnoreCase) ||
                    cleanHost.StartsWith("239.255.", StringComparison.OrdinalIgnoreCase) ||
                    cleanHost.Equals("255.255.255.255", StringComparison.OrdinalIgnoreCase) ||
                    cleanHost.StartsWith("ff02:", StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }

                string procName = string.IsNullOrWhiteSpace(e.ProcessName) ? "TUN System" : e.ProcessName;
                ImageSource? icon = !string.IsNullOrWhiteSpace(e.ProcessName) && IconHelper.TryGetCachedIcon(e.ProcessName, out var cachedTunIcon) ? cachedTunIcon : null;

                TrafficType trafficType = e.Network.Equals("udp", StringComparison.OrdinalIgnoreCase)
                    ? (e.Port == 53 ? TrafficType.DNS : (e.Port == 3478 || e.Port == 19302 ? TrafficType.WebRTC : TrafficType.UDP))
                    : (e.Port == 443 ? TrafficType.HTTPS : TrafficType.TCP);

                bool isBlocked = !string.IsNullOrEmpty(e.OutboundTag) && e.OutboundTag.Contains("block", StringComparison.OrdinalIgnoreCase);
                string result = isBlocked ? "Blocked" : (!string.IsNullOrEmpty(e.OutboundTag) && e.OutboundTag.Contains("direct", StringComparison.OrdinalIgnoreCase) ? "Direct" : "Proxied");
                string color = isBlocked ? "#EF4444" : "#10B981";

                var log = new ConnectionLog
                {
                    Time = DateTime.Now.ToString("HH:mm:ss"),
                    ProcessName = procName,
                    ProcessPath = e.ProcessPath ?? "",
                    Host = cleanHost,
                    Result = result,
                    Color = color,
                    AppIcon = icon,
                    Type = trafficType
                };
                OnLogReceived(log);

                var historyItem = _trafficMonitorService.CreateConnectionItem(
                    procName,
                    icon,
                    cleanHost,
                    result,
                    "TUN",
                    null,
                    color,
                    trafficType,
                    e.ProcessPath ?? "");
                _trafficMonitorService.CompleteConnection(historyItem);
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Error("TUN", $"Error handling TUN traffic: {ex.Message}");
            }
        }

        internal async Task InitializeCoordinatorAsync()
        {
            try
            {
                PolicyStateEnvelopeDto state = await _networkCoordinator.InitializeAsync();
                _startupFirewallRestoredByInit = state.AutoRestoredOnStartup
                    && !state.IsInitialSetupRequired
                    && state.ActiveGeneration > 0;
                HasPendingRestart = state.HasPendingRestart;
                if (state.AutoRestoredOnStartup && state.LocalProxyPort is >= 1 and <= 65535)
                {
                    _config.LocalProxyPort = state.LocalProxyPort;
                    _proxyService.LocalPort = state.LocalProxyPort;
                    _config.UseImmediateRuleReapplyV350 = state.RuleApplicationMode == RuleApplicationMode.ImmediateV350;
                    _proxyService.UseImmediateRuleReapplyV350 = _config.UseImmediateRuleReapplyV350;
                    OnPropertyChanged(nameof(LocalProxyPort));
                    OnPropertyChanged(nameof(UseImmediateRuleReapplyV350));
                }
                await RunOnUiThreadAsync(() =>
                {
                    SubscriptionsVm.ApplyState(state);
                    SyncSubscriptionsToProxies();
                    OnPropertyChanged(nameof(AvailableRuleProxies));
                    OnPropertyChanged(nameof(CanEnableTunMode));
                    SyncUiIndicatorsFromEnvelope(state);
                });
                if (state.AutoRestoredOnStartup && !IsProxyRunning)
                {
                    await Task.Run(() => _proxyService.Start(), _startupCts.Token).ConfigureAwait(false);
                    await RunOnUiThreadAsync(() => IsProxyRunning = true).ConfigureAwait(false);
                    UpdateDnsServiceState();
                }
                await RulesNextVm.LoadAsync();
                if (!_deferInitialFirewallRulesLoad)
                {
                    await FirewallMonitorVm.LoadActiveRulesAsync().ConfigureAwait(false);
                }
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Warning("Coordinator", SecretSanitizer.Sanitize($"Coordinator initialization warning: {ex.Message}"));
            }
        }

        private void OnCoordinatorPolicyChanged()
        {
            _ = RefreshCoordinatorStateAsync();
        }

        private async Task RefreshCoordinatorStateAsync()
        {
            try
            {
                PolicyStateEnvelopeDto state = await _networkCoordinator.GetPolicyStateAsync();
                await FirewallMonitorVm.LoadActiveRulesAsync().ConfigureAwait(false);
                Application.Current?.Dispatcher?.BeginInvoke(DispatcherPriority.Background, () =>
                {
                    HasPendingRestart = state.HasPendingRestart;
                    SyncUiIndicatorsFromEnvelope(state);
                });
                await RulesNextVm.LoadAsync();
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Warning("Coordinator", SecretSanitizer.Sanitize($"Coordinator state refresh warning: {ex.Message}"));
            }
        }

        private void SyncUiIndicatorsFromEnvelope(PolicyStateEnvelopeDto? state)
        {
            if (state == null) return;
            if (state.FirewallDiagnostics != null)
            {
                FirewallMonitorVm?.ApplyFirewallDiagnostics(state.FirewallDiagnostics);
            }
            try
            {
                UiEnvelopeSyncState? sync = _uiPolicySynchronizer.ExtractEnvelopeSyncState(state, CanEnableTunMode, RoutingMode);
                if (sync == null) return;

                _isActivePolicyTun = sync.IsActivePolicyTun;
                _activePolicyRoutingMode = sync.ActiveRoutingMode;

                if (_activeCoreEngine != sync.ActiveCore)
                {
                    _activeCoreEngine = sync.ActiveCore;
                    OnPropertyChanged(nameof(ActiveCoreEngine));
                    OnPropertyChanged(nameof(IsSingBoxCoreSelected));
                    OnPropertyChanged(nameof(IsXrayCoreSelected));
                    OnPropertyChanged(nameof(ActiveDnsEngineLabel));
                }

                if (!state.IsInitialSetupRequired
                    && !string.Equals(_selectedBlackListProfileId, sync.DefaultProxyProfileId, StringComparison.OrdinalIgnoreCase)
                    && (string.IsNullOrWhiteSpace(_selectedBlackListProfileId) || !string.IsNullOrWhiteSpace(sync.DefaultProxyProfileId)))
                {
                    _selectedBlackListProfileId = sync.DefaultProxyProfileId;
                    _config.DefaultProxyProfileId = sync.DefaultProxyProfileId;
                    _config.BlackListSelectedProxyId = Guid.TryParse(sync.DefaultProxyProfileId, out Guid g) ? g : null;
                    OnPropertyChanged(nameof(AvailableRuleProxies));
                    OnPropertyChanged(nameof(SelectedBlackListMainProxy));
                }

                if (SelectedProxy == null && SelectedBlackListMainProxy != null)
                {
                    SelectedProxy = SelectedBlackListMainProxy;
                }

                if (!state.IsInitialSetupRequired && _config.CurrentMode != sync.ListMode)
                {
                    _config.CurrentMode = sync.ListMode;
                    ReloadRulesForCurrentMode();
                    OnPropertyChanged(nameof(IsBlackListMode));
                    OnPropertyChanged(nameof(CanEnableTunMode));
                }

                if (sync.ShouldApplyRoutingMode)
                {
                    _config.RoutingMode = sync.DocumentRoutingMode;
                    SynchronizeLegacyRoutingFlags(sync.DocumentRoutingMode);
                    OnPropertyChanged(nameof(RoutingMode));
                    OnPropertyChanged(nameof(IsTunMode));
                    OnPropertyChanged(nameof(IsSystemProxyEnabled));
                    OnPropertyChanged(nameof(IsSystemProxyMode));
                    OnPropertyChanged(nameof(IsTunOnlyMode));
                    OnPropertyChanged(nameof(IsMixedMode));
                }

                if (_selectedFirewallMode != sync.FirewallMode)
                {
                    SetSelectedFirewallModeWithoutApply(sync.FirewallMode);
                }

                if (_allowSystemDhcp != sync.AllowSystemDhcp)
                {
                    _allowSystemDhcp = sync.AllowSystemDhcp;
                    OnPropertyChanged(nameof(AllowSystemDhcp));
                }
                if (_allowSystemDns != sync.AllowSystemDns)
                {
                    _allowSystemDns = sync.AllowSystemDns;
                    OnPropertyChanged(nameof(AllowSystemDns));
                }

                OnPropertyChanged(nameof(TunModeStatus));
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Warning("Coordinator", SecretSanitizer.Sanitize($"Failed to sync UI indicators from policy envelope: {ex.Message}"));
            }
        }

        private static readonly JsonSerializerOptions CoordinatorJsonOptions = UiPolicySynchronizer.CoordinatorJsonOptions;

        private readonly SemaphoreSlim _policyDraftSyncGate = new(1, 1);

        private static PolicyDocument DeserializePolicyDocument(string? primaryJson, string? fallbackJson = null) =>
            UiPolicySynchronizer.DeserializePolicyDocument(primaryJson, fallbackJson);

        private async Task SyncUiPolicyToCoordinatorAsync(AppConfig runtimeConfig, List<ProxyItem> proxies)
        {
            await _policyDraftSyncGate.WaitAsync().ConfigureAwait(false);
            try
            {
                PolicyStateEnvelopeDto nextState = await Task.Run(async () =>
                {
                    PolicyStateEnvelopeDto currentState = await _networkCoordinator.GetPolicyStateAsync().ConfigureAwait(false);
                    PolicyDocument baseDoc = DeserializePolicyDocument(currentState.DraftPolicyJson, currentState.ActivePolicyJson);

                    PolicyDocument proposed = BuildPolicyDocumentFromUi(baseDoc, runtimeConfig, proxies);
                    return await _networkCoordinator.SaveDraftAsync(new PolicySaveRequestDto
                    {
                        PolicyJson = JsonSerializer.Serialize(proposed, CoordinatorJsonOptions)
                    }).ConfigureAwait(false);
                }).ConfigureAwait(false);

                var dispatcher = Application.Current?.Dispatcher;
                Action applyCoordinatorState = () =>
                {
                    HasPendingRestart = nextState.HasPendingRestart;
                    if (!string.IsNullOrWhiteSpace(nextState.LastError))
                    {
                        _lastCoreError = nextState.LastError;
                        TunStatusDescription = $"{GetLocalizedString("CoreErrorStatus", "Core error")}: {nextState.LastError}";
                    }
                    else
                    {
                        _lastCoreError = null;
                        if (string.Equals(nextState.GenerationStatus, "Active", StringComparison.OrdinalIgnoreCase) && !nextState.HasPendingRestart)
                        {
                            TunStatusDescription = UsesTun(_activePolicyRoutingMode)
                                ? GetLocalizedString("TunActiveManagedStatus", "Active (Managed by PolicyCoordinator)")
                                : "Inactive";
                        }
                        else if (nextState.HasPendingRestart)
                        {
                            TunStatusDescription = GetLocalizedString("PendingApplyStatus", "Pending apply");
                        }
                    }
                    OnPropertyChanged(nameof(TunModeStatus));
                };

                if (dispatcher != null && !dispatcher.CheckAccess())
                {
                    await dispatcher.InvokeAsync(applyCoordinatorState);
                }
                else
                {
                    applyCoordinatorState();
                }
            }
            catch (Exception ex)
            {
                ReportSanitizedError("Coordinator", "MainVm_CoordinatorSyncFailedFormat", "Failed to synchronize policy with coordinator: {0}", ex);
            }
            finally
            {
                _policyDraftSyncGate.Release();
            }
        }

        private void RefreshProxyAndDnsFastRuleIndexes()
        {
            void ApplyIndexes()
            {
                var runtimeConfig = CreateRuntimeConfig();
                var proxies = Proxies.ToList();
                _ = Task.Run(() =>
                {
                    try
                    {
                        _proxyService.UpdateConfig(runtimeConfig, proxies);
                        _dnsProxyService.UpdateConfig(runtimeConfig, proxies);
                    }
                    catch (Exception ex)
                    {
                        AppLoggerService.Instance.Warning("Policy", SecretSanitizer.Sanitize($"Background config index refresh failed: {ex.Message}"));
                    }
                });
            }

            var dispatcher = Application.Current?.Dispatcher;
            if (dispatcher != null && !dispatcher.CheckAccess())
                dispatcher.BeginInvoke(DispatcherPriority.Normal, new Action(ApplyIndexes));
            else
                ApplyIndexes();
        }

        internal PolicyDocument BuildPolicyDocumentFromUi(PolicyDocument baseDoc, AppConfig config, List<ProxyItem> proxies)
        {
            _preferBlackListSelectedProxy = false;
            int localDnsPort = _dnsProxyService.ListeningPort is >= 1 and <= 65535 ? _dnsProxyService.ListeningPort : 53;
            var input = new UiPolicySyncInput(
                SelectedFirewallMode: SelectedFirewallMode,
                RoutingMode: RoutingMode,
                LocalProxyPort: LocalProxyPort,
                UseImmediateRuleReapplyV350: UseImmediateRuleReapplyV350,
                ActiveCoreEngine: ActiveCoreEngine,
                LocalDnsPort: localDnsPort,
                SelectedBlackListProfileId: _selectedBlackListProfileId);
            return _uiPolicySynchronizer.BuildPolicyDocumentFromUi(baseDoc, config, proxies, input);
        }

        private static List<string> SplitModalTokens(string? raw, string fallback) =>
            UiPolicySynchronizer.SplitRuleTokens(raw, fallback);

        private void ShowLanOnlyInvalidHostError() =>
            RequestShowNotification?.Invoke(
                GetLocalizedString("MainVm_FirewallRuleErrorTitle", "Firewall Rule Error"),
                GetLocalizedString("Modal_LanOnlyInvalidHostMessage", "LAN-only rule cannot target a public IP or overly broad subnet. Enter '*', a local IP/CIDR, or a local domain."),
                4000);

        private static bool IsValidLanOnlyHostPattern(string? hostPattern) =>
            UiPolicySynchronizer.IsValidLanOnlyPattern(hostPattern);

        private static TrafficDirection ToTrafficDirection(BlockDirection dir) => dir switch
        {
            BlockDirection.Inbound => TrafficDirection.Inbound,
            BlockDirection.Outbound => TrafficDirection.Outbound,
            _ => TrafficDirection.Both
        };

        private static BlockDirection ToBlockDirection(TrafficDirection dir) => dir switch
        {
            TrafficDirection.Inbound => BlockDirection.Inbound,
            TrafficDirection.Outbound => BlockDirection.Outbound,
            _ => BlockDirection.Both
        };

        private static string NormalizeUiHostPattern(string? rawHost) =>
            UiPolicySynchronizer.NormalizeUiHostPattern(rawHost);

        internal void SyncUiIndicatorsFromEnvelopeForTest(PolicyStateEnvelopeDto? state) =>
            SyncUiIndicatorsFromEnvelope(state);

        internal Task ApplyPendingRestartForTestAsync() => ApplyPendingRestartAsync();

        private async Task RestartProxyAsync()
        {
            await ApplyPendingRestartAsync().ConfigureAwait(true);
        }

        private async Task RestartFirewallAsync()
        {
            await ApplyPendingRestartAsync().ConfigureAwait(true);
            if (FirewallMonitorVm?.RefreshCommand?.CanExecute(null) == true)
            {
                FirewallMonitorVm.RefreshCommand.Execute(null);
            }
        }

        private async Task ApplyPendingRestartAsync()
        {
            if (IsApplyingRestart)
            {
                return;
            }

            IsApplyingRestart = true;
            try
            {
                var runtimeConfig = CreateRuntimeConfig();
                var proxies = Proxies.ToList();
                await SyncUiPolicyToCoordinatorAsync(runtimeConfig, proxies);

                PolicyApplyResponseDto res = await _networkCoordinator.ApplyAndRestartAsync();
                HasPendingRestart = res.State.HasPendingRestart;
                SyncUiIndicatorsFromEnvelope(res.State);
                UpdateFirewallServiceStatusFromApplyResponse(res);

                if (res.Success)
                {
                    _lastCoreError = null;
                    if (!string.IsNullOrWhiteSpace(res.State.ActivePolicyJson))
                    {
                        PolicyDocument activeDoc = DeserializePolicyDocument(res.State.ActivePolicyJson);
                        SyncFirewallRulesToConfig(activeDoc);
                    }
                    _proxyService.UpdateConfig(runtimeConfig, proxies);
                    _dnsProxyService.UpdateConfig(runtimeConfig, proxies);
                    _proxyService.RestartActiveConnections();
                    TunStatusDescription = UsesTun(RoutingMode)
                        ? $"Active ({ActiveCoreEngine})"
                        : $"ProxyOnly ({ActiveCoreEngine})";
                    OnPropertyChanged(nameof(TunModeStatus));
                }
                else
                {
                    string safeError = SecretSanitizer.Sanitize(string.IsNullOrWhiteSpace(res.ErrorMessage) ? res.ErrorCode.ToString() : res.ErrorMessage);
                    _lastCoreError = safeError;
                    TunStatusDescription = safeError;
                    OnPropertyChanged(nameof(TunModeStatus));
                    AppLoggerService.Instance.Warning("Coordinator", $"ApplyAndRestart failed: {safeError}");
                    ShowMessage(GetLocalizedString("MainVm_ApplyRestartTitle", "Apply & Restart"), safeError);
                }
            }
            catch (Exception ex)
            {
                string safeError = SecretSanitizer.Sanitize(ex.Message);
                _lastCoreError = safeError;
                TunStatusDescription = safeError;
                OnPropertyChanged(nameof(TunModeStatus));
                AppLoggerService.Instance.Error("Coordinator", $"ApplyAndRestart exception: {safeError}");
                ShowMessage(GetLocalizedString("MainVm_ApplyRestartTitle", "Apply & Restart"), safeError);
            }
            finally
            {
                IsApplyingRestart = false;
            }
        }

        private void OnLocalizationReloaded()
        {
            OnPropertyChanged(nameof(ToggleProxyMenuText));
            OnPropertyChanged(nameof(PingAllButtonText));
            OnPropertyChanged(nameof(HeaderActiveConnectionsText));
            OnPropertyChanged(nameof(UpdateToastVersionText));
            OnPropertyChanged(nameof(ModalTitle));
            OnPropertyChanged(nameof(ModalSubtitle));
            OnPropertyChanged(nameof(LocalProxyPortLabel));
            OnPropertyChanged(nameof(LocalProxyPortTooltip));
            OnPropertyChanged(nameof(ActiveDnsEngineLabel));
        }

        public void Cleanup()
        {
            try
            {
                CancelPendingExitPrompts();
                _startupCts.Cancel();
                _startupCts.Dispose();
                _fwPollCts?.Cancel();
                _fwPollCts?.Dispose();
                _fwPollCts = null;
                _ruleIconsCts?.Cancel();
                _ruleIconsCts?.Dispose();
                _ruleIconsCts = null;
                _monitorPeriodCts?.Cancel();
                _monitorPeriodCts?.Dispose();
                _monitorPeriodCts = null;
                _hostsPollCts?.Cancel();
                _hostsPollCts?.Dispose();
                _hostsPollCts = null;
                UiPolicySynchronizer.CancelAndDisposeCts(ref _firewallModeApplyCts);
                _appLogger.FlushFirewallHistory();
                _logFilterDebounceCts?.Cancel();
                _logFilterDebounceCts?.Dispose();
                _logFilterDebounceCts = null;
                _uiBatchTimer.Stop();
                _expiredRulesTimer?.Stop();
                App.LocalizationReloaded -= OnLocalizationReloaded;
                _networkCoordinator.PolicyChanged -= OnCoordinatorPolicyChanged;
                _proxyService.AttachCoordinator(null);
                _dnsProxyService.AttachCoordinator(null);
                _proxyService.OnConnectionLog -= OnLogReceived;
                _dnsProxyService.OnConnectionLog -= OnLogReceived;
                _trafficMonitorService.ConnectionCreated -= OnMonitorConnectionCreated;
                _trafficMonitorService.OverallStatsUpdated -= OnOverallStatsUpdated;
                _tunService.TrafficObserved -= OnTunTrafficObserved;
                _connectionIconQueue.Writer.TryComplete();
                _connectionIconCts.Cancel();
                _connectionIconCts.Dispose();
                _proxyService?.Stop();
                _dnsProxyService?.Stop();
                _tunService?.Stop();
                _networkCoordinator.Dispose();
                _trafficMonitorService.Dispose();
                FirewallMonitorVm.Dispose();
                RulesNextVm.Dispose();
                _siteIconCacheService.Dispose();
                _siteIconConcurrency.Dispose();
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Warning("Cleanup", SecretSanitizer.Sanitize($"Cleanup warning: {ex.Message}"));
            }
        }

        internal static bool IsStartupRuleExpired(
            RuleExpirationMode mode,
            DateTimeOffset? expiresAtUtc,
            DateTimeOffset nowUtc,
            DateTimeOffset currentBootTimeUtc) =>
            mode == RuleExpirationMode.UntilAppRestart
            || (mode == RuleExpirationMode.UntilSystemReboot && (!expiresAtUtc.HasValue || expiresAtUtc.Value < currentBootTimeUtc.AddSeconds(-30)))
            || (mode != RuleExpirationMode.UntilSystemReboot && expiresAtUtc.HasValue && expiresAtUtc.Value <= nowUtc);

        private void PruneExpiredRulesInRuntime()
        {
            var nowUtc = DateTimeOffset.UtcNow;
            bool IsRuntimeExpired(RuleExpirationMode mode, DateTimeOffset? expiresAtUtc) =>
                mode != RuleExpirationMode.Permanent &&
                mode != RuleExpirationMode.UntilAppRestart &&
                mode != RuleExpirationMode.UntilSystemReboot &&
                expiresAtUtc.HasValue &&
                expiresAtUtc.Value <= nowUtc;

            int fwRemoved = 0;
            int removed = 0;
            if (_config.FirewallRules != null)
            {
                fwRemoved = _config.FirewallRules.RemoveAll(r => IsRuntimeExpired(r.ExpirationMode, r.ExpiresAtUtc));
                removed += fwRemoved;
            }
            if (_config.BlackListRules != null)
            {
                removed += _config.BlackListRules.RemoveAll(r => IsRuntimeExpired(r.ExpirationMode, r.ExpiresAtUtc ?? r.ExpiresAt));
            }
            if (_config.WhiteListRules != null)
            {
                removed += _config.WhiteListRules.RemoveAll(r => IsRuntimeExpired(r.ExpirationMode, r.ExpiresAtUtc ?? r.ExpiresAt));
            }

            if (removed > 0)
            {
                RequestSaveSettings();
                if (fwRemoved > 0)
                {
                    var runtimeConfig = CreateRuntimeConfig();
                    var proxies = Proxies.ToList();
                    ApplyConfig();
                    _ = ApplyPrunedFirewallRulesAsync(runtimeConfig, proxies);
                }
                else
                {
                    ApplyConfig();
                    if (FirewallMonitorVm != null)
                    {
                        _ = FirewallMonitorVm.LoadActiveRulesAsync();
                    }
                }
            }
        }

        private async Task ApplyPrunedFirewallRulesAsync(AppConfig runtimeConfig, List<ProxyItem> proxies)
        {
            try
            {
                await SyncUiPolicyToCoordinatorAsync(runtimeConfig, proxies).ConfigureAwait(false);
                var applyResp = await _networkCoordinator.ApplyFirewallOnlyAsync(new PolicyApplyRestartRequestDto()).ConfigureAwait(false);
                RunOnUiThreadIfAvailable(() =>
                {
                    if (applyResp.State != null)
                    {
                        HasPendingRestart = applyResp.State.HasPendingRestart;
                    }
                    UpdateFirewallServiceStatusFromApplyResponse(applyResp);
                });
                if (FirewallMonitorVm != null)
                {
                    await FirewallMonitorVm.LoadActiveRulesAsync().ConfigureAwait(false);
                }
            }
            catch (Exception ex)
            {
                AppLoggerService.Instance.Warning("Firewall", SecretSanitizer.Sanitize($"Failed to apply pruned expired firewall rules: {ex.Message}"));
            }
        }
    }

    public sealed class HostsHistoryEntryViewModel
    {
        public string TimeText { get; init; } = string.Empty;
        public string Action { get; init; } = string.Empty;
        public string Details { get; init; } = string.Empty;
    }

    public class RelayCommand : ICommand
    {
        private readonly Action<object> _execute;
        private readonly Func<object?, bool>? _canExecute;

        public RelayCommand(Action<object> execute, Func<object?, bool>? canExecute = null)
        {
            _execute = execute;
            _canExecute = canExecute;
        }

        public event EventHandler? CanExecuteChanged;
        public void RaiseCanExecuteChanged()
        {
            var handler = CanExecuteChanged;
            if (handler == null) return;

            var dispatcher = Application.Current?.Dispatcher;
            if (dispatcher != null && !dispatcher.CheckAccess())
            {
                dispatcher.BeginInvoke(new Action(() => CanExecuteChanged?.Invoke(this, EventArgs.Empty)));
                return;
            }

            handler.Invoke(this, EventArgs.Empty);
        }
        public bool CanExecute(object? parameter) => _canExecute?.Invoke(parameter) ?? true;
        public void Execute(object? parameter)
        {
            if (CanExecute(parameter))
            {
                _execute(parameter!);
            }
        }
    }
}
