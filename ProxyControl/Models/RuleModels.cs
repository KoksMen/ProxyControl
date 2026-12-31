using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Windows.Media;
using ProxyControl.Contracts;

namespace ProxyControl.Models
{
    public enum RuleAction
    {
        Proxy,
        Direct,
        Block
    }

    public enum RuleMode
    {
        BlackList,
        WhiteList
    }

    public enum BlockDirection
    {
        Both,
        Inbound,
        Outbound
    }

    public enum TrafficType
    {
        TCP,
        UDP,
        DNS,
        HTTPS,
        WebSocket,
        WebRTC
    }

    public enum RuleTrafficType
    {
        Any,
        TCP,
        UDP,
        DNS,
        HTTPS,
        WebSocket,
        WebRTC
    }



    public class TrafficRule : INotifyPropertyChanged
    {
        private string _id = Guid.NewGuid().ToString("N");
        private bool _isEnabled;
        private string _groupName = "General";
        private RuleAction _action;
        private string? _proxyId;
        private BlockDirection _blockDirection = BlockDirection.Both;
        private ImageSource? _appIcon;
        private ImageSource? _siteIcon;
        private string? _iconBase64;
        private bool _isTemporary;
        private bool _inheritToChildren;
        private ProxyControl.Contracts.RuleExpirationMode _expirationMode = ProxyControl.Contracts.RuleExpirationMode.Permanent;
        private DateTimeOffset? _expiresAtUtc;
        private RuleTrafficType _trafficType = RuleTrafficType.Any;

        public bool InheritToChildren
        {
            get => _inheritToChildren;
            set { _inheritToChildren = value; OnPropertyChanged(); }
        }

        public ProxyControl.Contracts.RuleExpirationMode ExpirationMode
        {
            get => _expirationMode;
            set { _expirationMode = value; OnPropertyChanged(); }
        }

        public DateTimeOffset? ExpiresAtUtc
        {
            get => _expiresAtUtc;
            set { _expiresAtUtc = value; OnPropertyChanged(); }
        }

        // Backing fields for lists
        private List<string> _targetApps = new List<string>();
        private List<string> _targetHosts = new List<string>();
        private Dictionary<string, BlockDirection> _expandedDirections = new(StringComparer.OrdinalIgnoreCase);

        public string Id
        {
            get => _id;
            set
            {
                if (!string.IsNullOrWhiteSpace(value) && !string.Equals(_id, value, StringComparison.Ordinal))
                {
                    _id = value;
                    OnPropertyChanged();
                }
            }
        }

        public bool IsEnabled
        {
            get => _isEnabled;
            set { _isEnabled = value; OnPropertyChanged(); }
        }

        public string GroupName
        {
            get => _groupName;
            set { _groupName = value; OnPropertyChanged(); }
        }

        public RuleAction Action
        {
            get => _action;
            set
            {
                _action = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(ActionLabel));
            }
        }

        public BlockDirection BlockDirection
        {
            get => _blockDirection;
            set
            {
                _blockDirection = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(ActionLabel));
            }
        }

        [System.Text.Json.Serialization.JsonIgnore]
        public string ActionLabel => Action == RuleAction.Block
            ? $"Block · {BlockDirection}"
            : (BlockDirection == BlockDirection.Both ? Action.ToString() : $"{Action} · {BlockDirection}");

        public string? ProxyId
        {
            get => _proxyId;
            set { _proxyId = value; OnPropertyChanged(); }
        }

        public RuleTrafficType TrafficType
        {
            get => _trafficType;
            set
            {
                _trafficType = value;
                OnPropertyChanged();
            }
        }

        [System.Text.Json.Serialization.JsonIgnore]
        public ImageSource? AppIcon
        {
            get => _appIcon;
            set { _appIcon = value; OnPropertyChanged(); }
        }

        [System.Text.Json.Serialization.JsonIgnore]
        public ImageSource? SiteIcon
        {
            get => _siteIcon;
            set { _siteIcon = value; OnPropertyChanged(); }
        }

        public string? IconBase64
        {
            get => _iconBase64;
            set { _iconBase64 = value; OnPropertyChanged(); }
        }

        [System.Text.Json.Serialization.JsonIgnore]
        public bool IsTemporary
        {
            get => _isTemporary;
            set
            {
                _isTemporary = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(PersistenceLabel));
            }
        }

        [System.Text.Json.Serialization.JsonIgnore]
        public string PersistenceLabel => IsTemporary ? "TEMP" : string.Empty;

        public List<string> TargetApps
        {
            get => _targetApps;
            set
            {
                _targetApps = value ?? new List<string>();
                OnPropertyChanged();
                OnPropertyChanged(nameof(AppKey));
                OnPropertyChanged(nameof(TargetAppsDisplay));
                OnPropertyChanged(nameof(TargetAppsFullTooltip));
            }
        }

        [System.Text.Json.Serialization.JsonIgnore]
        public string TargetAppsDisplay => TargetApps == null || TargetApps.Count == 0
            ? "*"
            : string.Join("; ", TargetApps.Select(AppRuleInfo.FormatShortAppDisplay));

        [System.Text.Json.Serialization.JsonIgnore]
        public string TargetAppsFullTooltip => TargetApps == null || TargetApps.Count == 0
            ? "*"
            : string.Join("; ", TargetApps);

        public List<string> TargetHosts
        {
            get => _targetHosts;
            set
            {
                _targetHosts = value ?? new List<string>();
                OnPropertyChanged();
            }
        }

        public Dictionary<string, BlockDirection> ExpandedDirections
        {
            get => _expandedDirections;
            set
            {
                _expandedDirections = value != null
                    ? new Dictionary<string, BlockDirection>(value, StringComparer.OrdinalIgnoreCase)
                    : new Dictionary<string, BlockDirection>(StringComparer.OrdinalIgnoreCase);
                OnPropertyChanged();
            }
        }





        private bool _isScheduleEnabled;
        public bool IsScheduleEnabled
        {
            get => _isScheduleEnabled;
            set { _isScheduleEnabled = value; OnPropertyChanged(); }
        }

        private TimeSpan? _scheduleStart;
        public TimeSpan? ScheduleStart
        {
            get => _scheduleStart;
            set { _scheduleStart = value; OnPropertyChanged(); }
        }

        private TimeSpan? _scheduleEnd;
        public TimeSpan? ScheduleEnd
        {
            get => _scheduleEnd;
            set { _scheduleEnd = value; OnPropertyChanged(); }
        }

        private DayOfWeek[] _scheduleDays = Array.Empty<DayOfWeek>();
        public DayOfWeek[] ScheduleDays
        {
            get => _scheduleDays;
            set { _scheduleDays = value; OnPropertyChanged(); }
        }

        private string _timeStart = "";
        public string TimeStart
        {
            get => _timeStart;
            set { _timeStart = value; OnPropertyChanged(); }
        }

        private string _timeEnd = "";
        public string TimeEnd
        {
            get => _timeEnd;
            set { _timeEnd = value; OnPropertyChanged(); }
        }

        private DateTimeOffset? _expiresAt;
        public DateTimeOffset? ExpiresAt
        {
            get => _expiresAt;
            set { _expiresAt = value; OnPropertyChanged(); }
        }

        [System.Text.Json.Serialization.JsonIgnore]
        public string AppKey
        {
            get
            {
                if (TargetApps != null && TargetApps.Count > 0)
                {
                    return TargetApps[0];
                }
                return "Global";
            }
        }

        public event PropertyChangedEventHandler? PropertyChanged;
        protected void OnPropertyChanged([CallerMemberName] string? name = null)
            => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }

    public class ActiveProcessInfo
    {
        public string ProcessName { get; set; } = "";
        public string FilePath { get; set; } = "";
        public string DisplayText => string.IsNullOrWhiteSpace(FilePath)
            ? ProcessName
            : $"{ProcessName} — {FilePath}";
    }

    // Класс для логов подключений (используется во вкладке Connection Logs)
    public class ConnectionLog : INotifyPropertyChanged
    {
        private ImageSource? _siteIcon;
        private string _time = DateTime.Now.ToString("HH:mm:ss");
        private int _repeatCount = 1;

        public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;

        public string Time
        {
            get => _time;
            set
            {
                if (!string.Equals(_time, value, StringComparison.Ordinal))
                {
                    _time = value ?? string.Empty;
                    OnPropertyChanged();
                }
            }
        }

        public string ProcessName { get; set; } = "";
        public string ProcessPath { get; set; } = "";
        private string _host = "";
        public string Host
        {
            get => _host;
            set
            {
                _host = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(HostDisplay));
            }
        }

        [System.Text.Json.Serialization.JsonIgnore]
        public string? ResolvedDomain { get; set; }

        [System.Text.Json.Serialization.JsonIgnore]
        public bool IsExactForwardDomain { get; set; }

        [System.Text.Json.Serialization.JsonIgnore]
        public string HostDisplay => ProxyControl.Services.DnsDomainCorrelationService.FormatEndpointWithDomain(Host, 0, ResolvedDomain);

        [System.Text.Json.Serialization.JsonIgnore]
        public string PreferredRuleHost
        {
            get
            {
                if (IsExactForwardDomain && !string.IsNullOrWhiteSpace(ResolvedDomain))
                {
                    return ResolvedDomain!;
                }
                if (ProxyControl.Services.DnsDomainCorrelationService.TryGetCachedDomain(Host, out string cached, out bool isExact)
                    && isExact
                    && !string.IsNullOrWhiteSpace(cached))
                {
                    return cached;
                }
                return Host;
            }
        }
        public string Result { get; set; } = ""; // Blocked, Proxy IP, etc.
        public string Color { get; set; } = "#White";
        public bool IsWfpBlocked { get; set; }
        public string BlockReason { get; set; } = "";

        [System.Text.Json.Serialization.JsonIgnore]
        public bool IsBlocked
        {
            get
            {
                if (IsWfpBlocked) return true;
                var result = Result ?? string.Empty;
                return result.Contains("DefaultDeny", StringComparison.OrdinalIgnoreCase)
                    || result.Contains("Block", StringComparison.OrdinalIgnoreCase)
                    || result.Contains("Denied", StringComparison.OrdinalIgnoreCase)
                    || result.Contains("Forbidden", StringComparison.OrdinalIgnoreCase)
                    || result.Contains("403", StringComparison.OrdinalIgnoreCase);
            }
        }

        [System.Text.Json.Serialization.JsonIgnore]
        public bool IsNetworkError
        {
            get
            {
                if (IsBlocked) return false;
                var result = Result ?? string.Empty;
                return result.Contains("Failed", StringComparison.OrdinalIgnoreCase)
                    || result.Contains("Error", StringComparison.OrdinalIgnoreCase)
                    || result.Contains("Unknown", StringComparison.OrdinalIgnoreCase)
                    || result.Contains("неизвестен", StringComparison.OrdinalIgnoreCase)
                    || result.Contains("no such host", StringComparison.OrdinalIgnoreCase)
                    || result.Contains("Upstream closed", StringComparison.OrdinalIgnoreCase)
                    || result.Contains("timeout", StringComparison.OrdinalIgnoreCase)
                    || result.Contains("timed out", StringComparison.OrdinalIgnoreCase)
                    || result.Contains("refused", StringComparison.OrdinalIgnoreCase)
                    || result.Contains("reset", StringComparison.OrdinalIgnoreCase);
            }
        }

        [System.Text.Json.Serialization.JsonIgnore]
        public bool HasInfoButton => IsBlocked || IsNetworkError;
        public TrafficDirection Direction { get; set; } = TrafficDirection.Outbound;
        public ImageSource? AppIcon { get; set; }
        public string? CountryFlagUrl { get; set; }

        public int RepeatCount
        {
            get => _repeatCount;
            set
            {
                if (_repeatCount != value)
                {
                    _repeatCount = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(RepeatCountDisplay));
                    OnPropertyChanged(nameof(HasMultipleOccurrences));
                }
            }
        }

        [System.Text.Json.Serialization.JsonIgnore]
        public string RepeatCountDisplay => RepeatCount > 1 ? $"×{RepeatCount}" : string.Empty;

        [System.Text.Json.Serialization.JsonIgnore]
        public bool HasMultipleOccurrences => RepeatCount > 1;

        internal ConnectionLog CloneForAggregation() => new()
        {
            TimestampUtc = TimestampUtc,
            Time = Time,
            ProcessName = ProcessName,
            ProcessPath = ProcessPath,
            Host = Host,
            ResolvedDomain = ResolvedDomain,
            IsExactForwardDomain = IsExactForwardDomain,
            Result = Result,
            Color = Color,
            IsWfpBlocked = IsWfpBlocked,
            BlockReason = BlockReason,
            Direction = Direction,
            AppIcon = AppIcon,
            CountryFlagUrl = CountryFlagUrl,
            SiteIcon = SiteIcon,
            Type = Type,
            RepeatCount = Math.Max(1, RepeatCount)
        };

        [System.Text.Json.Serialization.JsonIgnore]
        public ImageSource? SiteIcon
        {
            get => _siteIcon;
            set
            {
                if (ReferenceEquals(_siteIcon, value)) return;
                _siteIcon = value;
                OnPropertyChanged();
            }
        }

        // Traffic type (TCP, UDP, DNS, HTTPS)
        public TrafficType Type { get; set; } = TrafficType.TCP;

        [System.Text.Json.Serialization.JsonIgnore]
        public string TypeIcon => Type switch
        {
            TrafficType.TCP => "🔵",
            TrafficType.UDP => "🟢",
            TrafficType.DNS => "🟡",
            TrafficType.HTTPS => "🔒",
            TrafficType.WebSocket => "🔄",
            TrafficType.WebRTC => "📡",
            _ => "⚪"
        };

        [System.Text.Json.Serialization.JsonIgnore]
        public string TypeStr => Type.ToString();

        [System.Text.Json.Serialization.JsonIgnore]
        public string DirectionStr => Direction.ToString();

        public event PropertyChangedEventHandler? PropertyChanged;
        protected void OnPropertyChanged([CallerMemberName] string? name = null)
            => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }

    // Grid-based Rules UI models
    public class RuleGroupInfo
    {
        public string GroupName { get; set; } = "General";
        public int RuleCount { get; set; }
        public int AppCount { get; set; }
        public List<TrafficRule> Rules { get; set; } = new();
        public bool IsScopeEnabled { get; set; } = true;

        public string GradientStart => GetGradientStart(GroupName);
        public string GradientEnd => GetGradientEnd(GroupName);
        public string Icon { get; set; } = "📁";

        public RuleGroupInfo()
        {
            Icon = GetDefaultIcon(GroupName);
        }

        // Helpers for defaults (can be moved or kept here)
        public static string GetGradientStart(string group) => group switch
        {
            "General" => "#6366F1",
            "Gaming" => "#EC4899",
            "Streaming" => "#F59E0B",
            "Social" => "#10B981",
            "Work" => "#3B82F6",
            _ => "#8B5CF6"
        };

        public static string GetGradientEnd(string group) => group switch
        {
            "General" => "#8B5CF6",
            "Gaming" => "#F43F5E",
            "Streaming" => "#EF4444",
            "Social" => "#14B8A6",
            "Work" => "#6366F1",
            _ => "#A855F7"
        };

        public static string GetDefaultIcon(string group) => group switch
        {
            "General" => "📁",
            "Gaming" => "🎮",
            "Streaming" => "📺",
            "Social" => "💬",
            "Work" => "💼",
            "VPN" => "🔐",
            _ => "📁"
        };
    }

    public class AppRuleInfo
    {
        public string AppName { get; set; } = "*";
        public string? DisplayNameOverride { get; set; }
        public int RuleCount { get; set; }
        public ImageSource? AppIcon { get; set; }
        public List<TrafficRule> Rules { get; set; } = new();
        public bool IsScopeEnabled { get; set; } = true;
        public string DisplayName => !string.IsNullOrWhiteSpace(DisplayNameOverride)
            ? DisplayNameOverride!
            : (AppName == "*" ? "All Apps" : FormatShortAppDisplay(AppName));
        public string AppPathTooltip => AppName == "*" ? "All Apps" : AppName;
        public string Icon => AppName == "*" ? "🌐" : "📱";

        public static string FormatShortAppDisplay(string? appIdOrPath)
        {
            if (string.IsNullOrWhiteSpace(appIdOrPath)) return "*";
            string trimmed = appIdOrPath.Trim();
            if (trimmed == "*") return "*";
            if (System.IO.Path.IsPathRooted(trimmed))
            {
                string fileName = System.IO.Path.GetFileName(trimmed);
                return string.IsNullOrWhiteSpace(fileName) ? trimmed : fileName;
            }
            return trimmed;
        }
    }
}
