using System;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Text.Json.Serialization;
using System.Windows.Media;

namespace ProxyControl.Models
{
    public class ProcessTrafficData : INotifyPropertyChanged
    {
        private long _currentDownloadSpeed;
        private long _currentUploadSpeed;
        private long _totalDownload;
        private long _totalUpload;

        public string ProcessName { get; set; } = "Unknown";
        public string ProcessPath { get; set; } = "";

        [JsonIgnore]
        public ImageSource? Icon { get; set; }

        [JsonIgnore]
        public long CurrentDownloadSpeed
        {
            get => _currentDownloadSpeed;
            set
            {
                if (_currentDownloadSpeed != value)
                {
                    _currentDownloadSpeed = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(DownloadSpeedFormatted));
                    OnPropertyChanged(nameof(CurrentTotalSpeed));
                    OnPropertyChanged(nameof(CurrentTotalSpeedFormatted));
                }
            }
        }

        [JsonIgnore]
        public long CurrentUploadSpeed
        {
            get => _currentUploadSpeed;
            set
            {
                if (_currentUploadSpeed != value)
                {
                    _currentUploadSpeed = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(UploadSpeedFormatted));
                    OnPropertyChanged(nameof(CurrentTotalSpeed));
                    OnPropertyChanged(nameof(CurrentTotalSpeedFormatted));
                }
            }
        }

        public long TotalDownload
        {
            get => _totalDownload;
            set
            {
                if (_totalDownload != value)
                {
                    _totalDownload = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(TotalDownloadFormatted));
                    OnPropertyChanged(nameof(TotalTraffic));
                    OnPropertyChanged(nameof(TotalTrafficFormatted));
                }
            }
        }

        public long TotalUpload
        {
            get => _totalUpload;
            set
            {
                if (_totalUpload != value)
                {
                    _totalUpload = value;
                    OnPropertyChanged();
                    OnPropertyChanged(nameof(TotalUploadFormatted));
                    OnPropertyChanged(nameof(TotalTraffic));
                    OnPropertyChanged(nameof(TotalTrafficFormatted));
                }
            }
        }

        [JsonIgnore]
        public ObservableCollection<ConnectionHistoryItem> Connections { get; set; } = new ProxyControl.Helpers.BatchObservableCollection<ConnectionHistoryItem>();

        [JsonIgnore]
        public long BytesDownLastSecond;
        [JsonIgnore]
        public long BytesUpLastSecond;

        [JsonIgnore]
        public long TotalTraffic => TotalDownload + TotalUpload;
        [JsonIgnore]
        public string TotalTrafficFormatted => FormatSize(TotalTraffic);

        [JsonIgnore]
        public long CurrentTotalSpeed => CurrentDownloadSpeed + CurrentUploadSpeed;
        [JsonIgnore]
        public string CurrentTotalSpeedFormatted => FormatSpeed(CurrentTotalSpeed);

        [JsonIgnore]
        public string DownloadSpeedFormatted => FormatSpeed(CurrentDownloadSpeed);
        [JsonIgnore]
        public string UploadSpeedFormatted => FormatSpeed(CurrentUploadSpeed);
        [JsonIgnore]
        public string TotalDownloadFormatted => FormatSize(TotalDownload);
        [JsonIgnore]
        public string TotalUploadFormatted => FormatSize(TotalUpload);

        public static string FormatSpeed(long bytesPerSec) => $"{FormatSize(bytesPerSec)}/s";

        public static string FormatSize(long bytes)
        {
            string[] sizes = { "B", "KB", "MB", "GB", "TB" };
            double len = bytes;
            int order = 0;
            while (len >= 1024 && order < sizes.Length - 1)
            {
                order++;
                len = len / 1024;
            }
            return $"{len:0.##} {sizes[order]}";
        }

        public event PropertyChangedEventHandler? PropertyChanged;
        protected void OnPropertyChanged([CallerMemberName] string? name = null)
            => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }

    public class ConnectionHistoryItem : INotifyPropertyChanged
    {
        private long _bytesDown;
        private long _bytesUp;
        private ImageSource? _siteIcon;

        public DateTime Timestamp { get; set; } = DateTime.Now;
        public string TimeStr => Timestamp.ToString("HH:mm:ss"); // Для отображения в гриде
        private string _host = "";
        public string Host
        {
            get => _host;
            set { _host = value; OnPropertyChanged(); OnPropertyChanged(nameof(HostDisplay)); }
        }

        [JsonIgnore]
        public string? ResolvedDomain { get; set; }

        [JsonIgnore]
        public string HostDisplay => ProxyControl.Services.DnsDomainCorrelationService.FormatEndpointWithDomain(Host, 0, ResolvedDomain);
        public string ProcessName { get; set; } = ""; // Для сохранения в лог
        public string ProcessPath { get; set; } = ""; // Стабильный источник иконки
        private string _status = "";
        public string Status
        {
            get => _status;
            set
            {
                if (_status == value) return;
                _status = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(IsBlocked));
                OnPropertyChanged(nameof(IsNetworkError));
                OnPropertyChanged(nameof(HasInfoButton));
            }
        }

        private string _details = "";
        public string Details
        {
            get => _details;
            set
            {
                if (_details == value) return;
                _details = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(IsBlocked));
                OnPropertyChanged(nameof(IsNetworkError));
                OnPropertyChanged(nameof(HasInfoButton));
            }
        }

        [JsonIgnore]
        public bool IsBlocked
        {
            get
            {
                static bool Matches(string? text)
                {
                    if (string.IsNullOrEmpty(text)) return false;
                    return text.Contains("DefaultDeny", StringComparison.OrdinalIgnoreCase)
                        || text.Contains("Block", StringComparison.OrdinalIgnoreCase)
                        || text.Contains("Denied", StringComparison.OrdinalIgnoreCase)
                        || text.Contains("Forbidden", StringComparison.OrdinalIgnoreCase)
                        || text.Contains("403", StringComparison.OrdinalIgnoreCase);
                }

                return Matches(Status) || Matches(Details);
            }
        }

        [JsonIgnore]
        public bool IsNetworkError
        {
            get
            {
                if (IsBlocked) return false;

                static bool Matches(string? text)
                {
                    if (string.IsNullOrEmpty(text)) return false;
                    return text.Contains("Failed", StringComparison.OrdinalIgnoreCase)
                        || text.Contains("Error", StringComparison.OrdinalIgnoreCase)
                        || text.Contains("Unknown", StringComparison.OrdinalIgnoreCase)
                        || text.Contains("неизвестен", StringComparison.OrdinalIgnoreCase)
                        || text.Contains("no such host", StringComparison.OrdinalIgnoreCase)
                        || text.Contains("Upstream closed", StringComparison.OrdinalIgnoreCase)
                        || text.Contains("timeout", StringComparison.OrdinalIgnoreCase)
                        || text.Contains("timed out", StringComparison.OrdinalIgnoreCase)
                        || text.Contains("refused", StringComparison.OrdinalIgnoreCase)
                        || text.Contains("reset", StringComparison.OrdinalIgnoreCase);
                }

                return Matches(Status) || Matches(Details);
            }
        }

        [JsonIgnore]
        public bool HasInfoButton => IsBlocked || IsNetworkError;

        public string? FlagUrl { get; set; }

        private string _color = "White";
        public string Color
        {
            get => _color;
            set { if (_color == value) return; _color = value; OnPropertyChanged(); }
        }

        [JsonIgnore]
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

        // Traffic type for Monitor display
        public TrafficType Type { get; set; } = TrafficType.TCP;

        [JsonIgnore]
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

        public long BytesDown
        {
            get => _bytesDown;
            set { _bytesDown = value; OnPropertyChanged(); OnPropertyChanged(nameof(TrafficFormatted)); }
        }

        public long BytesUp
        {
            get => _bytesUp;
            set { _bytesUp = value; OnPropertyChanged(); OnPropertyChanged(nameof(TrafficFormatted)); }
        }

        [JsonIgnore]
        public string TrafficFormatted => $"↓{ProcessTrafficData.FormatSize(BytesDown)} ↑{ProcessTrafficData.FormatSize(BytesUp)}";

        public event PropertyChangedEventHandler? PropertyChanged;
        protected void OnPropertyChanged([CallerMemberName] string? name = null)
            => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }

    public enum TrafficPeriodMode
    {
        LiveSession,
        Today,
        Yesterday,
        CustomRange
    }
}
