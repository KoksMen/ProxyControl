using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Windows.Media;

namespace ProxyControl.Models
{
    public enum ProxyType
    {
        Http,
        Socks4, // Placeholder for future
        Socks5
    }

    public class ProxyItem : INotifyPropertyChanged
    {
        private string _id = Guid.NewGuid().ToString();
        private string _name = "";
        private string _ipAddress = "";
        private int _port;
        private string? _username;
        private string? _password;
        private bool _isEnabled;
        private string _status = "Unknown"; // Online, Offline, Checking...
        private string _countryCode = "";
        private ProxyType _proxyType = ProxyType.Http;

        // Статистика
        private long _pingMs = 0;
        private double _speedMBps = 0;
        private bool _isSpeedChecking;

        // --- Encryption Flags (Mutually Exclusive usually) ---
        private bool _useTls = false;
        private bool _useSsl = false;

        public string Id
        {
            get => _id;
            set
            {
                _id = string.IsNullOrWhiteSpace(value) ? Guid.NewGuid().ToString() : value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(DisplayName));
            }
        }

        /// <summary>
        /// User-facing proxy name. Older configurations do not contain this
        /// property; MainViewModel migrates those entries to their stable id.
        /// </summary>
        public string Name
        {
            get => _name;
            set
            {
                _name = value?.Trim() ?? "";
                OnPropertyChanged();
                OnPropertyChanged(nameof(DisplayName));
                OnPropertyChanged(nameof(CountryFlag));
                OnPropertyChanged(nameof(CountryFlagImage));
                OnPropertyChanged(nameof(HasCountryFlag));
            }
        }

        [System.Text.Json.Serialization.JsonIgnore]
        public string DisplayName => Name;

        [System.Text.Json.Serialization.JsonIgnore]
        public string Endpoint => $"{IpAddress}:{Port}";

        [System.Text.Json.Serialization.JsonIgnore]
        public string TypeIcon => Type switch
        {
            ProxyType.Socks5 => "🧦",
            ProxyType.Socks4 => "🧦",
            _ => "🌐"
        };

        public string IpAddress
        {
            get => _ipAddress;
            set
            {
                _ipAddress = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(Endpoint));
                OnPropertyChanged(nameof(CountryFlag));
                OnPropertyChanged(nameof(CountryFlagImage));
                OnPropertyChanged(nameof(HasCountryFlag));
            }
        }

        public int Port
        {
            get => _port;
            set { _port = value; OnPropertyChanged(); OnPropertyChanged(nameof(Endpoint)); }
        }

        public string? Username
        {
            get => _username;
            set { _username = value; OnPropertyChanged(); }
        }

        public string? Password
        {
            get => _password;
            set { _password = value; OnPropertyChanged(); }
        }

        public bool IsEnabled
        {
            get => _isEnabled;
            set { _isEnabled = value; OnPropertyChanged(); }
        }

        public string Status
        {
            get => _status;
            set { _status = value; OnPropertyChanged(); }
        }

        public string CountryCode
        {
            get => _countryCode;
            set
            {
                _countryCode = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(FlagUrl));
                OnPropertyChanged(nameof(CountryFlag));
                OnPropertyChanged(nameof(CountryFlagImage));
                OnPropertyChanged(nameof(HasCountryFlag));
            }
        }

        [System.Text.Json.Serialization.JsonIgnore]
        public string CountryFlag => ProxyCountryFlagHelper.ResolveFlag(_countryCode, _name, _ipAddress);

        [System.Text.Json.Serialization.JsonIgnore]
        public ImageSource? CountryFlagImage =>
            ProxyCountryFlagHelper.CreateFlagImage(
                ProxyCountryFlagHelper.ResolveCountryCode(_countryCode, _name, _ipAddress));

        [System.Text.Json.Serialization.JsonIgnore]
        public bool HasCountryFlag => CountryFlagImage != null;

        public ProxyType Type
        {
            get => _proxyType;
            set { _proxyType = value; OnPropertyChanged(); OnPropertyChanged(nameof(TypeIcon)); }
        }

        public long PingMs
        {
            get => _pingMs;
            set { _pingMs = value; OnPropertyChanged(); OnPropertyChanged(nameof(PingFormatted)); }
        }

        public double SpeedMBps
        {
            get => _speedMBps;
            set { _speedMBps = value; OnPropertyChanged(); OnPropertyChanged(nameof(SpeedFormatted)); }
        }

        [System.Text.Json.Serialization.JsonIgnore]
        public bool IsSpeedChecking
        {
            get => _isSpeedChecking;
            set
            {
                if (_isSpeedChecking == value) return;
                _isSpeedChecking = value;
                OnPropertyChanged();
            }
        }

        /// <summary>
        /// Reads speed values saved by versions that used Mbps.
        /// The getter stays at zero so the legacy field is not written again.
        /// </summary>
        [System.Text.Json.Serialization.JsonPropertyName("SpeedMbps")]
        [System.Text.Json.Serialization.JsonIgnore(
            Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingDefault)]
        public double LegacySpeedMbps
        {
            get => 0;
            set
            {
                if (_speedMBps <= 0 && value > 0)
                    SpeedMBps = value / 8d;
            }
        }

        // --- TLS (Modern Security: 1.2, 1.3) ---
        public bool UseTls
        {
            get => _useTls;
            set
            {
                _useTls = value;
                if (_useTls) UseSsl = false; // Взаимоисключение
                OnPropertyChanged();
            }
        }

        // --- SSL (Legacy/Compat Security: 1.0, 1.1, SSL3) ---
        public bool UseSsl
        {
            get => _useSsl;
            set
            {
                _useSsl = value;
                if (_useSsl) UseTls = false; // Взаимоисключение
                OnPropertyChanged();
            }
        }
        // ----------------------------------------------------

        public string FlagUrl => !string.IsNullOrEmpty(CountryCode)
            ? $"https://flagcdn.com/w40/{CountryCode.ToLower()}.png"
            : "";

        public string PingFormatted => PingMs > 0 ? $"{PingMs} ms" : "-";
        public string SpeedFormatted => SpeedMBps > 0 ? $"{SpeedMBps:0.##} MB/s" : "-";

        // --- Subscription & Pinning ---
        private bool _isSubscription;
        private string? _subscriptionId;
        private string? _subscriptionUrl;
        private bool _isExpanded;
        private bool _isPinned;
        private string _protocolBadge = string.Empty;

        [System.Text.Json.Serialization.JsonIgnore]
        public bool IsSubscription
        {
            get => _isSubscription;
            set { _isSubscription = value; OnPropertyChanged(); }
        }

        public string? SubscriptionId
        {
            get => _subscriptionId;
            set { _subscriptionId = value; OnPropertyChanged(); }
        }

        [System.Text.Json.Serialization.JsonIgnore]
        public string? SubscriptionUrl
        {
            get => _subscriptionUrl;
            set { _subscriptionUrl = value; OnPropertyChanged(); }
        }

        [System.Text.Json.Serialization.JsonIgnore]
        public bool IsExpanded
        {
            get => _isExpanded;
            set
            {
                if (_isExpanded == value) return;
                _isExpanded = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(ExpandGlyph));
                OnPropertyChanged(nameof(VisibleSubscriptionServers));
            }
        }

        [System.Text.Json.Serialization.JsonIgnore]
        public string ExpandGlyph => IsExpanded ? "▼" : "▶";

        public bool IsPinned
        {
            get => _isPinned;
            set { _isPinned = value; OnPropertyChanged(); }
        }

        [System.Text.Json.Serialization.JsonIgnore]
        public string ProtocolBadge
        {
            get => string.IsNullOrEmpty(_protocolBadge) ? (IsSubscription ? "SUB" : Type.ToString().ToUpperInvariant()) : _protocolBadge;
            set { _protocolBadge = value; OnPropertyChanged(); }
        }

        [System.Text.Json.Serialization.JsonIgnore]
        public ObservableCollection<ProxyItem> SubscriptionServers { get; } = new();

        [System.Text.Json.Serialization.JsonIgnore]
        public IEnumerable<ProxyItem> VisibleSubscriptionServers =>
            IsExpanded ? SubscriptionServers : SubscriptionServers.Where(s => s.IsPinned);

        public void RefreshVisibleSubscriptionServers()
        {
            OnPropertyChanged(nameof(VisibleSubscriptionServers));
        }

        public event PropertyChangedEventHandler? PropertyChanged;
        protected void OnPropertyChanged([CallerMemberName] string? name = null)
            => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }
}
