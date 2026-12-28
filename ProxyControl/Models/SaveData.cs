using System;
using System.Collections.Generic;
using ProxyControl.Domain;

namespace ProxyControl.Models
{
    // Добавлен Enum для выбора провайдера
    public enum DnsProviderType
    {
        Google,         // 8.8.8.8
        Cloudflare,     // 1.1.1.1
        OpenDNS,        // 208.67.222.222
        Custom          // Пользовательский ввод
    }

    public enum DohProviderType
    {
        Google,
        Cloudflare,
        OpenDNS,
        Custom
    }

    public enum ProxyRoutingMode
    {
        SystemProxy,
        Tun,
        Mixed
    }

    // Корневой класс настроек, сохраняемый в JSON
    public class AppSettings
    {
        public bool IsAutoStart { get; set; }
        public bool AutoStartProxyOnLaunch { get; set; } = true;
        public bool DisableFileLogging { get; set; } = false;
        public bool PreventScreenCapture { get; set; } = false;
        public bool IsProxyRunning { get; set; } // Persist proxy state
        public bool CheckUpdateOnStartup { get; set; } = true;
        public string? LastSeenVersion { get; set; }
        public List<ProxyItem> Proxies { get; set; } = new List<ProxyItem>();
        public AppConfig Config { get; set; } = new AppConfig();
        public List<AppProfile> Profiles { get; set; } = new List<AppProfile>();
        public string? ActiveProfileId { get; set; }
    }

    // Конфигурация правил маршрутизации
    public class AppConfig
    {

        public RuleMode CurrentMode { get; set; } = RuleMode.BlackList;
        public Guid? BlackListSelectedProxyId { get; set; }
        public string? DefaultProxyProfileId { get; set; }
        public string? TunProxyId { get; set; }

        public bool EnableDnsProtection { get; set; } = false;
        public DnsManagementMode DnsManager { get; set; } = DnsManagementMode.ProxyControl;

        public static DnsManagementMode NormalizeDnsManager(DnsManagementMode manager) =>
            manager == DnsManagementMode.ActiveEngine
                ? DnsManagementMode.ActiveEngine
                : DnsManagementMode.ProxyControl;
        public bool IsWebRtcBlockingEnabled { get; set; } = true;
        public bool IsTunMode { get; set; } = false;
        public bool IsSystemProxyEnabled { get; set; } = true;
        public int LocalProxyPort { get; set; } = 8000;
        public bool UseImmediateRuleReapplyV350 { get; set; } = false;
        public bool KeepWfpOnExit { get; set; } = false;
        public bool AskWfpOnExit { get; set; } = true;
        public bool AllowLocalTraffic { get; set; } = false;
        public bool AllowDirectRulesInProxyOnlyMode { get; set; } = false;
        public bool HostsProtectionInitialized { get; set; } = false;
        // Null indicates a settings file created before explicit routing modes.
        public ProxyRoutingMode? RoutingMode { get; set; }
        public bool UseAdvancedLogFilters { get; set; } = false;
        public bool HideDuplicates { get; set; } = true;
        public List<string> HiddenFeedProcesses { get; set; } = new List<string>();

        // Выбранный тип провайдера
        public DnsProviderType DnsProvider { get; set; } = DnsProviderType.Google;

        // DNS server host: IP address or domain name.
        public string DnsHost { get; set; } = "8.8.8.8";
        public string DnsFallbackHost { get; set; } = "1.1.1.1";
        public bool PreferPrimaryDns { get; set; } = false;
        public bool DisableIpv6Dns { get; set; } = true;
        public bool EnableDoh { get; set; } = false;
        public DohProviderType DohProvider { get; set; } = DohProviderType.Cloudflare;
        public bool AutoDetectDohEndpoint { get; set; } = true;
        public string DohEndpoint { get; set; } = "https://cloudflare-dns.com/dns-query";
        public bool EnableDohFallback { get; set; } = false;
        public bool AutoDetectDohFallbackEndpoint { get; set; } = true;
        public string DohFallbackEndpoint { get; set; } = "https://cloudflare-dns.com/dns-query";

        // Proxy connectivity check & speed test target endpoints
        public string ProxyCheckUrl { get; set; } = "https://www.google.com/generate_204";
        public string ProxySpeedTestUrl { get; set; } = "https://speed.cloudflare.com/__down?bytes=10000000";

        public List<TrafficRule> BlackListRules { get; set; } = new List<TrafficRule>();
        public List<TrafficRule> WhiteListRules { get; set; } = new List<TrafficRule>();
        public List<SavedFirewallRule> FirewallRules { get; set; } = new List<SavedFirewallRule>();

        public List<RulePreset> Presets { get; set; } = new List<RulePreset>();

        public static AppConfig Normalize(AppConfig? config)
        {
            AppConfig normalized = config ?? new AppConfig();
            normalized.BlackListRules ??= new List<TrafficRule>();
            normalized.WhiteListRules ??= new List<TrafficRule>();
            normalized.FirewallRules ??= new List<SavedFirewallRule>();
            normalized.Presets ??= new List<RulePreset>();
            normalized.HiddenFeedProcesses ??= new List<string>();
            normalized.DnsManager = NormalizeDnsManager(normalized.DnsManager);
            return normalized;
        }
    }

    public class SavedFirewallRule
    {
        public string RuleId { get; set; } = string.Empty;
        public string ScopeKind { get; set; } = "App";
        public string? ScopeId { get; set; }
        public string MatchKind { get; set; } = "ExactDomain";
        public string DestinationPattern { get; set; } = "*";
        public string Action { get; set; } = "Direct";
        public string Direction { get; set; } = "Both";
        public string? ProxyId { get; set; }
        public bool LanOnly { get; set; }
        public bool IsEnabled { get; set; } = true;
        public string? Notes { get; set; }
        public string? ExpectedFileHashSha256 { get; set; }
        public bool InheritToChildren { get; set; }
        public ProxyControl.Contracts.RuleExpirationMode ExpirationMode { get; set; } = ProxyControl.Contracts.RuleExpirationMode.Permanent;
        public DateTimeOffset? ExpiresAtUtc { get; set; }
    }

    public class RulePreset
    {
        public string Name { get; set; } = "New Preset";
        public List<TrafficRule> Rules { get; set; } = new List<TrafficRule>();
        public RuleMode Mode { get; set; } = RuleMode.BlackList;
    }

    public class AppProfile
    {
        public string Id { get; set; } = Guid.NewGuid().ToString();
        public string Name { get; set; } = "New Profile";
        public RuleMode CurrentMode { get; set; } = RuleMode.BlackList;
        public Guid? BlackListSelectedProxyId { get; set; }
        public string? DefaultProxyProfileId { get; set; }
        public string? TunProxyId { get; set; }
        public ProxyRoutingMode? RoutingMode { get; set; }
        public List<ProxyItem> Proxies { get; set; } = new List<ProxyItem>();
        public List<TrafficRule> BlackListRules { get; set; } = new List<TrafficRule>();
        public List<TrafficRule> WhiteListRules { get; set; } = new List<TrafficRule>();
        public List<RulePreset> Presets { get; set; } = new List<RulePreset>();
    }
}
