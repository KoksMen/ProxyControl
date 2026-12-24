namespace ProxyControl.Domain;

public enum ProfileProtocol
{
    Socks5 = 0,
    Http = 1,
    Https = 2,
    VMess = 3,
    VLess = 4,
    Trojan = 5,
    Shadowsocks = 6
}

public enum RouteAction
{
    Block = 0,
    Direct = 1,
    Proxy = 2
}

public enum TransportMode
{
    ProxyOnly = 0,
    TunOnly = 1,
    Mixed = 2
}

public enum NetworkZone
{
    Any = 0,
    Loopback = 1,
    Lan = 2,
    Internet = 3
}

public enum FirewallProtectionMode
{
    Normal = 0,
    BlockAll = 1,
    AllowOutgoing = 2,
    Disabled = 3,
    Minimal = 4
}

public enum PolicyListMode
{
    BlackList = 0,
    WhiteList = 1
}

public enum FirewallSystemException
{
    Dhcp = 0,
    Dns = 1,
    Icmp = 2,
    Ncsi = 3
}

public enum PolicyGenerationStatus
{
    Draft = 0,
    Validated = 1,
    PendingRestart = 2,
    Active = 3,
    RolledBack = 4,
    Failed = 5,
    Degraded = 6
}

public enum ProxyHealthPolicy
{
    AutoProtect = 0,
    ForceUse = 1
}

public enum CoreEngineKind
{
    Xray = 0,
    SingBox = 1
}

public enum StreamTransportKind
{
    Raw = 0,
    Ws = 1,
    Grpc = 2,
    HttpUpgrade = 3,
    XHttp = 4,
    Kcp = 5,
    Quic = 6,
    XDrive = 7
}

public enum StreamSecurityKind
{
    None = 0,
    Tls = 1,
    Reality = 2
}

public enum DestinationMatchKind
{
    Any = 0,
    ExactDomain = 1,
    WildcardDomain = 2,
    ExactIp = 3,
    Cidr = 4
}

public enum RuleScopeKind
{
    Global = 0,
    Group = 1,
    App = 2
}

public enum PriorityLevel
{
    ConflictBlock = 1,
    AppExactDestination = 2,
    AppWildcardOrCidr = 3,
    GlobalBlockDestination = 4,
    AppDefault = 5,
    GroupDestination = 6,
    GroupDefault = 7,
    GlobalDirectOrProxyDestination = 8,
    GlobalDefault = 9,
    DefaultDeny = 10
}

public enum PolicyRuleOrigin
{
    Unspecified = 0,
    Firewall = 1,
    Proxy = 2
}

public enum DnsManagementMode
{
    System = 0,
    ProxyControl = 1,
    ActiveEngine = 2
}
