namespace ProxyControl.Contracts;

public enum FirewallMode
{
    Normal = 0,
    BlockAll = 1,
    AllowOutgoing = 2,
    Disabled = 3,
    Minimal = 4
}

public enum HostsProtectionPolicy
{
    NotifyOnly = 0,
    RestoreBaseline = 1
}

public enum SystemExceptionKind
{
    Dhcp = 0,
    Dns = 1,
    Icmp = 2,
    Ncsi = 3
}

public enum FirewallRuleAction
{
    Block = 0,
    Allow = 1
}

public enum TrafficDirection
{
    Both = 0,
    Outbound = 1,
    Inbound = 2
}

public enum FirewallRuleScopeKind
{
    Global = 0,
    Group = 1,
    App = 2
}

public enum FirewallNetworkZone
{
    Any = 0,
    Loopback = 1,
    Lan = 2,
    Internet = 3
}

public enum WfpLayerKind
{
    AleAuthConnectV4 = 0,
    AleAuthConnectV6 = 1,
    AleAuthRecvAcceptV4 = 2,
    AleAuthRecvAcceptV6 = 3,
    BlockOverlayV4 = 4,
    BlockOverlayV6 = 5,
    BlockOverlayInboundV4 = 6,
    BlockOverlayInboundV6 = 7,
    AleResourceAssignmentV4 = 8,
    AleResourceAssignmentV6 = 9,
    OutboundIcmpErrorV4 = 10,
    OutboundIcmpErrorV6 = 11,
    InboundIcmpErrorV4 = 12,
    InboundIcmpErrorV6 = 13,
    InboundTransportDiscardV4 = 14,
    InboundTransportDiscardV6 = 15
}

public enum WfpIpProtocol
{
    IcmpV4 = 1,
    Tcp = 6,
    Udp = 17,
    IcmpV6 = 58
}

public enum RuleExpirationMode
{
    Permanent = 0,
    UntilAppRestart = 1,
    UntilSystemReboot = 2,
    For5Minutes = 5,
    For30Minutes = 30,
    For1Hour = 60,
    For4Hours = 240,
    For9Hours = 540,
    For24Hours = 1440
}
