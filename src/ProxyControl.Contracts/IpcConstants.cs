using System;

namespace ProxyControl.Contracts;

public static class IpcConstants
{
    public const string ProtocolVersion = "1.0";
    public const int ProtocolMajorVersion = 1;
    public const string NetworkServicePipeName = "ProxyControlNext.Network.v1";
    public const string FirewallServicePipeName = "ProxyControlNext.Firewall.v1";
    public const int MaxMessageBytes = 1024 * 1024; // 1 MiB
    public static readonly TimeSpan DefaultConnectTimeout = TimeSpan.FromSeconds(5);
    public static readonly TimeSpan DefaultRequestTimeout = TimeSpan.FromSeconds(10);
}

public enum IpcErrorCode
{
    None = 0,
    VersionMismatch = 1,
    MessageTooLarge = 2,
    InvalidFrame = 3,
    UnknownCommand = 4,
    Unauthorized = 5,
    Timeout = 6,
    DependencyUnavailable = 7,
    InternalError = 8,
    ValidationFailed = 9,
    ApplyFailedRolledBack = 10,
    ApplyAndRollbackFailedDegraded = 11
}

public static class IpcCommands
{
    // System & Health
    public const string GetHealth = "system.health";
    public const string GetStatus = "system.status";
    public const string CoordinateFirewallPing = "firewall.ping";
    public const string GetDiagnostics = "system.diagnostics";

    // Policy & Coordinator (UI <-> Network.Service)
    public const string PolicyGetState = "policy.get";
    public const string PolicySaveDraft = "policy.save";
    public const string PolicyApplyRestart = "policy.applyRestart";
    public const string PolicySimulate = "policy.simulate";
    public const string ProfileImportUri = "profile.importUri";
    public const string SubscriptionImport = "subscription.import";
    public const string SubscriptionAddUrl = "subscription.addUrl";
    public const string SubscriptionRefreshAll = "subscription.refreshAll";
    public const string MigrationDryRun = "migration.dryRun";
    public const string MigrationCommit = "migration.commit";
    public const string ProtectionStop = "protection.stop";
    public const string TrafficGetStats = "traffic.getStats";
    public const string ProfileTestLatency = "profile.testLatency";
    public const string SystemProxySet = "system.proxySet";
    public const string NetworkGetCoreConnectionLogs = "network.getCoreConnectionLogs";

    // Firewall & Hosts (Network.Service <-> Firewall.Service)
    public const string FirewallApplyPlan = "firewall.applyPlan";
    public const string FirewallApplyBlockOverlay = "firewall.applyBlockOverlay";
    public const string FirewallGetBlockedEvents = "firewall.getBlockedEvents";
    public const string FirewallRecordBlockedEvent = "firewall.recordBlockedEvent";
    public const string FirewallCleanup = "firewall.cleanup";
    public const string HostsGetStatus = "firewall.hosts.getStatus";
    public const string HostsApproveBaseline = "firewall.hosts.approveBaseline";
    public const string HostsSetPolicy = "firewall.hosts.setPolicy";
    public const string HostsRestoreBaseline = "firewall.hosts.restore";
    public const string HostsTemporaryUnlock = "firewall.hosts.temporaryUnlock";
    public const string HostsRelock = "firewall.hosts.relock";
}
