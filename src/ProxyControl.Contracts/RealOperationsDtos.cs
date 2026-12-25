using System;
using System.Collections.Generic;

namespace ProxyControl.Contracts;

public sealed class FirewallRuleEntryDto
{
    public string RuleId { get; set; } = string.Empty;
    public FirewallRuleAction Action { get; set; } = FirewallRuleAction.Block;
    public TrafficDirection Direction { get; set; } = TrafficDirection.Both;
    public FirewallRuleScopeKind ScopeKind { get; set; } = FirewallRuleScopeKind.Global;
    public string? AppPathOrId { get; set; }
    public string DestinationPattern { get; set; } = "*";
    public FirewallNetworkZone NetworkZone { get; set; } = FirewallNetworkZone.Any;
    public bool IsCoreBootstrapRule { get; set; }
    public bool IsLoopbackProxyRule { get; set; }
    public bool IsCoreLoopbackRule { get; set; }
    public bool IsProxyOnlyBypassBlock { get; set; }
    public bool IsBlockOverlay { get; set; }
    public string Reason { get; set; } = string.Empty;
    public string? ExpectedFileHashSha256 { get; set; }
    public bool InheritToChildren { get; set; }
    public RuleExpirationMode ExpirationMode { get; set; } = RuleExpirationMode.Permanent;
    public DateTimeOffset? ExpiresAtUtc { get; set; }
}

public sealed class FirewallPlanDto
{
    public long Generation { get; set; }
    public string PolicyId { get; set; } = string.Empty;
    public FirewallMode ProtectionMode { get; set; } = FirewallMode.Normal;
    public bool AllowLocalTraffic { get; set; }
    public bool SimulateFailureForTest { get; set; }
    public List<SystemExceptionKind> EnabledSystemExceptions { get; set; } = new List<SystemExceptionKind>();
    public string? SvchostExePath { get; set; }
    public string? PingExePath { get; set; }
    public List<string> DnsAllowedAppPaths { get; set; } = new List<string>();
    public List<string> AllowedDohEndpoints { get; set; } = new List<string>();
    public List<FirewallRuleEntryDto> Rules { get; set; } = new List<FirewallRuleEntryDto>();
    public List<FirewallRuleEntryDto> BlockOverlayRules { get; set; } = new List<FirewallRuleEntryDto>();
}

public sealed class FirewallApplyResultDto
{
    public bool Applied { get; set; }
    public long ActiveGeneration { get; set; }
    public int AppliedRuleCount { get; set; }
    public int ActiveBlockOverlayCount { get; set; }
    public int CompiledFilterCount { get; set; }
    public int RejectedCoreRuleCount { get; set; }
    public FirewallMode ActiveProtectionMode { get; set; } = FirewallMode.Normal;
    public List<string> Diagnostics { get; set; } = new List<string>();
    public bool DryRunMode { get; set; } = true;
    public string? ErrorMessage { get; set; }
}

public sealed class BlockedConnectionEventDto
{
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;
    public string AppId { get; set; } = string.Empty;
    public string Destination { get; set; } = string.Empty;
    public int Port { get; set; }
    public string Protocol { get; set; } = "TCP";
    public string Transport { get; set; } = "ProxyOnly";
    public string Direction { get; set; } = "Outbound";
    public string ReasonCode { get; set; } = "DefaultDeny";
    public string Explanation { get; set; } = string.Empty;
}

public sealed class HostsChangeRecordDto
{
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;
    public string Action { get; set; } = string.Empty; // Detected, Restored, BaselineApproved, ConflictDetected
    public string Details { get; set; } = string.Empty;
}

public sealed class HostsStatusDto
{
    public string HostsFilePath { get; set; } = string.Empty;
    public bool HasApprovedBaseline { get; set; }
    public string BaselineSha256 { get; set; } = string.Empty;
    public string CurrentSha256 { get; set; } = string.Empty;
    public bool MatchesBaseline { get; set; }
    public HostsProtectionPolicy Policy { get; set; } = HostsProtectionPolicy.NotifyOnly;
    public bool MonitoringActive { get; set; }
    public bool IsLocked { get; set; }
    public bool IsTemporarilyUnlocked { get; set; }
    public bool ExternalConflictDetected { get; set; }
    public List<HostsChangeRecordDto> History { get; set; } = new List<HostsChangeRecordDto>();
}

public sealed class SetHostsPolicyRequestDto
{
    public HostsProtectionPolicy Policy { get; set; } = HostsProtectionPolicy.NotifyOnly;
}

public sealed class PolicyStateEnvelopeDto
{
    public string ActivePolicyJson { get; set; } = string.Empty;
    public string DraftPolicyJson { get; set; } = string.Empty;
    public long ActiveGeneration { get; set; }
    public string GenerationStatus { get; set; } = "Active";
    public bool IsInitialSetupRequired { get; set; }
    public bool HasPendingRestart { get; set; }
    public List<string> PendingRestartReasons { get; set; } = new List<string>();
    public int ActiveBlockOverlayCount { get; set; }
    public int ConflictCount { get; set; }
    public RuleApplicationMode RuleApplicationMode { get; set; } = RuleApplicationMode.PendingRestart;
    public int LocalProxyPort { get; set; } = 8000;
    public bool AutoRestoredOnStartup { get; set; }
    public string? LastError { get; set; }
    public IReadOnlyList<WfpRuleDiagnostic>? FirewallDiagnostics { get; set; }
}

public sealed class PolicySaveRequestDto
{
    public string PolicyJson { get; set; } = string.Empty;
}

public sealed class PolicyApplyRestartRequestDto
{
    public bool SimulateFirewallFailure { get; set; }
}

public sealed class PolicySimulateRequestDto
{
    public string AppId { get; set; } = string.Empty;
    public string Destination { get; set; } = string.Empty;
    public string Zone { get; set; } = "Internet";
    public bool ViaLocalProxyEndpoint { get; set; }
    public string Direction { get; set; } = "Outbound";
}

public sealed class ImportUriRequestDto
{
    public string Uri { get; set; } = string.Empty;
}

public sealed class ImportSubscriptionRequestDto
{
    public string SubscriptionId { get; set; } = string.Empty;
    public string RawPayload { get; set; } = string.Empty;
}

public sealed class AddSubscriptionUrlRequestDto
{
    public string Name { get; set; } = string.Empty;
    public string Url { get; set; } = string.Empty;
}

public sealed class MigrationRequestDto
{
    public string PrimarySettingsPath { get; set; } = string.Empty;
    public string BackupDirectory { get; set; } = string.Empty;
    public Dictionary<string, string>? ApprovedConflictWinners { get; set; }
}

public sealed class ProtectionStopRequestDto
{
    public bool KeepWfpPolicy { get; set; }
    public bool FullCleanup { get; set; }
}

public sealed class TrafficConnectionRecordDto
{
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;
    public string AppId { get; set; } = string.Empty;
    public string Destination { get; set; } = string.Empty;
    public int Port { get; set; }
    public string Action { get; set; } = string.Empty;
    public string? ProfileId { get; set; }
    public long BytesDown { get; set; }
    public long BytesUp { get; set; }
}

public sealed class TrafficStatsSnapshotDto
{
    public long TotalBytesDown { get; set; }
    public long TotalBytesUp { get; set; }
    public long TotalConnections { get; set; }
    public List<TrafficConnectionRecordDto> RecentConnections { get; set; } = new List<TrafficConnectionRecordDto>();
}

public sealed class ProfileLatencyRequestDto
{
    public string? ProfileId { get; set; } // null/empty => test all profiles
    public int TimeoutMs { get; set; } = 3000;
}

public sealed class ProfileLatencyItemDto
{
    public string ProfileId { get; set; } = string.Empty;
    public bool Reachable { get; set; }
    public long LatencyMs { get; set; } = -1;
    public string? Error { get; set; }
}

public sealed class ProfileLatencyResultDto
{
    public List<ProfileLatencyItemDto> Results { get; set; } = new List<ProfileLatencyItemDto>();
}

public sealed class SystemProxyRequestDto
{
    public bool Enable { get; set; }
}

public sealed class SystemProxyStatusDto
{
    public bool Enabled { get; set; }
    public string? Endpoint { get; set; }
}

public sealed class CoreConnectionLogDto
{
    public long Sequence { get; set; }
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;
    public string CoreName { get; set; } = string.Empty;
    public string Protocol { get; set; } = "TCP";
    public string DestinationHost { get; set; } = string.Empty;
    public int DestinationPort { get; set; }
    public string Action { get; set; } = string.Empty;
    public string RawLine { get; set; } = string.Empty;
}

public sealed class CoreConnectionLogsRequestDto
{
    public long AfterSequence { get; set; }
    public DateTimeOffset? SinceUtc { get; set; }
}
