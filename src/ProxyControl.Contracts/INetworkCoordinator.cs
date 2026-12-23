using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace ProxyControl.Contracts;

public enum RuleApplicationMode
{
    PendingRestart = 0,
    ImmediateV350 = 1
}

public sealed class PolicyApplyResponseDto
{
    public bool Success { get; set; }
    public IpcErrorCode ErrorCode { get; set; } = IpcErrorCode.None;
    public string? ErrorMessage { get; set; }
    public PolicyStateEnvelopeDto State { get; set; } = new PolicyStateEnvelopeDto();
}

public sealed class CoordinatorActionResultDto
{
    public bool Success { get; set; }
    public string? ErrorMessage { get; set; }
    public PolicyStateEnvelopeDto State { get; set; } = new PolicyStateEnvelopeDto();
}

public sealed class CoordinatorSimulationResultDto
{
    public string Action { get; set; } = "Block";
    public string? ProfileId { get; set; }
    public string EffectiveTransport { get; set; } = "ProxyOnly";
    public int WinningLevel { get; set; } = 10;
    public string? WinningRuleId { get; set; }
    public string ReasonCode { get; set; } = "DefaultDeny";
    public string Explanation { get; set; } = string.Empty;
    public long ActiveGeneration { get; set; }
    public bool AppliedFromBlockOverlay { get; set; }
    public bool HasPendingRestart { get; set; }
    public bool IsLanOnly { get; set; }

    // Two-checkpoint (КПП 1 -> КПП 2) breakdown for Simulator
    public string FirewallAction { get; set; } = string.Empty;
    public string? FirewallWinningRuleId { get; set; }
    public string FirewallReasonCode { get; set; } = string.Empty;
    public string FirewallExplanation { get; set; } = string.Empty;
    public bool FirewallIsLanOnly { get; set; }

    public bool ProxyEvaluated { get; set; }
    public string ProxyAction { get; set; } = "Skipped";
    public string? ProxyProfileId { get; set; }
    public string? ProxyWinningRuleId { get; set; }
    public string ProxyReasonCode { get; set; } = string.Empty;
    public string ProxyExplanation { get; set; } = string.Empty;
}

/// <summary>
/// Clean contract seam between UI / local network stack and the policy/network coordinator (ADR 0005).
/// Compatible with IPC contracts so the coordinator can run in-process (v1, 2 processes)
/// or out-of-process in ProxyControl.Network.Service (3 processes) without rewriting UI or domain code.
/// </summary>
public interface INetworkCoordinator : IDisposable
{
    event Action? PolicyChanged;

    int LocalProxyPort { get; set; }
    int LocalDnsPort { get; }
    RuleApplicationMode RuleApplicationMode { get; set; }
    bool HasActivePolicy { get; }
    FirewallMode ActiveProtectionMode { get; }
    int? GetActiveCoreSocksPort();
    string? GetActiveCoreAuthPassword();

    Task<PolicyStateEnvelopeDto> InitializeAsync(CancellationToken cancellationToken = default);
    Task<PolicyStateEnvelopeDto> GetPolicyStateAsync(CancellationToken cancellationToken = default);
    Task<PolicyStateEnvelopeDto> SaveDraftAsync(PolicySaveRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default);
    Task<PolicyApplyResponseDto> ApplyAndRestartAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default);
    Task<PolicyApplyResponseDto> ApplyFirewallOnlyAsync(PolicyApplyRestartRequestDto? request = null, string? correlationId = null, CancellationToken cancellationToken = default);

    CoordinatorSimulationResultDto EvaluateConnection(PolicySimulateRequestDto request);
    string EvaluateDomainAction(string domain);

    Task<CoordinatorActionResultDto> ImportShareUriAsync(ImportUriRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default);
    Task<CoordinatorActionResultDto> ImportSubscriptionAsync(ImportSubscriptionRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default);
    Task<CoordinatorActionResultDto> AddAndFetchSubscriptionUrlAsync(AddSubscriptionUrlRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default);
    Task<CoordinatorActionResultDto> RefreshAllSubscriptionsAsync(string? correlationId = null, CancellationToken cancellationToken = default);

    Task<PolicyStateEnvelopeDto> StopProtectionAsync(ProtectionStopRequestDto request, string? correlationId = null, CancellationToken cancellationToken = default);
    Task<NetworkServiceStatusDto> GetStatusAsync(string? correlationId = null, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<BlockedConnectionEventDto>> GetBlockedEventsAsync(CancellationToken cancellationToken = default);
    Task RecordBlockedEventAsync(BlockedConnectionEventDto blockedEvent, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<CoreConnectionLogDto>> GetRecentCoreConnectionLogsAsync(
        long afterSequence = 0,
        DateTimeOffset? sinceUtc = null,
        CancellationToken cancellationToken = default);
    Task<HostsStatusDto?> GetHostsStatusAsync(CancellationToken cancellationToken = default);
    Task<HostsStatusDto?> ApproveHostsBaselineAsync(CancellationToken cancellationToken = default);
    Task<HostsStatusDto?> SetHostsPolicyAsync(SetHostsPolicyRequestDto request, CancellationToken cancellationToken = default);
    Task<HostsStatusDto?> RestoreHostsBaselineAsync(CancellationToken cancellationToken = default);
    Task<HostsStatusDto?> TemporaryUnlockHostsAsync(CancellationToken cancellationToken = default);
    Task<HostsStatusDto?> RelockHostsAsync(CancellationToken cancellationToken = default);
}
