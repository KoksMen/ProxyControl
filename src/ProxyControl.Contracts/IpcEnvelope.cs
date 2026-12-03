using System;

namespace ProxyControl.Contracts;

public sealed class IpcRequest
{
    public string ProtocolVersion { get; set; } = IpcConstants.ProtocolVersion;
    public string CorrelationId { get; set; } = Guid.NewGuid().ToString("N");
    public string Command { get; set; } = string.Empty;
    public string CallerName { get; set; } = string.Empty;
    public string CallerVersion { get; set; } = string.Empty;
    public string? PayloadJson { get; set; }
}

public sealed class IpcResponse
{
    public string ProtocolVersion { get; set; } = IpcConstants.ProtocolVersion;
    public string CorrelationId { get; set; } = string.Empty;
    public bool Success { get; set; }
    public IpcErrorCode ErrorCode { get; set; } = IpcErrorCode.None;
    public string? ErrorMessage { get; set; }
    public string? PayloadJson { get; set; }

    public static IpcResponse Ok(string correlationId, string? payloadJson = null) =>
        new IpcResponse
        {
            ProtocolVersion = IpcConstants.ProtocolVersion,
            CorrelationId = correlationId,
            Success = true,
            ErrorCode = IpcErrorCode.None,
            PayloadJson = payloadJson
        };

    public static IpcResponse Fail(string correlationId, IpcErrorCode errorCode, string message) =>
        new IpcResponse
        {
            ProtocolVersion = IpcConstants.ProtocolVersion,
            CorrelationId = correlationId,
            Success = false,
            ErrorCode = errorCode,
            ErrorMessage = message
        };
}

public sealed class ComponentHealthDto
{
    public string ComponentName { get; set; } = string.Empty;
    public string ComponentVersion { get; set; } = string.Empty;
    public string RuntimeFramework { get; set; } = string.Empty;
    public string ProtocolVersion { get; set; } = IpcConstants.ProtocolVersion;
    public bool IsHealthy { get; set; }
    public bool WfpModified { get; set; }
    public bool TunActive { get; set; }
    public long ActiveRoutingGeneration { get; set; }
    public bool HasPendingRestart { get; set; }
    public int ActiveBlockOverlayCount { get; set; }
    public int LocalProxyPort { get; set; }
    public int LocalDnsPort { get; set; }
    public bool CoreRunning { get; set; }
    public bool SystemProxyEnabled { get; set; }
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;
    public string CorrelationId { get; set; } = string.Empty;
}

public sealed class NetworkServiceStatusDto
{
    public ComponentHealthDto NetworkService { get; set; } = new ComponentHealthDto();
    public ComponentHealthDto? FirewallService { get; set; }
    public bool FirewallReachable { get; set; }
    public string? FirewallError { get; set; }
    public string CorrelationId { get; set; } = string.Empty;
}

public sealed class FirewallPingPayload
{
    public string RequestSource { get; set; } = string.Empty;
    public DateTimeOffset SentAtUtc { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class FirewallPingResultDto
{
    public string FirewallComponent { get; set; } = string.Empty;
    public string FirewallVersion { get; set; } = string.Empty;
    public string FirewallRuntime { get; set; } = string.Empty;
    public string EchoCorrelationId { get; set; } = string.Empty;
    public bool WfpUntouched { get; set; } = true;
    public DateTimeOffset RespondedAtUtc { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class DiagnosticsSnapshotDto
{
    public string CorrelationId { get; set; } = string.Empty;
    public string SanitizedReport { get; set; } = string.Empty;
    public int EntryCount { get; set; }
}
