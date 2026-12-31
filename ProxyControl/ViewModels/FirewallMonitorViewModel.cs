using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Input;
using System.Windows.Media;
using ProxyControl.Contracts;
using ProxyControl.Helpers;

namespace ProxyControl.ViewModels;

public enum MonitorTransport
{
    Proxy,
    Tun,
    Wfp
}

public enum MonitorDecision
{
    AllowedProxy,
    AllowedDirect,
    BlockedDefaultDeny,
    BlockedRule,
    BlockedWfp,
    NetworkError
}

public enum OneClickRuleActionKind
{
    AllowDomainProxy,
    AllowDomainDirect,
    AllowWildcardDomainProxy,
    AllowWildcardDomainDirect,
    AllowAppProxy,
    AllowAppDirect,
    AllowLanOnly,
    BlockForeverOverlay
}

public sealed class FirewallMonitorEvent : System.ComponentModel.INotifyPropertyChanged
{
    public event System.ComponentModel.PropertyChangedEventHandler? PropertyChanged;
    private ImageSource? _siteIcon;

    public string Id { get; init; } = Guid.NewGuid().ToString("N");
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;
    public string TimeText => TimestampUtc.ToLocalTime().ToString("HH:mm:ss");
    public string ProcessName { get; init; } = string.Empty;
    public string ProcessPath { get; set; } = string.Empty;
    public ImageSource? AppIcon { get; set; }
    public string Destination { get; init; } = string.Empty;
    public int Port { get; init; }
    public string? ResolvedDomain { get; set; }
    public bool IsExactForwardDomain { get; set; }
    public string PreferredRuleDestination
    {
        get
        {
            if (IsExactForwardDomain && !string.IsNullOrWhiteSpace(ResolvedDomain))
            {
                return ResolvedDomain!;
            }
            if (ProxyControl.Services.DnsDomainCorrelationService.TryGetCachedDomain(Destination, out string cached, out bool isExact)
                && isExact
                && !string.IsNullOrWhiteSpace(cached))
            {
                return cached;
            }
            return Destination;
        }
    }
    public string DestinationDisplay => ProxyControl.Services.DnsDomainCorrelationService.FormatEndpointWithDomain(
        Destination,
        Port,
        ResolvedDomain);
    public MonitorTransport Transport { get; init; }
    public TrafficDirection Direction { get; init; } = TrafficDirection.Outbound;
    public string DirectionDisplay => Direction.ToString();
    public string TransportDisplay => Transport switch
    {
        MonitorTransport.Proxy => "Proxy",
        MonitorTransport.Tun => "TUN",
        MonitorTransport.Wfp => "WFP",
        _ => Transport.ToString()
    };
    public MonitorDecision Decision { get; init; }
    public string DecisionDisplay => Decision switch
    {
        MonitorDecision.AllowedProxy => FirewallMonitorViewModel.GetLocalizedString("Loc_Val_Allowed_Proxy", "Allowed Proxy"),
        MonitorDecision.AllowedDirect => FirewallMonitorViewModel.GetLocalizedString("Loc_Val_Allowed_Direct", "Allowed Direct"),
        MonitorDecision.BlockedDefaultDeny => FirewallMonitorViewModel.GetLocalizedString("Loc_Val_Blocked_DefaultDeny", "Blocked DefaultDeny"),
        MonitorDecision.BlockedRule => FirewallMonitorViewModel.GetLocalizedString("Loc_Val_Blocked_Rule", "Blocked Rule"),
        MonitorDecision.BlockedWfp when string.Equals(RuleIdOrReason, ProxyControl.Contracts.WfpFilterAttributionTracker.ExternalOrUnknownReason, StringComparison.OrdinalIgnoreCase) => FirewallMonitorViewModel.GetLocalizedString("Fw_DecisionExternalWfp", nameof(MonitorDecision.BlockedWfp)),
        MonitorDecision.BlockedWfp => FirewallMonitorViewModel.GetLocalizedString("Loc_Val_Blocked_WFP", "Blocked WFP"),
        MonitorDecision.NetworkError => FirewallMonitorViewModel.GetLocalizedString("Fw_DecisionNetworkError", "Network Error"),
        _ => Decision.ToString()
    };
    public string RuleIdOrReason { get; set; } = string.Empty;
    public bool IsActiveConnection { get; set; }
    public int RepeatCount { get; set; } = 1;
    public string RepeatCountDisplay => RepeatCount > 1 ? $"×{RepeatCount}" : string.Empty;
    public bool HasMultipleOccurrences => RepeatCount > 1;
    public bool IsBlocked => Decision is MonitorDecision.BlockedDefaultDeny
        or MonitorDecision.BlockedRule
        or MonitorDecision.BlockedWfp;
    public bool IsNetworkError => Decision == MonitorDecision.NetworkError;
    public bool HasInfoButton => IsBlocked || IsNetworkError;
    public ImageSource? SiteIcon
    {
        get => _siteIcon;
        set
        {
            if (ReferenceEquals(_siteIcon, value)) return;
            _siteIcon = value;
            PropertyChanged?.Invoke(this, new System.ComponentModel.PropertyChangedEventArgs(nameof(SiteIcon)));
            PropertyChanged?.Invoke(this, new System.ComponentModel.PropertyChangedEventArgs(nameof(HasSiteIcon)));
            PropertyChanged?.Invoke(this, new System.ComponentModel.PropertyChangedEventArgs(nameof(IsFallbackDomainGlyphVisible)));
            PropertyChanged?.Invoke(this, new System.ComponentModel.PropertyChangedEventArgs(nameof(IsFallbackIpGlyphVisible)));
        }
    }
    public bool HasSiteIcon => _siteIcon != null;
    public bool IsIpOnlyDestination => string.IsNullOrWhiteSpace(ResolvedDomain) && System.Net.IPAddress.TryParse(Destination?.Trim(), out _);
    public bool IsFallbackDomainGlyphVisible => _siteIcon == null && !IsIpOnlyDestination;
    public bool IsFallbackIpGlyphVisible => _siteIcon == null && IsIpOnlyDestination;

    internal FirewallMonitorEvent CloneForAggregation() => new()
    {
        Id = Id,
        TimestampUtc = TimestampUtc,
        ProcessName = ProcessName,
        ProcessPath = ProcessPath,
        AppIcon = AppIcon,
        SiteIcon = _siteIcon,
        Destination = Destination,
        Port = Port,
        ResolvedDomain = ResolvedDomain,
        IsExactForwardDomain = IsExactForwardDomain,
        Transport = Transport,
        Direction = Direction,
        Decision = Decision,
        RuleIdOrReason = RuleIdOrReason,
        IsActiveConnection = IsActiveConnection,
        RepeatCount = Math.Max(1, RepeatCount)
    };
}

public sealed class FirewallMonitorRuleRequest
{
    public OneClickRuleActionKind ActionKind { get; init; }
    public string ProcessName { get; init; } = string.Empty;
    public string ProcessPath { get; init; } = string.Empty;
    public string DomainPattern { get; init; } = string.Empty;
    public int Port { get; init; }
    public TrafficDirection Direction { get; init; } = TrafficDirection.Both;
}

public sealed record SkippedFirewallRuleDetail(
    string RuleId,
    string Code,
    string RuleDisplayName,
    string Target,
    string RawReason,
    string HumanExplanation);

public sealed class ActiveRuleItem : System.ComponentModel.INotifyPropertyChanged
{
    public event System.ComponentModel.PropertyChangedEventHandler? PropertyChanged;
    private bool _appIconResolved;
    private int _appIconLoading;
    private System.Windows.Media.ImageSource? _appIcon;

    public string RuleId { get; init; } = string.Empty;
    public string Scope { get; init; } = string.Empty;
    public string ScopeDisplay => string.IsNullOrWhiteSpace(Scope) || Scope == "*"
        ? "*"
        : (System.IO.Path.IsPathRooted(Scope.Trim())
            ? (System.IO.Path.GetFileName(Scope.Trim()) is { Length: > 0 } fileName ? fileName : Scope.Trim())
            : Scope.Trim());
    public System.Windows.Media.ImageSource? AppIcon
    {
        get
        {
            if (!_appIconResolved)
            {
                string trimmed = Scope?.Trim() ?? string.Empty;
                if (string.IsNullOrEmpty(trimmed) || trimmed == "*")
                {
                    _appIconResolved = true;
                }
                else if (ProxyControl.Helpers.IconHelper.TryGetCachedIcon(trimmed, out var cached))
                {
                    _appIcon = cached;
                    _appIconResolved = true;
                }
                else if (Interlocked.CompareExchange(ref _appIconLoading, 1, 0) == 0)
                {
                    _ = Task.Run(() =>
                    {
                        try
                        {
                            var loaded = ProxyControl.Helpers.IconHelper.GetIconByProcessName(trimmed);
                            _appIcon = loaded;
                            _appIconResolved = true;
                            if (loaded != null)
                            {
                                var dispatcher = System.Windows.Application.Current?.Dispatcher;
                                if (dispatcher != null)
                                {
                                    dispatcher.BeginInvoke(System.Windows.Threading.DispatcherPriority.Background, new Action(() =>
                                    {
                                        PropertyChanged?.Invoke(this, new System.ComponentModel.PropertyChangedEventArgs(nameof(AppIcon)));
                                        PropertyChanged?.Invoke(this, new System.ComponentModel.PropertyChangedEventArgs(nameof(HasAppIcon)));
                                    }));
                                }
                            }
                        }
                        catch
                        {
                            _appIconResolved = true;
                        }
                    });
                }
            }

            return _appIcon;
        }
        init
        {
            _appIcon = value;
            _appIconResolved = true;
        }
    }
    public bool HasAppIcon => AppIcon != null;
    public string Pattern { get; init; } = string.Empty;
    public string Action { get; init; } = string.Empty;
    public string Direction { get; init; } = "Both";
    public string? Notes { get; init; }
    public bool LanOnly { get; init; }
    public bool IsEnabled { get; init; }
    public bool InheritToChildren { get; init; }
    public string InheritChildrenBadgeText => FirewallMonitorViewModel.GetLocalizedString("Fw_InheritChildrenBadge", "↳ Дочерние");
    public string InheritChildrenTooltipText => FirewallMonitorViewModel.GetLocalizedString("Fw_InheritChildrenTooltip", "Правило автоматически распространяется на дочерние процессы");
    public RuleExpirationMode ExpirationMode { get; init; } = RuleExpirationMode.Permanent;
    public DateTimeOffset? ExpiresAtUtc { get; init; }
    public ProxyControl.Domain.PolicyRuleOrigin Origin { get; init; } = ProxyControl.Domain.PolicyRuleOrigin.Unspecified;
    public string? ExpectedFileHashSha256 { get; init; }
    public string? ActualFileHashSha256 { get; init; }
    public FirewallRuleHashStatus HashStatus { get; init; } = FirewallRuleHashStatus.NotApplicable;
    public bool HasHashBadge => HashStatus is FirewallRuleHashStatus.Valid or FirewallRuleHashStatus.Mismatch or FirewallRuleHashStatus.MissingFile or FirewallRuleHashStatus.PendingCapture;
    public bool CanAcceptNewHash => HashStatus is FirewallRuleHashStatus.Mismatch or FirewallRuleHashStatus.PendingCapture;
    public bool IsHashInvalid => HashStatus is FirewallRuleHashStatus.Mismatch or FirewallRuleHashStatus.MissingFile or FirewallRuleHashStatus.PendingCapture;
    public string HashStatusText => HashStatus switch
    {
        FirewallRuleHashStatus.Mismatch => FirewallMonitorViewModel.GetLocalizedString("Fw_HashStatus_Mismatch", "Программа обновилась — подтвердите разрешение"),
        FirewallRuleHashStatus.MissingFile => FirewallMonitorViewModel.GetLocalizedString("Fw_HashStatus_MissingFile", "Файл не найден"),
        FirewallRuleHashStatus.Valid => FirewallMonitorViewModel.GetLocalizedString("Fw_HashStatus_Valid", "SHA-256 OK"),
        FirewallRuleHashStatus.PendingCapture => FirewallMonitorViewModel.GetLocalizedString("Fw_HashStatus_PendingCapture", "Ожидает подтверждения"),
        _ => string.Empty
    };
    public string HashTooltipText => HashStatus switch
    {
        FirewallRuleHashStatus.Mismatch => $"Программа обновилась или файл изменился на диске — подтвердите разрешение.\nОжидаемый SHA-256: {ExpectedFileHashSha256 ?? "-"}\nФактический SHA-256: {ActualFileHashSha256 ?? "-"}",
        FirewallRuleHashStatus.MissingFile => $"Файл не найден или недоступен: {Scope}\nОжидаемый SHA-256: {ExpectedFileHashSha256 ?? "(не задан)"}",
        FirewallRuleHashStatus.Valid when !string.IsNullOrWhiteSpace(ExpectedFileHashSha256) => $"SHA-256: {ExpectedFileHashSha256}",
        _ => string.Empty
    };
    public string AcceptNewHashButtonText => FirewallMonitorViewModel.GetLocalizedString("Fw_AcceptNewHashButton", "Подтвердить");
    public bool IsSkippedInWfp { get; init; }
    public string WfpSkipReason { get; init; } = string.Empty;
    public string WfpSkipBadgeText => FirewallMonitorViewModel.GetLocalizedString("Fw_WfpSkipBadge", "Не применено в WFP");
    public bool IsProxyOnlyLocalBadgeVisible { get; init; }
    public string ProxyOnlyLocalBadgeText => FirewallMonitorViewModel.GetLocalizedString("Fw_ProxyOnlyLocalBadge", "Только через локальный прокси");
    public string ProxyOnlyLocalTooltipText => FirewallMonitorViewModel.GetLocalizedString("Fw_ProxyOnlyLocalTooltip", "В режиме Normal + ProxyOnly правило разрешает приложению выход только через локальный прокси (без прямого обхода WFP)");
    public bool IsProblematicRule { get; init; }
    public string ProblematicReasonText { get; init; } = string.Empty;
    public string ProblematicBadgeText => IsProblematicRule
        ? FirewallMonitorViewModel.GetLocalizedString("Fw_ProblematicRuleBadge", "Проблемное (нет прокси)")
        : string.Empty;
    public bool HasRuleWarning => HashStatus is FirewallRuleHashStatus.Mismatch or FirewallRuleHashStatus.MissingFile
        || IsSkippedInWfp
        || IsProblematicRule;
    public string RuleWarningText
    {
        get
        {
            var warnings = new List<string>(3);
            if (HashStatus == FirewallRuleHashStatus.Mismatch)
            {
                warnings.Add(FirewallMonitorViewModel.GetLocalizedString(
                    "Fw_RuleWarn_HashMismatch",
                    "Программа обновилась — подтвердите разрешение"));
            }
            else if (HashStatus == FirewallRuleHashStatus.MissingFile)
            {
                warnings.Add(FirewallMonitorViewModel.GetLocalizedString(
                    "Fw_RuleWarn_MissingFile",
                    "Файл программы не найден на диске"));
            }
            if (IsSkippedInWfp)
            {
                warnings.Add(!string.IsNullOrWhiteSpace(WfpSkipReason) ? WfpSkipReason : WfpSkipBadgeText);
            }
            if (IsProblematicRule)
            {
                warnings.Add(!string.IsNullOrWhiteSpace(ProblematicReasonText) ? ProblematicReasonText : ProblematicBadgeText);
            }
            return string.Join("\n", warnings);
        }
    }
    public bool IsProxySynced => Origin == ProxyControl.Domain.PolicyRuleOrigin.Proxy
        || RuleId.StartsWith("ui-", StringComparison.OrdinalIgnoreCase)
        || RuleId.StartsWith("proxy-", StringComparison.OrdinalIgnoreCase);
    public string SourceBadge => IsProxySynced ? "Proxy" : "Firewall";
    public string ActionDisplay => (LanOnly || string.Equals(Notes, "LanOnly", StringComparison.OrdinalIgnoreCase))
        ? "LanOnly"
        : (!IsProxySynced && string.Equals(Action, "Direct", StringComparison.OrdinalIgnoreCase) ? "Allow" : Action);

    public ActiveRuleItem WithWfpSkip(bool isSkipped, string reason) => new()
    {
        RuleId = RuleId,
        Scope = Scope,
        Pattern = Pattern,
        Action = Action,
        Direction = Direction,
        Notes = Notes,
        LanOnly = LanOnly,
        IsEnabled = IsEnabled,
        InheritToChildren = InheritToChildren,
        ExpirationMode = ExpirationMode,
        ExpiresAtUtc = ExpiresAtUtc,
        Origin = Origin,
        ExpectedFileHashSha256 = ExpectedFileHashSha256,
        ActualFileHashSha256 = ActualFileHashSha256,
        HashStatus = HashStatus,
        IsSkippedInWfp = isSkipped,
        WfpSkipReason = reason,
        IsProxyOnlyLocalBadgeVisible = IsProxyOnlyLocalBadgeVisible,
        IsProblematicRule = IsProblematicRule,
        ProblematicReasonText = ProblematicReasonText
    };

    public string ToModalFirewallAction()
    {
        if (string.Equals(Action, "Block", StringComparison.OrdinalIgnoreCase))
            return "Block";

        if (LanOnly || string.Equals(Notes, "LanOnly", StringComparison.OrdinalIgnoreCase))
            return "LanOnly";

        return "Allow";
    }
}

public sealed class MonitorPresetProxyProfileOption
{
    public string ProfileId { get; init; } = string.Empty;
    public string DisplayName { get; init; } = string.Empty;
}

public sealed class MonitorPresetRuleRequest
{
    public string ProcessPattern { get; init; } = "*";
    public string DestinationPattern { get; init; } = "*";
    public bool CreateFirewallRule { get; init; }
    public string FirewallAction { get; init; } = "Allow";
    public TrafficDirection FirewallDirection { get; init; } = TrafficDirection.Both;
    public bool InheritToChildren { get; init; }
    public RuleExpirationMode ExpirationMode { get; init; } = RuleExpirationMode.Permanent;
    public DateTimeOffset? ExpiresAtUtc { get; init; }
    public bool CreateProxyRule { get; init; }
    public string ProxyAction { get; init; } = "Proxy";
    public string? ProxyProfileId { get; init; }
    public TrafficDirection ProxyDirection { get; init; } = TrafficDirection.Both;
}

public sealed record MonitorPresetProxyRuleSpec(
    string ProcessPattern,
    string DestinationPattern,
    ProxyControl.Domain.RouteAction Action,
    string? ProfileId,
    TrafficDirection Direction,
    ProxyControl.Domain.PolicyListMode ListMode,
    string? RuleId = null);

public sealed record ProxyToFirewallImportPlan(
    IReadOnlyList<ProxyControl.Domain.PolicyRule> RulesToAdd,
    int SkippedDuplicatesCount,
    int SkippedBlockedOrUnsupportedCount);

public sealed record ProxyToFirewallImportResult(
    int AddedCount,
    int SkippedDuplicatesCount,
    int SkippedBlockedOrUnsupportedCount);

public interface IFirewallMonitorRuleApplier
{
    Task ApplyRuleAsync(FirewallMonitorRuleRequest request, CancellationToken cancellationToken = default);
    Task ApplyPresetAsync(MonitorPresetRuleRequest request, CancellationToken cancellationToken = default)
        => Task.CompletedTask;
    Task<IReadOnlyList<MonitorPresetProxyProfileOption>> GetAvailableProxyProfilesAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyList<MonitorPresetProxyProfileOption>>(Array.Empty<MonitorPresetProxyProfileOption>());
    Task<string?> GetDefaultProxyProfileIdAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<string?>(null);
    Task<IReadOnlyList<ActiveRuleItem>> GetActiveRulesAsync(CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyList<ActiveRuleItem>>(Array.Empty<ActiveRuleItem>());
    Task DeleteRuleAsync(string ruleId, CancellationToken cancellationToken = default)
        => Task.CompletedTask;
    Task AcceptNewHashAsync(string ruleId, CancellationToken cancellationToken = default)
        => Task.CompletedTask;
    Task UpdateRuleDirectionAsync(string ruleId, string direction, CancellationToken cancellationToken = default)
        => Task.CompletedTask;
    Task UpdateRuleActionAsync(string ruleId, string action, CancellationToken cancellationToken = default)
        => Task.CompletedTask;
    Task UpdateRuleEnabledAsync(string ruleId, bool isEnabled, CancellationToken cancellationToken = default)
        => Task.CompletedTask;
    Task DeleteAllFirewallRulesAsync(CancellationToken cancellationToken = default)
        => Task.CompletedTask;
    Task<ProxyToFirewallImportPlan> PreviewProxyToFirewallImportAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(new ProxyToFirewallImportPlan(Array.Empty<ProxyControl.Domain.PolicyRule>(), 0, 0));
    Task<ProxyToFirewallImportResult> ImportProxyToFirewallAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(new ProxyToFirewallImportResult(0, 0, 0));
}

public sealed class CoordinatorFirewallMonitorRuleApplier : IFirewallMonitorRuleApplier
{
    private readonly ProxyControl.Contracts.INetworkCoordinator _coordinator;
    private readonly Action<ProxyControl.Domain.PolicyDocument>? _onPolicySaved;
    private readonly Action<ProxyControl.Domain.PolicyDocument, ProxyControl.Domain.PolicyRule>? _onRuleDeleted;
    private readonly Func<MonitorPresetProxyRuleSpec, string?>? _createUiTrafficRuleCallback;
    private readonly Action<ProxyControl.Contracts.PolicyStateEnvelopeDto>? _onDraftSavedState;

    public CoordinatorFirewallMonitorRuleApplier(
        ProxyControl.Contracts.INetworkCoordinator coordinator,
        Action<ProxyControl.Domain.PolicyDocument>? onPolicySaved = null,
        Action<ProxyControl.Domain.PolicyDocument, ProxyControl.Domain.PolicyRule>? onRuleDeleted = null,
        Func<MonitorPresetProxyRuleSpec, string?>? createUiTrafficRuleCallback = null,
        Action<ProxyControl.Contracts.PolicyStateEnvelopeDto>? onDraftSavedState = null)
    {
        _coordinator = coordinator ?? throw new ArgumentNullException(nameof(coordinator));
        _onPolicySaved = onPolicySaved;
        _onRuleDeleted = onRuleDeleted;
        _createUiTrafficRuleCallback = createUiTrafficRuleCallback;
        _onDraftSavedState = onDraftSavedState;
    }

    private static readonly System.Text.Json.JsonSerializerOptions CoordinatorJsonOpts = CreateJsonOpts();

    private static System.Text.Json.JsonSerializerOptions CreateJsonOpts()
    {
        var opts = new System.Text.Json.JsonSerializerOptions { PropertyNameCaseInsensitive = true };
        opts.Converters.Add(new System.Text.Json.Serialization.JsonStringEnumConverter());
        return opts;
    }

    private async Task<ProxyControl.Domain.PolicyDocument> LoadPolicyDocAsync(CancellationToken cancellationToken)
    {
        var state = await _coordinator.GetPolicyStateAsync(cancellationToken).ConfigureAwait(false);
        var rawJson = !string.IsNullOrWhiteSpace(state.DraftPolicyJson)
            ? state.DraftPolicyJson
            : state.ActivePolicyJson;

        if (string.IsNullOrWhiteSpace(rawJson))
            return ProxyControl.Domain.PolicyDocument.CreateEmpty();

        var rawDoc = System.Text.Json.JsonSerializer.Deserialize<ProxyControl.Domain.PolicyDocument>(rawJson, CoordinatorJsonOpts)
            ?? ProxyControl.Domain.PolicyDocument.CreateEmpty();
        return ProxyControl.Domain.PolicyDocumentSchemaMigrator.Normalize(rawDoc);
    }

    private async Task<ProxyControl.Contracts.PolicyStateEnvelopeDto> ApplyPostSaveAsync(
        ProxyControl.Domain.PolicyDocument doc,
        ProxyControl.Contracts.PolicyStateEnvelopeDto saveState,
        bool shouldApplyFirewallOnlyInPendingMode,
        CancellationToken cancellationToken)
    {
        if (doc.RuleApplicationMode == ProxyControl.Contracts.RuleApplicationMode.ImmediateV350)
        {
            if (!string.IsNullOrWhiteSpace(saveState.LastError))
            {
                throw new InvalidOperationException(ProxyControl.Diagnostics.SecretSanitizer.Sanitize(saveState.LastError));
            }
            return saveState;
        }

        if (shouldApplyFirewallOnlyInPendingMode)
        {
            var applyResp = await _coordinator.ApplyFirewallOnlyAsync(
                new ProxyControl.Contracts.PolicyApplyRestartRequestDto(),
                cancellationToken: cancellationToken).ConfigureAwait(false);
            if (!applyResp.Success)
            {
                throw new InvalidOperationException(ProxyControl.Diagnostics.SecretSanitizer.Sanitize(
                    applyResp.ErrorMessage ?? applyResp.ErrorCode.ToString()));
            }

            if (applyResp.State != null)
            {
                return applyResp.State;
            }
        }

        return saveState;
    }

    public async Task ApplyRuleAsync(FirewallMonitorRuleRequest request, CancellationToken cancellationToken = default)
    {
        if (request == null) return;
        var doc = await LoadPolicyDocAsync(cancellationToken).ConfigureAwait(false);
        string? defaultProfile = ResolveFallbackProxyProfileId(doc);

        bool isAppWide = request.ActionKind is OneClickRuleActionKind.AllowAppProxy
            or OneClickRuleActionKind.AllowAppDirect
            or OneClickRuleActionKind.AllowLanOnly;
        string destPattern = isAppWide ? "*" : (request.DomainPattern ?? "*").Trim();
        if (string.IsNullOrWhiteSpace(destPattern)) destPattern = "*";

        string processPattern = string.IsNullOrWhiteSpace(request.ProcessName)
            || string.Equals(request.ProcessName, "System", StringComparison.OrdinalIgnoreCase)
            ? "*"
            : (FirewallMonitorViewModel.ResolveProcessPath(request.ProcessName, request.ProcessPath) ?? request.ProcessName);

        bool isBlock = request.ActionKind == OneClickRuleActionKind.BlockForeverOverlay;
        bool isLanOnly = request.ActionKind == OneClickRuleActionKind.AllowLanOnly;
        bool isProxy = request.ActionKind is OneClickRuleActionKind.AllowDomainProxy
            or OneClickRuleActionKind.AllowWildcardDomainProxy
            or OneClickRuleActionKind.AllowAppProxy;

        TrafficDirection effectiveDirection = isBlock ? TrafficDirection.Both : request.Direction;

        await ApplyPresetAsync(new MonitorPresetRuleRequest
        {
            ProcessPattern = processPattern,
            DestinationPattern = destPattern,
            CreateFirewallRule = true,
            FirewallAction = isBlock ? "Block" : (isLanOnly ? "LanOnly" : "Allow"),
            FirewallDirection = effectiveDirection,
            CreateProxyRule = !isBlock && !isLanOnly && effectiveDirection != TrafficDirection.Inbound,
            ProxyAction = isProxy ? "Proxy" : "Direct",
            ProxyProfileId = isProxy ? defaultProfile : null,
            ProxyDirection = effectiveDirection
        }, cancellationToken).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<MonitorPresetProxyProfileOption>> GetAvailableProxyProfilesAsync(CancellationToken cancellationToken = default)
    {
        var doc = await LoadPolicyDocAsync(cancellationToken).ConfigureAwait(false);
        return (doc.Profiles ?? Array.Empty<ProxyControl.Domain.ProxyProfile>())
            .Where(p => p.IsEnabled && (string.IsNullOrEmpty(p.SubscriptionId) || p.IsPinned))
            .Select(p => new MonitorPresetProxyProfileOption
            {
                ProfileId = p.ProfileId,
                DisplayName = string.IsNullOrWhiteSpace(p.Host)
                    ? p.Name
                    : $"{p.Name} ({p.Host}:{p.Port})"
            })
            .ToList();
    }

    public async Task<string?> GetDefaultProxyProfileIdAsync(CancellationToken cancellationToken = default)
    {
        var doc = await LoadPolicyDocAsync(cancellationToken).ConfigureAwait(false);
        return ResolveFallbackProxyProfileId(doc)
            ?? (doc.Profiles ?? Array.Empty<ProxyControl.Domain.ProxyProfile>())
                .FirstOrDefault(p => p.IsEnabled && (string.IsNullOrEmpty(p.SubscriptionId) || p.IsPinned))
                ?.ProfileId;
    }

    private async Task SaveDraftAndApplyWithRollbackAsync(
        ProxyControl.Domain.PolicyDocument previousDoc,
        ProxyControl.Domain.PolicyDocument updatedDoc,
        bool applyFirewallOnlyInPendingMode,
        Action? onCommitted = null,
        CancellationToken cancellationToken = default)
    {
        var json = System.Text.Json.JsonSerializer.Serialize(updatedDoc, CoordinatorJsonOpts);
        var saveState = await _coordinator.SaveDraftAsync(
            new ProxyControl.Contracts.PolicySaveRequestDto { PolicyJson = json },
            cancellationToken: cancellationToken).ConfigureAwait(false);

        ProxyControl.Contracts.PolicyStateEnvelopeDto effectiveState;
        try
        {
            effectiveState = await ApplyPostSaveAsync(
                previousDoc,
                saveState,
                shouldApplyFirewallOnlyInPendingMode: applyFirewallOnlyInPendingMode,
                cancellationToken: cancellationToken).ConfigureAwait(false);
        }
        catch when (previousDoc.RuleApplicationMode != ProxyControl.Contracts.RuleApplicationMode.ImmediateV350)
        {
            try
            {
                string rollbackJson = System.Text.Json.JsonSerializer.Serialize(previousDoc, CoordinatorJsonOpts);
                await _coordinator.SaveDraftAsync(
                    new ProxyControl.Contracts.PolicySaveRequestDto { PolicyJson = rollbackJson },
                    cancellationToken: CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception rollbackEx)
            {
                ProxyControl.Services.AppLoggerService.Instance.Warning(
                    "FirewallMonitor",
                    ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"Draft rollback failed after apply error: {rollbackEx.Message}"));
            }
            throw;
        }

        onCommitted?.Invoke();
        _onPolicySaved?.Invoke(updatedDoc);
        _onDraftSavedState?.Invoke(effectiveState);
    }

    public async Task ApplyPresetAsync(MonitorPresetRuleRequest request, CancellationToken cancellationToken = default)
    {
        if (request == null || (!request.CreateFirewallRule && !request.CreateProxyRule))
        {
            return;
        }

        var doc = await LoadPolicyDocAsync(cancellationToken).ConfigureAwait(false);
        var updatedFirewallRules = (doc.FirewallRules ?? Array.Empty<ProxyControl.Domain.PolicyRule>()).ToList();
        var updatedProxyRules = (doc.ProxyRules ?? Array.Empty<ProxyControl.Domain.PolicyRule>()).ToList();
        var pendingUiProxySpecs = new List<MonitorPresetProxyRuleSpec>();
        string modePrefix = doc.ListMode == ProxyControl.Domain.PolicyListMode.WhiteList ? "WhiteList" : "BlackList";

        var appTokens = SplitTokens(request.ProcessPattern, "*");
        var hostTokens = SplitTokens(request.DestinationPattern, "*");

        foreach (string appToken in appTokens)
        {
            string cleanProcess = appToken.Trim();
            bool isGlobal = string.IsNullOrEmpty(cleanProcess)
                || cleanProcess == "*"
                || string.Equals(cleanProcess, "System", StringComparison.OrdinalIgnoreCase)
                || string.Equals(cleanProcess, "Unknown", StringComparison.OrdinalIgnoreCase);

            string? resolvedScopeId = isGlobal
                ? null
                : (FirewallMonitorViewModel.ResolveProcessPath(cleanProcess, null) ?? cleanProcess);
            var scopeKind = isGlobal
                ? ProxyControl.Domain.RuleScopeKind.Global
                : ProxyControl.Domain.RuleScopeKind.App;

            foreach (string hostToken in hostTokens)
            {
                string destPattern = NormalizeRuleDestinationPattern(hostToken);
                var matchKind = ResolveDestinationMatchKind(destPattern);

                if (request.CreateFirewallRule)
                {
                    bool fwBlock = string.Equals(request.FirewallAction, "Block", StringComparison.OrdinalIgnoreCase);
                    bool fwLanOnly = !fwBlock && string.Equals(request.FirewallAction, "LanOnly", StringComparison.OrdinalIgnoreCase);
                    var fwAction = fwBlock ? ProxyControl.Domain.RouteAction.Block : ProxyControl.Domain.RouteAction.Direct;
                    var fwOverlap = ProxyControl.Services.RuleDuplicateDetector.FindPolicyRuleOverlap(
                        updatedFirewallRules,
                        isGlobal ? "*" : resolvedScopeId!,
                        destPattern,
                        fwAction,
                        fwLanOnly,
                        null,
                        request.FirewallDirection);
                    if (fwOverlap.HasOverlap)
                    {
                        string scopeLabel = isGlobal ? "*" : System.IO.Path.GetFileName(resolvedScopeId!);
                        string actionText = fwOverlap.IsSameAction
                            ? request.FirewallAction
                            : fwOverlap.ExistingActionDisplay;
                        string errKey = fwOverlap.IsSameAction
                            ? "Modal_DuplicateRuleErrorFormat"
                            : "Modal_ConflictingRuleErrorFormat";
                        string errFallback = fwOverlap.IsSameAction
                            ? "Duplicate: rule in {0} for {1} -> {2} ({3}) already exists."
                            : "Conflict in {0}: {1} -> {2} already has action {3}. Edit or remove the existing rule instead.";
                        throw new InvalidOperationException(string.Format(
                            System.Globalization.CultureInfo.CurrentUICulture,
                            FirewallMonitorViewModel.GetLocalizedStringPublic(errKey, errFallback),
                            "FireWall",
                            scopeLabel,
                            destPattern,
                            FirewallMonitorViewModel.GetLocalizedStringPublic("Loc_Val_" + actionText, actionText)));
                    }

                    string? expectedFwHash = !isGlobal && !string.IsNullOrWhiteSpace(resolvedScopeId)
                        ? ExecutableHashHelper.ComputeSha256Safe(resolvedScopeId)
                        : null;

                    updatedFirewallRules.Add(new ProxyControl.Domain.PolicyRule(
                        RuleId: $"fw-{Guid.NewGuid():N}",
                        ScopeKind: scopeKind,
                        ScopeId: resolvedScopeId,
                        MatchKind: matchKind,
                        DestinationPattern: destPattern,
                        Decision: new ProxyControl.Domain.RouteDecision(fwAction, null, fwLanOnly),
                        IsEnabled: true,
                        Notes: null,
                        Direction: request.FirewallDirection,
                        Origin: ProxyControl.Domain.PolicyRuleOrigin.Firewall,
                        ExpectedFileHashSha256: expectedFwHash,
                        InheritToChildren: request.InheritToChildren,
                        ExpiresAtUtc: request.ExpiresAtUtc,
                        ExpirationMode: request.ExpirationMode));
                }

                if (request.CreateProxyRule)
                {
                    var proxyAction = request.ProxyAction?.Trim().ToLowerInvariant() switch
                    {
                        "block" => ProxyControl.Domain.RouteAction.Block,
                        "direct" => ProxyControl.Domain.RouteAction.Direct,
                        _ => ProxyControl.Domain.RouteAction.Proxy
                    };
                    string? targetProfileId = proxyAction == ProxyControl.Domain.RouteAction.Proxy
                        ? (!string.IsNullOrWhiteSpace(request.ProxyProfileId) ? request.ProxyProfileId : ResolveFallbackProxyProfileId(doc))
                        : null;

                    var proxyOverlap = ProxyControl.Services.RuleDuplicateDetector.FindPolicyRuleOverlap(
                        updatedProxyRules,
                        isGlobal ? "*" : resolvedScopeId!,
                        destPattern,
                        proxyAction,
                        false,
                        targetProfileId,
                        request.ProxyDirection);
                    if (proxyOverlap.HasOverlap)
                    {
                        string scopeLabel = isGlobal ? "*" : System.IO.Path.GetFileName(resolvedScopeId!);
                        string actionText = proxyOverlap.IsSameAction
                            ? proxyAction.ToString()
                            : proxyOverlap.ExistingActionDisplay;
                        string errKey = proxyOverlap.IsSameAction
                            ? "Modal_DuplicateRuleErrorFormat"
                            : "Modal_ConflictingRuleErrorFormat";
                        string errFallback = proxyOverlap.IsSameAction
                            ? "Duplicate: rule in {0} for {1} -> {2} ({3}) already exists."
                            : "Conflict in {0}: {1} -> {2} already has action {3}. Edit or remove the existing rule instead.";
                        throw new InvalidOperationException(string.Format(
                            System.Globalization.CultureInfo.CurrentUICulture,
                            FirewallMonitorViewModel.GetLocalizedStringPublic(errKey, errFallback),
                            "Proxy",
                            scopeLabel,
                            destPattern,
                            FirewallMonitorViewModel.GetLocalizedStringPublic("Loc_Val_" + actionText, actionText)));
                    }

                    string? trafficRuleId = _createUiTrafficRuleCallback != null ? Guid.NewGuid().ToString("N") : null;
                    string proxyRuleId = trafficRuleId != null
                        ? $"ui-{modePrefix}-{trafficRuleId}"
                        : $"proxy-monitor-{Guid.NewGuid():N}";

                    if (_createUiTrafficRuleCallback != null)
                    {
                        pendingUiProxySpecs.Add(new MonitorPresetProxyRuleSpec(
                            ProcessPattern: isGlobal ? "*" : resolvedScopeId!,
                            DestinationPattern: destPattern,
                            Action: proxyAction,
                            ProfileId: targetProfileId,
                            Direction: request.ProxyDirection,
                            ListMode: doc.ListMode,
                            RuleId: trafficRuleId));
                    }

                    updatedProxyRules.Add(new ProxyControl.Domain.PolicyRule(
                        RuleId: proxyRuleId,
                        ScopeKind: scopeKind,
                        ScopeId: resolvedScopeId,
                        MatchKind: matchKind,
                        DestinationPattern: destPattern,
                        Decision: new ProxyControl.Domain.RouteDecision(proxyAction, targetProfileId, false),
                        IsEnabled: true,
                        Notes: null,
                        Direction: request.ProxyDirection,
                        Origin: ProxyControl.Domain.PolicyRuleOrigin.Proxy,
                        ExpiresAtUtc: request.ExpiresAtUtc,
                        ExpirationMode: request.ExpirationMode));
                }
            }
        }

        var updatedDoc = doc with
        {
            Rules = Array.Empty<ProxyControl.Domain.PolicyRule>(),
            FirewallRules = updatedFirewallRules,
            ProxyRules = updatedProxyRules
        };
        await SaveDraftAndApplyWithRollbackAsync(
            doc,
            updatedDoc,
            applyFirewallOnlyInPendingMode: request.CreateFirewallRule,
            onCommitted: () =>
            {
                foreach (var uiSpec in pendingUiProxySpecs)
                {
                    _createUiTrafficRuleCallback?.Invoke(uiSpec);
                }
            },
            cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    private static List<string> SplitTokens(string? raw, string fallback) =>
        ProxyControl.Services.UiPolicySynchronizer.SplitRuleTokens(raw, fallback);

    private static ProxyControl.Domain.DestinationMatchKind ResolveDestinationMatchKind(string destPattern)
    {
        if (destPattern == "*")
        {
            return ProxyControl.Domain.DestinationMatchKind.Any;
        }

        if (destPattern.StartsWith("*.", StringComparison.Ordinal))
        {
            return ProxyControl.Domain.DestinationMatchKind.WildcardDomain;
        }

        if (ProxyControl.Contracts.WfpFilterPlanCompiler.TryParseEndpointOrCidr(destPattern, out _, out var parsedPrefix, out _))
        {
            return parsedPrefix.HasValue
                ? ProxyControl.Domain.DestinationMatchKind.Cidr
                : ProxyControl.Domain.DestinationMatchKind.ExactIp;
        }

        return ProxyControl.Domain.DestinationMatchKind.ExactDomain;
    }

    private static string? ResolveFallbackProxyProfileId(ProxyControl.Domain.PolicyDocument doc)
    {
        static bool IsUsable(ProxyControl.Domain.ProxyProfile p) =>
            p.IsEnabled && (string.IsNullOrEmpty(p.SubscriptionId) || p.IsPinned);

        string? requested = !string.IsNullOrWhiteSpace(doc.DefaultProxyProfileId)
            ? doc.DefaultProxyProfileId
            : (doc.GlobalDefaultRoute?.Action == ProxyControl.Domain.RouteAction.Proxy
                ? doc.GlobalDefaultRoute.ProfileId
                : null);

        if (string.IsNullOrWhiteSpace(requested))
        {
            return null;
        }

        var matched = doc.Profiles.FirstOrDefault(p =>
            string.Equals(p.ProfileId, requested, StringComparison.OrdinalIgnoreCase) && IsUsable(p));
        return matched?.ProfileId ?? requested;
    }

    public async Task<IReadOnlyList<ActiveRuleItem>> GetActiveRulesAsync(CancellationToken cancellationToken = default)
    {
        var doc = await LoadPolicyDocAsync(cancellationToken).ConfigureAwait(false);
        return await Task.Run(() => BuildActiveRuleItems(doc), cancellationToken).ConfigureAwait(false);
    }

    public static IReadOnlyList<ActiveRuleItem> BuildActiveRuleItems(
        ProxyControl.Domain.PolicyDocument doc,
        Func<string?, string?, (FirewallRuleHashStatus Status, string? ActualHash)>? hashVerifier = null)
    {
        ArgumentNullException.ThrowIfNull(doc);
        ProxyControl.Domain.PolicyDocument normalized = ProxyControl.Domain.PolicyDocumentSchemaMigrator.Normalize(doc);
        bool isBlackListWithoutValidProxy = IsBlackListWithoutValidDefaultProxy(normalized);
        string problematicReason = FirewallMonitorViewModel.GetLocalizedStringPublic(
            "Fw_ProblematicRule_BlackListNoProxy",
            "Проблемное: в BlackList не выбран прокси");

        return (normalized.FirewallRules ?? Array.Empty<ProxyControl.Domain.PolicyRule>())
            .Select(r =>
            {
                (FirewallRuleHashStatus hashStatus, string? actualHash) = EvaluateRuleHashStatus(r, hashVerifier);
                bool isProblematic = isBlackListWithoutValidProxy
                    && r.IsEnabled
                    && r.Decision.Action != ProxyControl.Domain.RouteAction.Block
                    && !r.Decision.LanOnly
                    && !HasExplicitCoveringProxyRule(normalized, r);

                bool isEssential = r.RuleId.StartsWith("auto-essential-", StringComparison.OrdinalIgnoreCase)
                    || (r.ScopeKind == ProxyControl.Domain.RuleScopeKind.App
                        && !string.IsNullOrWhiteSpace(r.ScopeId)
                        && string.Equals(System.IO.Path.GetFileName(r.ScopeId.Trim()), "ProxyControl.exe", StringComparison.OrdinalIgnoreCase));
                bool isProxyOnlyLocal = normalized.ProtectionMode == ProxyControl.Domain.FirewallProtectionMode.Normal
                    && normalized.GlobalTransportMode == ProxyControl.Domain.TransportMode.ProxyOnly
                    && r.IsEnabled
                    && r.ScopeKind == ProxyControl.Domain.RuleScopeKind.App
                    && !isEssential
                    && r.Decision.Action != ProxyControl.Domain.RouteAction.Block
                    && !r.Decision.LanOnly
                    && r.Direction != TrafficDirection.Inbound
                    && (string.IsNullOrWhiteSpace(r.DestinationPattern) || r.DestinationPattern.Trim() == "*");

                string ruleScope = r.ScopeKind == ProxyControl.Domain.RuleScopeKind.App ? (r.ScopeId ?? "App") : "Global";
                System.Windows.Media.ImageSource? preloadedIcon = null;
                if (!string.IsNullOrWhiteSpace(ruleScope)
                    && ruleScope != "*"
                    && !string.Equals(ruleScope, "Global", StringComparison.OrdinalIgnoreCase))
                {
                    preloadedIcon = ProxyControl.Helpers.IconHelper.GetIconByProcessName(ruleScope.Trim());
                }

                return new ActiveRuleItem
                {
                    RuleId = r.RuleId,
                    Scope = ruleScope,
                    AppIcon = preloadedIcon,
                    Pattern = r.DestinationPattern,
                    Action = r.Decision.Action.ToString(),
                    Direction = r.Direction.ToString(),
                    Notes = r.Notes,
                    LanOnly = r.Decision.LanOnly,
                    IsEnabled = r.IsEnabled,
                    InheritToChildren = r.InheritToChildren,
                    ExpirationMode = r.ExpirationMode,
                    ExpiresAtUtc = r.ExpiresAtUtc,
                    Origin = ProxyControl.Domain.PolicyRuleOrigin.Firewall,
                    ExpectedFileHashSha256 = r.ExpectedFileHashSha256,
                    ActualFileHashSha256 = actualHash,
                    HashStatus = hashStatus,
                    IsProxyOnlyLocalBadgeVisible = isProxyOnlyLocal,
                    IsProblematicRule = isProblematic,
                    ProblematicReasonText = isProblematic ? problematicReason : string.Empty
                };
            })
            .ToList();
    }

    private static (FirewallRuleHashStatus Status, string? ActualHash) EvaluateRuleHashStatus(
        ProxyControl.Domain.PolicyRule rule,
        Func<string?, string?, (FirewallRuleHashStatus Status, string? ActualHash)>? hashVerifier)
    {
        if (rule.ScopeKind != ProxyControl.Domain.RuleScopeKind.App
            || rule.Decision.Action == ProxyControl.Domain.RouteAction.Block
            || string.IsNullOrWhiteSpace(rule.ScopeId))
        {
            return (FirewallRuleHashStatus.NotApplicable, null);
        }

        string scopePath = rule.ScopeId.Trim();
        if (hashVerifier != null)
        {
            return hashVerifier(scopePath, rule.ExpectedFileHashSha256);
        }

        if (!string.IsNullOrWhiteSpace(rule.ExpectedFileHashSha256))
        {
            FirewallRuleHashStatus status = ExecutableHashHelper.VerifyFileHash(scopePath, rule.ExpectedFileHashSha256, out string? actualHash);
            return (status, actualHash);
        }

        if (!ProxyControl.Domain.AppPathMatcher.IsRootedPath(scopePath))
        {
            return (FirewallRuleHashStatus.NotApplicable, null);
        }

        string? computed = ExecutableHashHelper.ComputeSha256Safe(scopePath);
        return string.IsNullOrWhiteSpace(computed)
            ? (FirewallRuleHashStatus.MissingFile, null)
            : (FirewallRuleHashStatus.PendingCapture, computed);
    }

    private static bool IsUsableEnabledProfile(ProxyControl.Domain.ProxyProfile p) =>
        p.IsEnabled && (string.IsNullOrEmpty(p.SubscriptionId) || p.IsPinned);

    private static bool IsBlackListWithoutValidDefaultProxy(ProxyControl.Domain.PolicyDocument doc)
    {
        if (doc.ListMode != ProxyControl.Domain.PolicyListMode.BlackList)
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(doc.DefaultProxyProfileId))
        {
            return true;
        }

        return !(doc.Profiles ?? Array.Empty<ProxyControl.Domain.ProxyProfile>())
            .Any(p => string.Equals(p.ProfileId, doc.DefaultProxyProfileId, StringComparison.OrdinalIgnoreCase)
                && IsUsableEnabledProfile(p));
    }

    private static bool HasExplicitCoveringProxyRule(ProxyControl.Domain.PolicyDocument doc, ProxyControl.Domain.PolicyRule fwRule)
    {
        IReadOnlyList<ProxyControl.Domain.PolicyRule> proxyRules = doc.ProxyRules ?? Array.Empty<ProxyControl.Domain.PolicyRule>();
        if (proxyRules.Count == 0)
        {
            return false;
        }

        var enabledProfiles = (doc.Profiles ?? Array.Empty<ProxyControl.Domain.ProxyProfile>())
            .Where(IsUsableEnabledProfile)
            .Select(p => p.ProfileId)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        foreach (ProxyControl.Domain.PolicyRule pr in proxyRules)
        {
            if (!pr.IsEnabled)
            {
                continue;
            }

            if (pr.Decision.Action == ProxyControl.Domain.RouteAction.Proxy
                && (string.IsNullOrWhiteSpace(pr.Decision.ProfileId) || !enabledProfiles.Contains(pr.Decision.ProfileId)))
            {
                continue;
            }

            bool scopeMatches = pr.ScopeKind == ProxyControl.Domain.RuleScopeKind.Global
                || (fwRule.ScopeKind == ProxyControl.Domain.RuleScopeKind.App
                    && pr.ScopeKind == ProxyControl.Domain.RuleScopeKind.App
                    && ProxyControl.Domain.AppPathMatcher.Matches(pr.ScopeId, fwRule.ScopeId));
            if (!scopeMatches)
            {
                continue;
            }

            bool destMatches = pr.MatchKind == ProxyControl.Domain.DestinationMatchKind.Any
                || string.Equals(pr.DestinationPattern, "*", StringComparison.Ordinal)
                || string.Equals(pr.DestinationPattern, fwRule.DestinationPattern, StringComparison.OrdinalIgnoreCase);
            if (!destMatches)
            {
                continue;
            }

            bool dirMatches = pr.Direction == TrafficDirection.Both || pr.Direction == fwRule.Direction;
            if (dirMatches)
            {
                return true;
            }
        }

        return false;
    }

    public async Task AcceptNewHashAsync(string ruleId, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(ruleId))
        {
            return;
        }

        var doc = await LoadPolicyDocAsync(cancellationToken).ConfigureAwait(false);
        var fwRules = doc.FirewallRules ?? Array.Empty<ProxyControl.Domain.PolicyRule>();
        var targetRule = fwRules.FirstOrDefault(r => string.Equals(r.RuleId, ruleId, StringComparison.Ordinal));
        if (targetRule == null)
        {
            throw new InvalidOperationException($"Rule '{ruleId}' was not found.");
        }

        if (targetRule.ScopeKind != ProxyControl.Domain.RuleScopeKind.App || string.IsNullOrWhiteSpace(targetRule.ScopeId))
        {
            throw new InvalidOperationException($"Rule '{ruleId}' has no executable path.");
        }

        string? computedHash = ExecutableHashHelper.ComputeSha256Safe(targetRule.ScopeId);
        if (string.IsNullOrWhiteSpace(computedHash))
        {
            throw new InvalidOperationException($"Файл не найден или недоступен: {targetRule.ScopeId}");
        }

        var updatedFirewallRules = fwRules
            .Select(r => string.Equals(r.RuleId, ruleId, StringComparison.Ordinal)
                ? r with { ExpectedFileHashSha256 = computedHash }
                : r)
            .ToList();

        var updatedDoc = doc with
        {
            Rules = Array.Empty<ProxyControl.Domain.PolicyRule>(),
            FirewallRules = updatedFirewallRules
        };

        await SaveDraftAndApplyWithRollbackAsync(
            doc,
            updatedDoc,
            applyFirewallOnlyInPendingMode: true,
            cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public async Task UpdateRuleDirectionAsync(string ruleId, string direction, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(ruleId)) return;

        var parsedDir = Enum.TryParse<ProxyControl.Contracts.TrafficDirection>(direction, true, out var dir)
            ? dir
            : ProxyControl.Contracts.TrafficDirection.Both;

        var doc = await LoadPolicyDocAsync(cancellationToken).ConfigureAwait(false);
        bool changed = false;
        bool changedInFirewall = false;
        var updatedFirewallRules = (doc.FirewallRules ?? Array.Empty<ProxyControl.Domain.PolicyRule>()).Select(r =>
        {
            if (!string.Equals(r.RuleId, ruleId, StringComparison.Ordinal))
                return r;

            if (r.Direction != parsedDir)
            {
                changed = true;
                changedInFirewall = true;
            }
            return r with { Direction = parsedDir };
        }).ToList();

        var updatedProxyRules = (doc.ProxyRules ?? Array.Empty<ProxyControl.Domain.PolicyRule>()).Select(r =>
        {
            if (!string.Equals(r.RuleId, ruleId, StringComparison.Ordinal))
                return r;

            if (r.Direction != parsedDir)
            {
                changed = true;
            }
            return r with { Direction = parsedDir };
        }).ToList();

        if (!changed) return;

        var updatedDoc = doc with
        {
            Rules = Array.Empty<ProxyControl.Domain.PolicyRule>(),
            FirewallRules = updatedFirewallRules,
            ProxyRules = updatedProxyRules
        };
        await SaveDraftAndApplyWithRollbackAsync(
            doc,
            updatedDoc,
            applyFirewallOnlyInPendingMode: changedInFirewall,
            cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public async Task UpdateRuleActionAsync(string ruleId, string action, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(ruleId) || string.IsNullOrWhiteSpace(action)) return;

        bool isBlock = string.Equals(action, "Block", StringComparison.OrdinalIgnoreCase);
        bool isLanOnly = !isBlock && string.Equals(action, "LanOnly", StringComparison.OrdinalIgnoreCase);
        bool isAllow = !isBlock && !isLanOnly
            && (string.Equals(action, "Allow", StringComparison.OrdinalIgnoreCase)
                || string.Equals(action, "Direct", StringComparison.OrdinalIgnoreCase));
        if (!isBlock && !isLanOnly && !isAllow) return;

        var targetRouteAction = isBlock ? ProxyControl.Domain.RouteAction.Block : ProxyControl.Domain.RouteAction.Direct;
        var targetDecision = new ProxyControl.Domain.RouteDecision(targetRouteAction, null, isLanOnly);

        var doc = await LoadPolicyDocAsync(cancellationToken).ConfigureAwait(false);
        bool changed = false;
        var updatedFirewallRules = (doc.FirewallRules ?? Array.Empty<ProxyControl.Domain.PolicyRule>()).Select(r =>
        {
            if (!string.Equals(r.RuleId, ruleId, StringComparison.Ordinal))
                return r;

            bool currentLanOnly = r.Decision.LanOnly
                || string.Equals(r.Notes, "LanOnly", StringComparison.OrdinalIgnoreCase);
            bool sameAction = r.Decision.Action == targetRouteAction && currentLanOnly == isLanOnly;
            if (!sameAction)
            {
                changed = true;
            }

            string? updatedNotes = !isLanOnly && string.Equals(r.Notes, "LanOnly", StringComparison.OrdinalIgnoreCase)
                ? null
                : r.Notes;
            return r with { Decision = targetDecision, Notes = updatedNotes };
        }).ToList();

        if (!changed) return;

        var updatedDoc = doc with
        {
            Rules = Array.Empty<ProxyControl.Domain.PolicyRule>(),
            FirewallRules = updatedFirewallRules
        };
        await SaveDraftAndApplyWithRollbackAsync(
            doc,
            updatedDoc,
            applyFirewallOnlyInPendingMode: true,
            cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public async Task UpdateRuleEnabledAsync(string ruleId, bool isEnabled, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(ruleId)) return;

        var doc = await LoadPolicyDocAsync(cancellationToken).ConfigureAwait(false);
        bool changed = false;
        bool changedInFirewall = false;
        var updatedFirewallRules = (doc.FirewallRules ?? Array.Empty<ProxyControl.Domain.PolicyRule>()).Select(r =>
        {
            if (!string.Equals(r.RuleId, ruleId, StringComparison.Ordinal))
                return r;

            if (r.IsEnabled != isEnabled)
            {
                changed = true;
                changedInFirewall = true;
            }
            return r with { IsEnabled = isEnabled };
        }).ToList();

        var updatedProxyRules = (doc.ProxyRules ?? Array.Empty<ProxyControl.Domain.PolicyRule>()).Select(r =>
        {
            if (!string.Equals(r.RuleId, ruleId, StringComparison.Ordinal))
                return r;

            if (r.IsEnabled != isEnabled)
            {
                changed = true;
            }
            return r with { IsEnabled = isEnabled };
        }).ToList();

        if (!changed) return;

        var updatedDoc = doc with
        {
            Rules = Array.Empty<ProxyControl.Domain.PolicyRule>(),
            FirewallRules = updatedFirewallRules,
            ProxyRules = updatedProxyRules
        };
        await SaveDraftAndApplyWithRollbackAsync(
            doc,
            updatedDoc,
            applyFirewallOnlyInPendingMode: changedInFirewall,
            cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public async Task DeleteRuleAsync(string ruleId, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(ruleId)) return;
        var doc = await LoadPolicyDocAsync(cancellationToken).ConfigureAwait(false);

        var fwRules = doc.FirewallRules ?? Array.Empty<ProxyControl.Domain.PolicyRule>();
        var proxyRules = doc.ProxyRules ?? Array.Empty<ProxyControl.Domain.PolicyRule>();

        var deletedFwRule = fwRules.FirstOrDefault(r => string.Equals(r.RuleId, ruleId, StringComparison.Ordinal));
        var deletedProxyRule = proxyRules.FirstOrDefault(r => string.Equals(r.RuleId, ruleId, StringComparison.Ordinal));
        var deletedRule = deletedFwRule ?? deletedProxyRule;

        var updatedFirewallRules = fwRules.Where(r => !string.Equals(r.RuleId, ruleId, StringComparison.Ordinal)).ToList();
        var updatedProxyRules = proxyRules.Where(r => !string.Equals(r.RuleId, ruleId, StringComparison.Ordinal)).ToList();
        var updatedDoc = doc with
        {
            Rules = Array.Empty<ProxyControl.Domain.PolicyRule>(),
            FirewallRules = updatedFirewallRules,
            ProxyRules = updatedProxyRules
        };
        await SaveDraftAndApplyWithRollbackAsync(
            doc,
            updatedDoc,
            applyFirewallOnlyInPendingMode: deletedFwRule != null,
            onCommitted: () =>
            {
                if (deletedRule != null)
                {
                    _onRuleDeleted?.Invoke(updatedDoc, deletedRule);
                }
            },
            cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public async Task DeleteAllFirewallRulesAsync(CancellationToken cancellationToken = default)
    {
        var doc = await LoadPolicyDocAsync(cancellationToken).ConfigureAwait(false);

        var updatedDoc = doc with
        {
            Rules = Array.Empty<ProxyControl.Domain.PolicyRule>(),
            FirewallRules = Array.Empty<ProxyControl.Domain.PolicyRule>()
        };
        await SaveDraftAndApplyWithRollbackAsync(
            doc,
            updatedDoc,
            applyFirewallOnlyInPendingMode: true,
            cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    public static ProxyToFirewallImportPlan BuildProxyToFirewallImportPlan(ProxyControl.Domain.PolicyDocument doc)
    {
        ArgumentNullException.ThrowIfNull(doc);
        ProxyControl.Domain.PolicyDocument normalized = ProxyControl.Domain.PolicyDocumentSchemaMigrator.Normalize(doc);

        var existingKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (ProxyControl.Domain.PolicyRule fwRule in normalized.FirewallRules ?? Array.Empty<ProxyControl.Domain.PolicyRule>())
        {
            string? existingScope = fwRule.ScopeKind == ProxyControl.Domain.RuleScopeKind.App
                ? ResolveImportScopeId(fwRule.ScopeId)
                : null;
            string existingDest = NormalizeRuleDestinationPattern(fwRule.DestinationPattern);
            existingKeys.Add(BuildImportDedupeKey(fwRule.ScopeKind, existingScope, existingDest));
        }

        var toAdd = new List<ProxyControl.Domain.PolicyRule>();
        int skippedDuplicates = 0;
        int skippedOther = 0;

        foreach (ProxyControl.Domain.PolicyRule proxyRule in normalized.ProxyRules ?? Array.Empty<ProxyControl.Domain.PolicyRule>())
        {
            if (!proxyRule.IsEnabled
                || proxyRule.ScopeKind == ProxyControl.Domain.RuleScopeKind.Group
                || proxyRule.Decision.Action == ProxyControl.Domain.RouteAction.Block)
            {
                skippedOther++;
                continue;
            }

            string? scopeId = null;
            if (proxyRule.ScopeKind == ProxyControl.Domain.RuleScopeKind.App)
            {
                scopeId = ResolveImportScopeId(proxyRule.ScopeId);
                if (string.IsNullOrWhiteSpace(scopeId))
                {
                    skippedOther++;
                    continue;
                }
            }

            string pattern = NormalizeRuleDestinationPattern(proxyRule.DestinationPattern);
            string key = BuildImportDedupeKey(proxyRule.ScopeKind, scopeId, pattern);
            if (!existingKeys.Add(key))
            {
                skippedDuplicates++;
                continue;
            }

            var matchKind = pattern == "*"
                ? ProxyControl.Domain.DestinationMatchKind.Any
                : proxyRule.MatchKind;

            string? expectedHash = proxyRule.ScopeKind == ProxyControl.Domain.RuleScopeKind.App && !string.IsNullOrWhiteSpace(scopeId)
                ? ExecutableHashHelper.ComputeSha256Safe(scopeId)
                : null;

            toAdd.Add(new ProxyControl.Domain.PolicyRule(
                RuleId: $"fw-{Guid.NewGuid():N}",
                ScopeKind: proxyRule.ScopeKind,
                ScopeId: scopeId,
                MatchKind: matchKind,
                DestinationPattern: pattern,
                Decision: new ProxyControl.Domain.RouteDecision(ProxyControl.Domain.RouteAction.Direct, ProfileId: null, LanOnly: false),
                IsEnabled: true,
                Notes: null,
                Direction: proxyRule.Direction,
                Origin: ProxyControl.Domain.PolicyRuleOrigin.Firewall,
                ExpectedFileHashSha256: expectedHash));
        }

        return new ProxyToFirewallImportPlan(toAdd, skippedDuplicates, skippedOther);
    }

    private static string? ResolveImportScopeId(string? rawScopeId)
    {
        string trimmed = (rawScopeId ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(trimmed)) return null;
        return FirewallMonitorViewModel.ResolveProcessPath(trimmed, null) ?? trimmed;
    }

    private static string NormalizeRuleDestinationPattern(string? rawPattern)
    {
        string trimmed = (rawPattern ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(trimmed) || trimmed == "*") return "*";
        string normalized = ProxyControl.Services.UiPolicySynchronizer.NormalizeUiHostPattern(trimmed);
        return string.IsNullOrEmpty(normalized) ? "*" : normalized;
    }

    private static string BuildImportDedupeKey(
        ProxyControl.Domain.RuleScopeKind scopeKind,
        string? resolvedScopeId,
        string normalizedDestination)
    {
        string scope;
        if (scopeKind == ProxyControl.Domain.RuleScopeKind.Global)
        {
            scope = "*";
        }
        else
        {
            string candidate = (resolvedScopeId ?? string.Empty).Trim();
            scope = ProxyControl.Domain.AppPathMatcher.IsRootedPath(candidate)
                ? (ProxyControl.Domain.AppPathMatcher.NormalizeFullPath(candidate) ?? candidate)
                : candidate;
        }
        return $"{scope.ToLowerInvariant()}|{normalizedDestination.ToLowerInvariant()}";
    }

    public async Task<ProxyToFirewallImportPlan> PreviewProxyToFirewallImportAsync(CancellationToken cancellationToken = default)
    {
        var doc = await LoadPolicyDocAsync(cancellationToken).ConfigureAwait(false);
        return BuildProxyToFirewallImportPlan(doc);
    }

    public async Task<ProxyToFirewallImportResult> ImportProxyToFirewallAsync(CancellationToken cancellationToken = default)
    {
        var doc = await LoadPolicyDocAsync(cancellationToken).ConfigureAwait(false);
        ProxyToFirewallImportPlan plan = BuildProxyToFirewallImportPlan(doc);
        if (plan.RulesToAdd.Count == 0)
        {
            return new ProxyToFirewallImportResult(0, plan.SkippedDuplicatesCount, plan.SkippedBlockedOrUnsupportedCount);
        }

        var updatedFirewallRules = (doc.FirewallRules ?? Array.Empty<ProxyControl.Domain.PolicyRule>()).ToList();
        updatedFirewallRules.AddRange(plan.RulesToAdd);

        var updatedDoc = doc with
        {
            Rules = Array.Empty<ProxyControl.Domain.PolicyRule>(),
            FirewallRules = updatedFirewallRules
        };
        await SaveDraftAndApplyWithRollbackAsync(
            doc,
            updatedDoc,
            applyFirewallOnlyInPendingMode: true,
            cancellationToken: cancellationToken).ConfigureAwait(false);

        return new ProxyToFirewallImportResult(
            plan.RulesToAdd.Count,
            plan.SkippedDuplicatesCount,
            plan.SkippedBlockedOrUnsupportedCount);
    }
}

public sealed class FirewallMonitorViewModel : RulesObservableObject, IDisposable
{
    private const int MaxEvents = 1000;
    private const int MaxPendingQueuedEvents = 10000;
    private readonly IFirewallMonitorRuleApplier _ruleApplier;
    private readonly DeduplicatingEventBuffer<FirewallMonitorEvent, MonitorDuplicateKey> _streamEvents;
    private readonly List<FirewallMonitorEvent> _wfpSnapshotEvents = new();
    private DateTimeOffset? _uiClearedAfterUtc = LoadUiClearedAfterUtc();

    private static string GetUiClearedStatePath() =>
        System.IO.Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "ProxyControlNext",
            "monitor-cleared-utc.txt");

    private static DateTimeOffset? LoadUiClearedAfterUtc()
    {
        try
        {
            string path = GetUiClearedStatePath();
            if (System.IO.File.Exists(path))
            {
                string raw = System.IO.File.ReadAllText(path).Trim();
                if (DateTimeOffset.TryParse(raw, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind, out DateTimeOffset parsed))
                {
                    return parsed.ToUniversalTime();
                }
            }
        }
        catch { }
        return null;
    }

    private static void SaveUiClearedAfterUtc(DateTimeOffset utcNow)
    {
        try
        {
            string path = GetUiClearedStatePath();
            string? dir = System.IO.Path.GetDirectoryName(path);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                System.IO.Directory.CreateDirectory(dir);
            }
            System.IO.File.WriteAllText(path, utcNow.ToUniversalTime().ToString("o", System.Globalization.CultureInfo.InvariantCulture));
        }
        catch { }
    }

    private bool IsBeforeUiClear(FirewallMonitorEvent evt) =>
        _uiClearedAfterUtc.HasValue && evt.TimestampUtc.ToUniversalTime() <= _uiClearedAfterUtc.Value;
    private readonly HashSet<string> _seenOsConnectionKeys = new(StringComparer.OrdinalIgnoreCase);

    private readonly record struct MonitorDuplicateKey(
        string ProcessName,
        string Destination,
        int Port,
        MonitorTransport Transport,
        TrafficDirection Direction,
        MonitorDecision Decision)
    {
        public static MonitorDuplicateKey From(FirewallMonitorEvent evt) => new(
            (evt.ProcessName ?? string.Empty).Trim(),
            (evt.Destination ?? string.Empty).Trim(),
            evt.Port,
            evt.Transport,
            evt.Direction,
            evt.Decision);
    }

    private sealed class MonitorDuplicateKeyComparer : IEqualityComparer<MonitorDuplicateKey>
    {
        public static readonly MonitorDuplicateKeyComparer Instance = new();

        public bool Equals(MonitorDuplicateKey x, MonitorDuplicateKey y) =>
            x.Port == y.Port
            && x.Transport == y.Transport
            && x.Direction == y.Direction
            && x.Decision == y.Decision
            && string.Equals(x.ProcessName, y.ProcessName, StringComparison.OrdinalIgnoreCase)
            && string.Equals(x.Destination, y.Destination, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode(MonitorDuplicateKey obj)
        {
            var hc = new HashCode();
            hc.Add(obj.ProcessName, StringComparer.OrdinalIgnoreCase);
            hc.Add(obj.Destination, StringComparer.OrdinalIgnoreCase);
            hc.Add(obj.Port);
            hc.Add(obj.Transport);
            hc.Add(obj.Direction);
            hc.Add(obj.Decision);
            return hc.ToHashCode();
        }
    }
    private readonly ConcurrentQueue<FirewallMonitorEvent> _pendingEvents = new();
    private int _pendingEventCount;
    private readonly ConcurrentQueue<IReadOnlyList<FirewallMonitorEvent>> _pendingOsConnectionsBatches = new();
    private IReadOnlyList<FirewallMonitorEvent>? _pendingWfpSnapshot;
    private volatile bool _isUiUpdatesPaused;
    private volatile bool _isScrollPaused;
    private bool _hasPendingNewEvents;
    private bool _hasPendingFilterRefresh;
    private long _filterStateVersion = 1;
    private long _lastRefreshedFilterVersion;
    private readonly BatchObservableCollection<FirewallMonitorEvent> _filteredEvents = new();
    private readonly BatchObservableCollection<ActiveRuleItem> _activeRules = new();
    private readonly BatchObservableCollection<ActiveRuleItem> _blockedApps = new();
    private ActiveRuleItem? _selectedBlockedApp;
    private readonly HashSet<string> _hiddenProcessSet = new(StringComparer.OrdinalIgnoreCase);
    private readonly BatchObservableCollection<string> _hiddenProcesses = new();

    private bool _blockedOnly;
    private bool _networkErrorsOnly;
    private bool _activeOnly;
    private bool _proxyOnly;
    private bool _ignoreIpv6Events;
    private bool _ignoreLoopbackEvents;
    private bool _ignoreDnsPortEvents;

    public bool IgnoreIpv6Events
    {
        get => _ignoreIpv6Events;
        set { if (SetProperty(ref _ignoreIpv6Events, value)) { _filterStateVersion++; RefreshFilterOrDefer(); } }
    }

    public bool IgnoreLoopbackEvents
    {
        get => _ignoreLoopbackEvents;
        set { if (SetProperty(ref _ignoreLoopbackEvents, value)) { _filterStateVersion++; RefreshFilterOrDefer(); } }
    }

    public bool IgnoreDnsPortEvents
    {
        get => _ignoreDnsPortEvents;
        set { if (SetProperty(ref _ignoreDnsPortEvents, value)) { _filterStateVersion++; RefreshFilterOrDefer(); } }
    }
    private bool _tunOnly;
    private bool _wfpOnly;
    private string _selectedDirectionFilter = "All";
    private bool _hideDuplicates = true;
    private bool _isHiddenProcessesPopupOpen;
    private FirewallMonitorEvent? _selectedEvent;
    private string _searchText = string.Empty;
    private bool _isFirewallServiceRunning = true;
    private string _firewallServiceStatusText = "Running";
    private string _lastActionStatus = string.Empty;
    private string _selectedProtectionMode = "Normal";
    private bool _showProxySyncedRules;
    private string _rulesSearchText = string.Empty;
    private string _selectedFirewallActionFilter = "All";
    private readonly List<ActiveRuleItem> _allActiveRules = new();
    private readonly Dictionary<string, string> _wfpSkipReasonsByRuleId = new(StringComparer.OrdinalIgnoreCase);
    private static readonly HashSet<string> SkippedUserRuleDiagnosticCodes = new(StringComparer.OrdinalIgnoreCase)
    {
        "ExecutableHashMismatch",
        "UserAppRuleSkippedInvalidPath",
        "UserRuleDomainOnlySkippedInWfp"
    };
    public event Action<string>? NotificationRequested;
    public event Action? FilteredEventsAboutToReplace;
    public event Action? FilteredEventsReplaced;
    public event Action? CheckProxyAndDnsRequested;

    public void RequestCheckProxyAndDns() => CheckProxyAndDnsRequested?.Invoke();
    public ObservableCollection<SkippedFirewallRuleDetail> SkippedFirewallRules { get; } = new();
    public bool HasSkippedFirewallRules => SkippedFirewallRules.Count > 0;
    public string SkippedFirewallBannerText => string.Format(
        GetLocalizedString("Hub_Fw_SkippedBannerFormat", "FireWall пропустил правил: {0} — нажмите для подробностей"),
        SkippedFirewallRules.Count);
    private readonly Func<Task>? _enableFirewallServiceCallback;
    private readonly Func<Task>? _refreshCallback;
    private readonly Action<FirewallMonitorEvent>? _openRuleModalCallback;
    private readonly Action<ActiveRuleItem>? _editRuleModalCallback;
    private readonly Func<string, Task>? _setProtectionModeCallback;
    private readonly Func<Task>? _allowEssentialsCallback;
    private readonly Func<IReadOnlyList<string>>? _missingEssentialBinariesProvider;
    private readonly Action<bool>? _onHideDuplicatesChanged;
    private readonly Action<IReadOnlyCollection<string>>? _onHiddenProcessesChanged;
    private readonly Func<CancellationToken, Task>? _openLogsFolderCallback;
    private readonly Func<CancellationToken, Task<string?>>? _exportHistoryCallback;
    private readonly Func<string, string, Task<bool>>? _confirmActionCallback;
    private readonly Action<string, string>? _reportErrorCallback;
    private readonly Func<string?>? _browseExecutableCallback;

    public FirewallMonitorViewModel(
        IFirewallMonitorRuleApplier ruleApplier,
        Func<Task>? enableFirewallServiceCallback = null,
        Func<Task>? refreshCallback = null,
        Action<FirewallMonitorEvent>? openRuleModalCallback = null,
        Action<ActiveRuleItem>? editRuleModalCallback = null,
        Func<string, Task>? setProtectionModeCallback = null,
        Func<Task>? allowEssentialsCallback = null,
        Func<IReadOnlyList<string>>? missingEssentialBinariesProvider = null,
        Action<bool>? onHideDuplicatesChanged = null,
        Action<IReadOnlyCollection<string>>? onHiddenProcessesChanged = null,
        Func<CancellationToken, Task>? openLogsFolderCallback = null,
        Func<CancellationToken, Task<string?>>? exportHistoryCallback = null,
        Func<string, string, Task<bool>>? confirmActionCallback = null,
        Action<string, string>? reportErrorCallback = null,
        Func<string?>? browseExecutableCallback = null)
    {
        _ruleApplier = ruleApplier ?? throw new ArgumentNullException(nameof(ruleApplier));
        _enableFirewallServiceCallback = enableFirewallServiceCallback;
        _refreshCallback = refreshCallback;
        _openRuleModalCallback = openRuleModalCallback;
        _editRuleModalCallback = editRuleModalCallback;
        _setProtectionModeCallback = setProtectionModeCallback;
        _allowEssentialsCallback = allowEssentialsCallback;
        _missingEssentialBinariesProvider = missingEssentialBinariesProvider;
        _onHideDuplicatesChanged = onHideDuplicatesChanged;
        _onHiddenProcessesChanged = onHiddenProcessesChanged;
        _openLogsFolderCallback = openLogsFolderCallback;
        _exportHistoryCallback = exportHistoryCallback;
        _confirmActionCallback = confirmActionCallback;
        _reportErrorCallback = reportErrorCallback;
        _browseExecutableCallback = browseExecutableCallback;
        _streamEvents = new DeduplicatingEventBuffer<FirewallMonitorEvent, MonitorDuplicateKey>(
            MaxEvents,
            e => e.ProcessName,
            MonitorDuplicateKey.From,
            MonitorDuplicateKeyComparer.Instance,
            e => e.CloneForAggregation(),
            MergeMonitorEvents);

        ConfigureRuleCommand = new RulesRelayCommand(p =>
        {
            if (p is FirewallMonitorEvent evt)
            {
                _ = OpenPresetModalSafeAsync(evt, actionKind: null);
            }
        });
        EditRuleCommand = new RulesRelayCommand(p =>
        {
            if (p is ActiveRuleItem rule)
            {
                _editRuleModalCallback?.Invoke(rule);
            }
        });
        AddFirewallRuleCommand = new RulesRelayCommand(_ =>
        {
            _openRuleModalCallback?.Invoke(new FirewallMonitorEvent
            {
                ProcessName = string.Empty,
                Destination = string.Empty,
                Transport = MonitorTransport.Wfp,
                Direction = TrafficDirection.Both,
                Decision = MonitorDecision.BlockedWfp
            });
        });
        AllowDomainProxyCommand = new RulesRelayCommand(p => _ = OpenPresetModalSafeAsync(p, OneClickRuleActionKind.AllowDomainProxy));
        AllowDomainDirectCommand = new RulesRelayCommand(p => _ = OpenPresetModalSafeAsync(p, OneClickRuleActionKind.AllowDomainDirect));
        AllowWildcardDomainProxyCommand = new RulesRelayCommand(p => _ = OpenPresetModalSafeAsync(p, OneClickRuleActionKind.AllowWildcardDomainProxy));
        AllowWildcardDomainDirectCommand = new RulesRelayCommand(p => _ = OpenPresetModalSafeAsync(p, OneClickRuleActionKind.AllowWildcardDomainDirect));
        AllowAppProxyCommand = new RulesRelayCommand(p => _ = OpenPresetModalSafeAsync(p, OneClickRuleActionKind.AllowAppProxy));
        AllowAppDirectCommand = new RulesRelayCommand(p => _ = OpenPresetModalSafeAsync(p, OneClickRuleActionKind.AllowAppDirect));
        AllowLanOnlyCommand = new RulesRelayCommand(p => _ = OpenPresetModalSafeAsync(p, OneClickRuleActionKind.AllowLanOnly));
        AllowEssentialsCommand = new RulesRelayCommand(_ => _ = ExecuteAllowEssentialsSafeAsync());
        BlockForeverCommand = new RulesRelayCommand(p => _ = OpenPresetModalSafeAsync(p, OneClickRuleActionKind.BlockForeverOverlay));
        SetPresetAllAppsCommand = new RulesRelayCommand(_ => PresetProcessName = "*");
        SetPresetAllDestinationsCommand = new RulesRelayCommand(_ => PresetDestination = "*");
        SetPresetLanOnlyCommand = new RulesRelayCommand(_ =>
        {
            PresetCreateFirewallRule = true;
            PresetFirewallAction = "LanOnly";
        });
        BrowsePresetAppCommand = new RulesRelayCommand(_ =>
        {
            string? selected = _browseExecutableCallback?.Invoke();
            if (!string.IsNullOrWhiteSpace(selected))
            {
                PresetProcessName = selected!;
            }
        });
        ConfirmPresetModalCommand = new RulesRelayCommand(_ => _ = ConfirmPresetModalSafeAsync(), _ => !IsPresetModalBusy);
        CancelPresetModalCommand = new RulesRelayCommand(_ => IsPresetModalVisible = false, _ => !IsPresetModalBusy);
        HideProcessCommand = new RulesRelayCommand(p => HideProcess(p));
        UnhideProcessCommand = new RulesRelayCommand(p =>
        {
            if (p is string procName) UnhideProcess(procName);
        });
        ClearHiddenProcessesCommand = new RulesRelayCommand(_ => ClearHiddenProcesses());
        ClearCommand = new RulesRelayCommand(_ => ClearEvents());
        DeleteRuleCommand = new RulesRelayCommand(p => _ = ExecuteDeleteRuleAsync(p), _ => !IsBusy);
        AddBlockedAppCommand = new RulesRelayCommand(_ => _ = ExecuteAddBlockedAppAsync(), _ => !IsBusy);
        RemoveBlockedAppCommand = new RulesRelayCommand(p => _ = ExecuteRemoveBlockedAppAsync(p), _ => !IsBusy && SelectedBlockedApp != null);
        AcceptNewHashCommand = new RulesRelayCommand(p => _ = ExecuteAcceptNewHashAsync(p), _ => !IsBusy);
        VerifyAllHashesCommand = new RulesRelayCommand(_ => _ = ExecuteVerifyAllHashesAsync(), _ => !IsBusy);
        DeleteAllFirewallRulesCommand = new RulesRelayCommand(_ => _ = ExecuteDeleteAllFirewallRulesAsync(), _ => !IsBusy);
        ImportProxyToFirewallCommand = new RulesRelayCommand(_ => _ = ExecuteImportProxyToFirewallAsync(), _ => !IsBusy);
        RefreshCommand = new RulesRelayCommand(_ =>
        {
            _ = RunSafeFireAndForgetAsync(() => LoadActiveRulesAsync(), nameof(LoadActiveRulesAsync));
            if (_refreshCallback != null)
            {
                _ = RunSafeFireAndForgetAsync(() => _refreshCallback(), "RefreshCallback");
            }
        });
        EnableFirewallServiceCommand = new RulesRelayCommand(_ =>
        {
            if (_enableFirewallServiceCallback != null)
            {
                _ = RunSafeFireAndForgetAsync(() => _enableFirewallServiceCallback(), "EnableFirewallService");
            }
        });
        OpenLogsFolderCommand = new RulesRelayCommand(_ => _ = ExecuteOpenLogsFolderAsync());
        ExportHistoryCommand = new RulesRelayCommand(_ => _ = ExecuteExportHistoryAsync());
        App.LocalizationReloaded += OnLocalizationReloaded;
    }

    public void Dispose()
    {
        App.LocalizationReloaded -= OnLocalizationReloaded;
        ProxyControl.Services.UiPolicySynchronizer.CancelAndDisposeCts(ref _protectionModeApplyCts);
    }

    private void OnLocalizationReloaded()
    {
        OnPropertyChanged(nameof(AllowEssentialsButtonText));
        OnPropertyChanged(nameof(AllowEssentialsTooltipText));
        OnPropertyChanged(nameof(HiddenProcessesButtonText));
    }

    public ObservableCollection<FirewallMonitorEvent> FilteredEvents => _filteredEvents;
    public ObservableCollection<ActiveRuleItem> ActiveRules => _activeRules;
    public ObservableCollection<ActiveRuleItem> BlockedApps => _blockedApps;
    public ActiveRuleItem? SelectedBlockedApp
    {
        get => _selectedBlockedApp;
        set
        {
            if (SetProperty(ref _selectedBlockedApp, value))
            {
                if (RemoveBlockedAppCommand is RulesRelayCommand removeCmd)
                    removeCmd.RaiseCanExecuteChanged();
            }
        }
    }
    public ObservableCollection<string> HiddenProcesses => _hiddenProcesses;
    public bool HasHiddenProcesses => _hiddenProcessSet.Count > 0;
    public string HiddenProcessesButtonText => string.Format(
        System.Globalization.CultureInfo.CurrentUICulture,
        GetLocalizedString("Fw_HiddenProcessesFormat", "Hidden ({0})"),
        _hiddenProcessSet.Count);
    public bool IsHiddenProcessesPopupOpen
    {
        get => _isHiddenProcessesPopupOpen;
        set => SetProperty(ref _isHiddenProcessesPopupOpen, value);
    }
    public FirewallMonitorEvent? SelectedEvent
    {
        get => _selectedEvent;
        set
        {
            if (SetProperty(ref _selectedEvent, value))
            {
                OnPropertyChanged(nameof(HasSelectedEvent));
            }
        }
    }
    public bool HasSelectedEvent => SelectedEvent != null;
    public bool IsUiUpdatesPaused => _isUiUpdatesPaused;
    public bool IsScrollPaused => _isScrollPaused;
    public bool HasPendingNewEvents
    {
        get => _hasPendingNewEvents;
        private set => SetProperty(ref _hasPendingNewEvents, value);
    }

    public void SetFeedScrollPaused(bool isPaused)
    {
        if (_isScrollPaused == isPaused) return;
        _isScrollPaused = isPaused;
        if (!isPaused && _hasPendingFilterRefresh)
        {
            _hasPendingFilterRefresh = false;
            HasPendingNewEvents = false;
            RefreshFilter();
        }
    }

    public void FlushPendingNewEventsFromScroll()
    {
        _isScrollPaused = false;
        HasPendingNewEvents = false;
        if (_hasPendingFilterRefresh)
        {
            _hasPendingFilterRefresh = false;
            RefreshFilter();
        }
    }
    internal int FilterRecalculationCount { get; private set; }

    public bool BlockedOnly
    {
        get => _blockedOnly;
        set { if (SetProperty(ref _blockedOnly, value)) { _filterStateVersion++; RefreshFilterOrDefer(); } }
    }

    public bool NetworkErrorsOnly
    {
        get => _networkErrorsOnly;
        set { if (SetProperty(ref _networkErrorsOnly, value)) { _filterStateVersion++; RefreshFilterOrDefer(); } }
    }

    public bool ActiveOnly
    {
        get => _activeOnly;
        set { if (SetProperty(ref _activeOnly, value)) { _filterStateVersion++; RefreshFilterOrDefer(); } }
    }

    public bool ProxyOnly
    {
        get => _proxyOnly;
        set { if (SetProperty(ref _proxyOnly, value)) { _filterStateVersion++; RefreshFilterOrDefer(); } }
    }

    public bool TunOnly
    {
        get => _tunOnly;
        set { if (SetProperty(ref _tunOnly, value)) { _filterStateVersion++; RefreshFilterOrDefer(); } }
    }

    public bool WfpOnly
    {
        get => _wfpOnly;
        set { if (SetProperty(ref _wfpOnly, value)) { _filterStateVersion++; RefreshFilterOrDefer(); } }
    }

    public IReadOnlyList<string> AvailableDirectionFilters => WfpPathAndEndpointHelper.TrafficDirectionFilterOptions;

    public string SelectedDirectionFilter
    {
        get => _selectedDirectionFilter;
        set
        {
            string normalized = WfpPathAndEndpointHelper.NormalizeDirectionFilter(value);
            if (SetProperty(ref _selectedDirectionFilter, normalized))
            {
                _filterStateVersion++;
                RefreshFilterOrDefer();
            }
        }
    }

    public bool HideDuplicates
    {
        get => _hideDuplicates;
        set
        {
            if (SetProperty(ref _hideDuplicates, value))
            {
                _filterStateVersion++;
                RefreshFilterOrDefer();
                _onHideDuplicatesChanged?.Invoke(value);
            }
        }
    }

    internal void SetHideDuplicatesFromHost(bool value)
    {
        if (SetProperty(ref _hideDuplicates, value, nameof(HideDuplicates)))
        {
            _filterStateVersion++;
            RefreshFilterOrDefer();
        }
    }

    public string SearchText
    {
        get => _searchText;
        set { if (SetProperty(ref _searchText, value ?? string.Empty)) { _filterStateVersion++; RefreshFilterOrDefer(); } }
    }

    public bool IsFirewallServiceRunning
    {
        get => _isFirewallServiceRunning;
        private set
        {
            if (SetProperty(ref _isFirewallServiceRunning, value))
            {
                OnPropertyChanged(nameof(ShowFirewallServiceWarning));
            }
        }
    }

    public bool ShowFirewallServiceWarning => !IsFirewallServiceRunning;

    public string FirewallServiceStatusText
    {
        get => _firewallServiceStatusText;
        private set => SetProperty(ref _firewallServiceStatusText, value);
    }

    public string LastActionStatus
    {
        get => _lastActionStatus;
        private set => SetProperty(ref _lastActionStatus, value);
    }

    public bool ShowProxySyncedRules
    {
        get => _showProxySyncedRules;
        set { if (SetProperty(ref _showProxySyncedRules, value)) RefreshActiveRulesFilter(); }
    }

    public string RulesSearchText
    {
        get => _rulesSearchText;
        set { if (SetProperty(ref _rulesSearchText, value ?? string.Empty)) RefreshActiveRulesFilter(); }
    }

    public IReadOnlyList<string> AvailableFirewallActionFilters { get; } = new[] { "All", "Allow", "LanOnly", "Block" };
    public IReadOnlyList<string> AvailableDirections { get; } = new[] { "Both", "Outbound", "Inbound" };

    public string SelectedFirewallActionFilter
    {
        get => _selectedFirewallActionFilter;
        set { if (SetProperty(ref _selectedFirewallActionFilter, value ?? "All")) RefreshActiveRulesFilter(); }
    }

    public ICommand ConfigureRuleCommand { get; }
    public ICommand EditRuleCommand { get; }
    public ICommand AddFirewallRuleCommand { get; }
    public ICommand ImportProxyToFirewallCommand { get; }
    public ICommand VerifyAllHashesCommand { get; }
    public ICommand DeleteAllFirewallRulesCommand { get; }
    public ICommand SetPresetAllAppsCommand { get; }
    public ICommand SetPresetAllDestinationsCommand { get; }
    public ICommand SetPresetLanOnlyCommand { get; }
    public ICommand BrowsePresetAppCommand { get; }
    public ICommand ConfirmPresetModalCommand { get; }
    public ICommand CancelPresetModalCommand { get; }

    private bool _isPresetModalVisible;
    public bool IsPresetModalVisible
    {
        get => _isPresetModalVisible;
        set => SetProperty(ref _isPresetModalVisible, value);
    }

    private static void RunOnUi(Action action)
    {
        var dispatcher = System.Windows.Application.Current?.Dispatcher;
        if (dispatcher != null && !dispatcher.CheckAccess())
        {
            dispatcher.BeginInvoke(action);
            return;
        }
        action();
    }

    private int _isBusyFlag;
    public bool IsBusy => Volatile.Read(ref _isBusyFlag) != 0;

    private bool TryEnterBusy()
    {
        if (Interlocked.CompareExchange(ref _isBusyFlag, 1, 0) != 0)
            return false;

        NotifyBusyChanged();
        return true;
    }

    private void ExitBusy()
    {
        Interlocked.Exchange(ref _isBusyFlag, 0);
        NotifyBusyChanged();
    }

    private void NotifyBusyChanged()
    {
        RunOnUi(() =>
        {
            OnPropertyChanged(nameof(IsBusy));
            if (DeleteRuleCommand is RulesRelayCommand deleteRuleCmd) deleteRuleCmd.RaiseCanExecuteChanged();
            if (AddBlockedAppCommand is RulesRelayCommand addBlockedCmd) addBlockedCmd.RaiseCanExecuteChanged();
            if (RemoveBlockedAppCommand is RulesRelayCommand removeBlockedCmd) removeBlockedCmd.RaiseCanExecuteChanged();
            if (AcceptNewHashCommand is RulesRelayCommand acceptHashCmd) acceptHashCmd.RaiseCanExecuteChanged();
            if (VerifyAllHashesCommand is RulesRelayCommand verifyHashesCmd) verifyHashesCmd.RaiseCanExecuteChanged();
            if (DeleteAllFirewallRulesCommand is RulesRelayCommand deleteAllCmd) deleteAllCmd.RaiseCanExecuteChanged();
            if (ImportProxyToFirewallCommand is RulesRelayCommand importCmd) importCmd.RaiseCanExecuteChanged();
        });
    }

    private bool _isPresetModalBusy;
    public bool IsPresetModalBusy
    {
        get => _isPresetModalBusy;
        private set
        {
            RunOnUi(() =>
            {
                if (SetProperty(ref _isPresetModalBusy, value))
                {
                    OnPropertyChanged(nameof(CanConfirmPresetModal));
                    if (ConfirmPresetModalCommand is RulesRelayCommand confirmCmd) confirmCmd.RaiseCanExecuteChanged();
                    if (CancelPresetModalCommand is RulesRelayCommand cancelCmd) cancelCmd.RaiseCanExecuteChanged();
                }
            });
        }
    }
    public bool CanConfirmPresetModal => !IsPresetModalBusy;

    private string _presetValidationError = string.Empty;
    public string PresetValidationError
    {
        get => _presetValidationError;
        set
        {
            if (SetProperty(ref _presetValidationError, value ?? string.Empty))
            {
                OnPropertyChanged(nameof(HasPresetValidationError));
            }
        }
    }
    public bool HasPresetValidationError => !string.IsNullOrWhiteSpace(_presetValidationError);

    private string _presetProcessName = "*";
    public string PresetProcessName
    {
        get => _presetProcessName;
        set => SetProperty(ref _presetProcessName, value ?? string.Empty);
    }

    private string _presetDestination = "*";
    public string PresetDestination
    {
        get => _presetDestination;
        set => SetProperty(ref _presetDestination, value ?? string.Empty);
    }

    private bool _presetCreateFirewallRule = true;
    public bool PresetCreateFirewallRule
    {
        get => _presetCreateFirewallRule;
        set => SetProperty(ref _presetCreateFirewallRule, value);
    }

    public IReadOnlyList<string> AvailablePresetFirewallActions { get; } = new[] { "Allow", "LanOnly", "Block" };

    private string _presetFirewallAction = "Allow";
    public string PresetFirewallAction
    {
        get => _presetFirewallAction;
        set
        {
            string next = value ?? "Allow";
            bool switchingToLanOnly = !string.Equals(_presetFirewallAction, "LanOnly", StringComparison.OrdinalIgnoreCase)
                && string.Equals(next, "LanOnly", StringComparison.OrdinalIgnoreCase);
            bool switchingToBlock = !string.Equals(_presetFirewallAction, "Block", StringComparison.OrdinalIgnoreCase)
                && string.Equals(next, "Block", StringComparison.OrdinalIgnoreCase);
            if (SetProperty(ref _presetFirewallAction, next))
            {
                if (switchingToLanOnly && !IsValidPresetLanOnlyPattern(PresetDestination))
                {
                    PresetDestination = "*";
                }
                else if (switchingToBlock && PresetCreateProxyRule)
                {
                    PresetCreateProxyRule = false;
                }
            }
        }
    }

    private string _presetFirewallDirection = "Both";
    public string PresetFirewallDirection
    {
        get => _presetFirewallDirection;
        set => SetProperty(ref _presetFirewallDirection, value ?? "Both");
    }

    private bool _presetInheritToChildren;
    public bool PresetInheritToChildren
    {
        get => _presetInheritToChildren;
        set => SetProperty(ref _presetInheritToChildren, value);
    }

    private RuleExpirationMode _presetExpirationMode = RuleExpirationMode.Permanent;
    public RuleExpirationMode PresetExpirationMode
    {
        get => _presetExpirationMode;
        set => SetProperty(ref _presetExpirationMode, value);
    }

    public IReadOnlyList<RuleExpirationMode> AvailableExpirationModes { get; } = Enum.GetValues<RuleExpirationMode>();

    private bool _presetCreateProxyRule = true;
    public bool PresetCreateProxyRule
    {
        get => _presetCreateProxyRule;
        set
        {
            if (SetProperty(ref _presetCreateProxyRule, value))
            {
                OnPropertyChanged(nameof(IsPresetProxyProfileRequired));
            }
        }
    }

    public static DateTimeOffset? ComputeExpiresAtUtc(RuleExpirationMode mode, DateTimeOffset? nowUtc = null)
    {
        if (mode == RuleExpirationMode.UntilSystemReboot)
        {
            return (nowUtc ?? DateTimeOffset.UtcNow) - TimeSpan.FromMilliseconds(Environment.TickCount64);
        }

        int minutes = (int)mode;
        if (minutes >= 5)
        {
            return (nowUtc ?? DateTimeOffset.UtcNow).AddMinutes(minutes);
        }

        return null;
    }

    public IReadOnlyList<string> AvailablePresetProxyActions { get; } = new[] { "Proxy", "Direct", "Block" };

    private string _presetProxyAction = "Proxy";
    public string PresetProxyAction
    {
        get => _presetProxyAction;
        set
        {
            if (SetProperty(ref _presetProxyAction, value ?? "Proxy"))
            {
                OnPropertyChanged(nameof(IsPresetProxyProfileRequired));
            }
        }
    }

    private string _presetProxyDirection = "Both";
    public string PresetProxyDirection
    {
        get => _presetProxyDirection;
        set => SetProperty(ref _presetProxyDirection, value ?? "Both");
    }

    private readonly BatchObservableCollection<MonitorPresetProxyProfileOption> _availablePresetProxyProfiles = new();
    public ObservableCollection<MonitorPresetProxyProfileOption> AvailablePresetProxyProfiles => _availablePresetProxyProfiles;

    private string? _presetSelectedProxyProfileId;
    public string? PresetSelectedProxyProfileId
    {
        get => _presetSelectedProxyProfileId;
        set => SetProperty(ref _presetSelectedProxyProfileId, value);
    }

    public bool IsPresetProxyProfileRequired =>
        PresetCreateProxyRule
        && string.Equals(PresetProxyAction, "Proxy", StringComparison.OrdinalIgnoreCase);
    public ICommand AllowDomainProxyCommand { get; }
    public ICommand AllowDomainDirectCommand { get; }
    public ICommand AllowWildcardDomainProxyCommand { get; }
    public ICommand AllowWildcardDomainDirectCommand { get; }
    public ICommand AllowAppProxyCommand { get; }
    public ICommand AllowAppDirectCommand { get; }
    public ICommand AllowLanOnlyCommand { get; }
    private static readonly System.Resources.ResourceManager StringsRes =
        new("ProxyControl.Resources.Strings", typeof(FirewallMonitorViewModel).Assembly);

    internal static string GetLocalizedString(string key, string fallback) =>
        StringsRes.GetString(key, System.Globalization.CultureInfo.CurrentUICulture) ?? fallback;

    public string AllowEssentialsButtonText =>
        GetLocalizedString("Fw_AllowEssentialsButton", "⚡ Allow Essentials (DNS, DHCP, ICMP, NCSI, Cores, ProxyControl)");

    public string AllowEssentialsTooltipText =>
        GetLocalizedString("Fw_AllowEssentialsTooltip", "Allow essential system exceptions (narrow DNS/DoT/DoH 53/853/443 for dnscache and cores, DHCP v4/v6, ICMP Echo for ping.exe, NCSI/nlasvc), ProxyControl.exe, sing-box.exe, and xray.exe");

    public ICommand AllowEssentialsCommand { get; }

    internal async Task ExecuteAllowEssentialsSafeAsync(CancellationToken cancellationToken = default)
    {
        if (!TryEnterBusy()) return;
        try
        {
            if (_allowEssentialsCallback != null)
            {
                await _allowEssentialsCallback();
                await LoadActiveRulesAsync(cancellationToken);

                var allowedTargets = new List<string>();
                if (_allActiveRules.Any(r => r.IsEnabled && string.Equals(r.RuleId, ProxyControl.Domain.EssentialRuleConventions.ProxyControlRuleId, StringComparison.OrdinalIgnoreCase)))
                {
                    allowedTargets.Add("ProxyControl.exe");
                }
                foreach (ActiveRuleItem rule in _allActiveRules)
                {
                    if (!rule.IsEnabled) continue;
                    if (ProxyControl.Domain.EssentialRuleConventions.TryGetCoreTarget(rule.RuleId, rule.Scope, isAppScope: true, out var targetCore))
                    {
                        string coreName = ProxyControl.Domain.EssentialRuleConventions.GetCoreExecutableName(targetCore);
                        if (!allowedTargets.Contains(coreName, StringComparer.OrdinalIgnoreCase))
                        {
                            allowedTargets.Add(coreName);
                        }
                    }
                }

                string targetSummary = allowedTargets.Count > 0
                    ? string.Join(", ", allowedTargets)
                    : GetLocalizedString("Fw_NoCoreBinariesLabel", "no essential binaries found");

                string status = string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    GetLocalizedString("Fw_AllowedEssentialsFormat", "Allowed essentials: DNS (53/853/443), DHCP (v4/v6), ICMP (ping), NCSI, {0}. System stack and ProxyControl/cores are permitted; browsers and other apps require an explicit rule or AllowOutgoing mode."),
                    targetSummary);

                IReadOnlyList<string>? missing = _missingEssentialBinariesProvider?.Invoke();
                if (missing != null && missing.Count > 0)
                {
                    status += string.Format(
                        System.Globalization.CultureInfo.CurrentUICulture,
                        GetLocalizedString("Fw_MissingBinariesSuffixFormat", " (missing: {0})"),
                        string.Join(", ", missing));
                }

                LastActionStatus = status;
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            ProxyControl.Services.AppLoggerService.Instance.Debug("FirewallMonitor", "Allow essentials cancelled.");
        }
        catch (Exception ex)
        {
            string safeMessage = ProxyControl.Diagnostics.SecretSanitizer.Sanitize(ex.Message);
            ProxyControl.Services.AppLoggerService.Instance.Warning("FirewallMonitor", $"Failed to allow essentials: {safeMessage}");
            LastActionStatus = string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                GetLocalizedString("Fw_AllowEssentialsFailedFormat", "Failed to allow essentials: {0}"),
                safeMessage);
        }
        finally
        {
            ExitBusy();
        }
    }
    public ICommand BlockForeverCommand { get; }
    public ICommand HideProcessCommand { get; }
    public ICommand UnhideProcessCommand { get; }
    public ICommand ClearHiddenProcessesCommand { get; }
    public ICommand ClearCommand { get; }
    public ICommand RefreshCommand { get; }
    public ICommand DeleteRuleCommand { get; }
    public ICommand AddBlockedAppCommand { get; }
    public ICommand RemoveBlockedAppCommand { get; }
    public ICommand AcceptNewHashCommand { get; }
    public ICommand EnableFirewallServiceCommand { get; }
    public ICommand OpenLogsFolderCommand { get; }
    public ICommand ExportHistoryCommand { get; }

    internal Task ExecuteOpenLogsFolderAsync(CancellationToken cancellationToken = default) =>
        ExecuteActionWithStatusAsync(
            async ct =>
            {
                if (_openLogsFolderCallback == null) return null;
                await _openLogsFolderCallback(ct);
                return GetLocalizedString("Fw_LogsFolderOpenedFormat", "Opened firewall logs folder.");
            },
            "Open logs folder",
            "Fw_OpenLogsFolderErrorFormat",
            "Failed to open logs folder: {0}",
            cancellationToken);

    internal Task ExecuteExportHistoryAsync(CancellationToken cancellationToken = default) =>
        ExecuteActionWithStatusAsync(
            async ct =>
            {
                if (_exportHistoryCallback == null) return null;
                string? exportedPath = await _exportHistoryCallback(ct);
                return string.IsNullOrWhiteSpace(exportedPath)
                    ? null
                    : string.Format(
                        System.Globalization.CultureInfo.CurrentUICulture,
                        GetLocalizedString("Fw_HistoryExportedFormat", "Firewall history exported: {0}"),
                        exportedPath);
            },
            "Export firewall history",
            "Fw_ExportHistoryErrorFormat",
            "Failed to export firewall history: {0}",
            cancellationToken);

    private async Task ExecuteActionWithStatusAsync(
        Func<CancellationToken, Task<string?>> action,
        string operationName,
        string errorFormatKey,
        string errorFallbackFormat,
        CancellationToken cancellationToken)
    {
        try
        {
            string? status = await action(cancellationToken);
            if (!string.IsNullOrWhiteSpace(status))
            {
                LastActionStatus = status!;
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            ProxyControl.Services.AppLoggerService.Instance.Debug("FirewallMonitor", $"{operationName} cancelled.");
        }
        catch (Exception ex)
        {
            string safeMessage = ProxyControl.Diagnostics.SecretSanitizer.Sanitize(ex.Message);
            ProxyControl.Services.AppLoggerService.Instance.Warning("FirewallMonitor", $"{operationName} failed: {safeMessage}");
            LastActionStatus = string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                GetLocalizedString(errorFormatKey, errorFallbackFormat),
                safeMessage);
        }
    }

    public IReadOnlyList<string> AvailableProtectionModes { get; } = new[]
    {
        "Normal",
        "Minimal",
        "BlockAll",
        "AllowOutgoing",
        "Disabled"
    };

    private CancellationTokenSource? _protectionModeApplyCts;
    private long _protectionModeApplySeq;

    internal Task? LastProtectionModeApplyTask { get; private set; }

    internal void SetSelectedProtectionModeWithoutCallback(string mode)
    {
        if (string.IsNullOrWhiteSpace(mode)) return;
        SetProperty(ref _selectedProtectionMode, mode, nameof(SelectedProtectionMode));
    }

    public string SelectedProtectionMode
    {
        get => _selectedProtectionMode;
        set
        {
            string previousMode = _selectedProtectionMode;
            if (SetProperty(ref _selectedProtectionMode, value))
            {
                LastActionStatus = string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    GetLocalizedString("Fw_ModeChangedFormat", "Firewall mode: {0}"),
                    value);
                if (_setProtectionModeCallback != null && !string.IsNullOrWhiteSpace(value))
                {
                    var nextCts = new CancellationTokenSource();
                    ProxyControl.Services.UiPolicySynchronizer.CancelAndDisposeCts(ref _protectionModeApplyCts, nextCts);
                    long seq = Interlocked.Increment(ref _protectionModeApplySeq);
                    LastProtectionModeApplyTask = ApplyProtectionModeSafeAsync(previousMode, value, seq, nextCts.Token);
                }
            }
        }
    }

    private async Task ApplyProtectionModeSafeAsync(string previousMode, string mode, long applySeq, CancellationToken cancellationToken = default)
    {
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            await _setProtectionModeCallback!(mode);
            if (applySeq == Volatile.Read(ref _protectionModeApplySeq) && !cancellationToken.IsCancellationRequested)
            {
                LastActionStatus = string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    GetLocalizedString("Fw_ModeAppliedFormat", "Firewall mode applied: {0}"),
                    mode);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            ProxyControl.Services.AppLoggerService.Instance.Debug("FirewallMonitor", $"Applying mode {mode} cancelled.");
        }
        catch (Exception ex)
        {
            if (applySeq != Volatile.Read(ref _protectionModeApplySeq) || cancellationToken.IsCancellationRequested)
            {
                return;
            }
            SetSelectedProtectionModeWithoutCallback(previousMode);
            string safeMessage = ProxyControl.Diagnostics.SecretSanitizer.Sanitize(ex.Message);
            ProxyControl.Services.AppLoggerService.Instance.Warning("FirewallMonitor", $"Error applying mode {mode}: {safeMessage}");
            LastActionStatus = string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                GetLocalizedString("Fw_ModeApplyErrorFormat", "Error applying mode {0}: {1}"),
                mode,
                safeMessage);
        }
    }

    public void UpdateFirewallServiceStatus(bool isRunning, string statusText)
    {
        IsFirewallServiceRunning = isRunning;
        FirewallServiceStatusText = statusText ?? string.Empty;
    }

    public void EnqueueEvent(FirewallMonitorEvent evt)
    {
        if (evt == null || IsBeforeUiClear(evt)) return;
        _pendingEvents.Enqueue(evt);
        int count = Interlocked.Increment(ref _pendingEventCount);
        while (count > MaxPendingQueuedEvents && _pendingEvents.TryDequeue(out _))
        {
            count = Interlocked.Decrement(ref _pendingEventCount);
        }
    }

    public void EnqueueEvents(IEnumerable<FirewallMonitorEvent> events)
    {
        if (events == null) return;
        foreach (var evt in events)
        {
            EnqueueEvent(evt);
        }
    }

    public void EnqueueNewOsConnections(IEnumerable<FirewallMonitorEvent> osConnections)
    {
        if (osConnections == null) return;
        var batch = osConnections.Where(e => e != null && !IsBeforeUiClear(e)).ToList();
        if (batch.Count > 0)
        {
            _pendingOsConnectionsBatches.Enqueue(batch);
        }
    }

    public void EnqueueWfpEventsSnapshot(IEnumerable<FirewallMonitorEvent> wfpEvents)
    {
        var snapshot = wfpEvents?.Where(e => e != null && !IsBeforeUiClear(e)).ToList() ?? new List<FirewallMonitorEvent>();
        Interlocked.Exchange(ref _pendingWfpSnapshot, snapshot);
    }

    public void SetUiUpdatesPaused(bool isPaused)
    {
        if (_isUiUpdatesPaused == isPaused) return;
        _isUiUpdatesPaused = isPaused;
        if (!isPaused)
        {
            FlushPendingEvents();
            if (_hasPendingFilterRefresh)
            {
                _hasPendingFilterRefresh = false;
                RefreshFilter();
            }
        }
    }

    public int FlushPendingEvents()
    {
        int processed = 0;
        bool changed = false;

        while (_pendingEvents.TryDequeue(out var evt))
        {
            Interlocked.Decrement(ref _pendingEventCount);
            AddStreamEvent(evt);
            processed++;
            changed = true;
        }

        IReadOnlyList<FirewallMonitorEvent>? latestOsBatch = null;
        while (_pendingOsConnectionsBatches.TryDequeue(out var osBatch))
        {
            if (osBatch != null)
            {
                processed += osBatch.Count;
                latestOsBatch = osBatch;
            }
        }

        if (latestOsBatch != null)
        {
            var currentActiveKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var evt in latestOsBatch)
            {
                var key = $"{evt.ProcessName}|{evt.Destination}|{evt.Port}";
                currentActiveKeys.Add(key);
                if (!_seenOsConnectionKeys.Contains(key))
                {
                    AddStreamEvent(evt);
                    changed = true;
                }
            }

            foreach (var existing in _streamEvents.GetRawOldestFirst())
            {
                if (!existing.IsActiveConnection) continue;
                var existingKey = $"{existing.ProcessName}|{existing.Destination}|{existing.Port}";
                if (!currentActiveKeys.Contains(existingKey))
                {
                    existing.IsActiveConnection = false;
                    _filterStateVersion++;
                    changed = true;
                }
            }

            foreach (var existing in _streamEvents.GetAggregatedOldestFirst())
            {
                if (!existing.IsActiveConnection) continue;
                var existingKey = $"{existing.ProcessName}|{existing.Destination}|{existing.Port}";
                if (!currentActiveKeys.Contains(existingKey))
                {
                    existing.IsActiveConnection = false;
                    _filterStateVersion++;
                    changed = true;
                }
            }

            _seenOsConnectionKeys.Clear();
            _seenOsConnectionKeys.UnionWith(currentActiveKeys);
        }

        var wfpSnapshot = Interlocked.Exchange(ref _pendingWfpSnapshot, null);
        if (wfpSnapshot != null)
        {
            wfpSnapshot = wfpSnapshot.Where(e => e != null && !IsBeforeUiClear(e)).ToList();
        }
        if (wfpSnapshot != null && !AreMonitorSnapshotsEqual(_wfpSnapshotEvents, wfpSnapshot))
        {
            _wfpSnapshotEvents.Clear();
            _wfpSnapshotEvents.AddRange(wfpSnapshot);
            _filterStateVersion++;
            changed = true;
        }

        if (changed)
        {
            _hasPendingFilterRefresh = true;
            if (_isScrollPaused)
            {
                HasPendingNewEvents = true;
            }
        }

        if (!_isUiUpdatesPaused && !_isScrollPaused && _hasPendingFilterRefresh)
        {
            _hasPendingFilterRefresh = false;
            HasPendingNewEvents = false;
            RefreshFilter();
        }

        return processed;
    }

    public void IngestEvent(FirewallMonitorEvent evt)
    {
        if (evt == null || IsBeforeUiClear(evt)) return;
        AddStreamEvent(evt);
        RefreshFilterOrDefer();
    }

    public void IngestNewOsConnections(IEnumerable<FirewallMonitorEvent> osConnections)
    {
        if (osConnections == null) return;
        bool added = false;
        foreach (var evt in osConnections)
        {
            if (evt == null || IsBeforeUiClear(evt)) continue;
            var key = $"{evt.ProcessName}|{evt.Destination}|{evt.Port}";
            if (_seenOsConnectionKeys.Count >= 4096)
            {
                _seenOsConnectionKeys.Clear();
            }
            if (_seenOsConnectionKeys.Add(key))
            {
                AddStreamEvent(evt);
                added = true;
            }
        }

        if (added)
        {
            RefreshFilterOrDefer();
        }
    }

    public void ReplaceWfpEvents(IEnumerable<FirewallMonitorEvent> wfpEvents)
    {
        var next = wfpEvents?.Where(e => e != null && !IsBeforeUiClear(e)).ToList() ?? new List<FirewallMonitorEvent>();
        if (AreMonitorSnapshotsEqual(_wfpSnapshotEvents, next))
        {
            return;
        }

        _wfpSnapshotEvents.Clear();
        _wfpSnapshotEvents.AddRange(next);
        _filterStateVersion++;
        RefreshFilterOrDefer();
    }

    public void ClearEvents()
    {
        DateTimeOffset clearedAt = DateTimeOffset.UtcNow;
        _uiClearedAfterUtc = clearedAt;
        SaveUiClearedAfterUtc(clearedAt);
        while (_pendingEvents.TryDequeue(out _))
        {
            Interlocked.Decrement(ref _pendingEventCount);
        }
        while (_pendingOsConnectionsBatches.TryDequeue(out _)) { }
        Interlocked.Exchange(ref _pendingWfpSnapshot, null);
        _streamEvents.Clear();
        _wfpSnapshotEvents.Clear();
        _seenOsConnectionKeys.Clear();
        _hasPendingFilterRefresh = false;
        _filterStateVersion++;
        _lastRefreshedFilterVersion = _filterStateVersion;
        _filteredEvents.Clear();
    }

    private void AddStreamEvent(FirewallMonitorEvent evt)
    {
        if (IsBeforeUiClear(evt)) return;
        _streamEvents.Add(evt);
        _filterStateVersion++;
    }

    private static bool AreMonitorSnapshotsEqual(IReadOnlyList<FirewallMonitorEvent> current, IReadOnlyList<FirewallMonitorEvent> candidate)
    {
        if (ReferenceEquals(current, candidate)) return true;
        if (current.Count != candidate.Count) return false;
        for (int i = 0; i < current.Count; i++)
        {
            var a = current[i];
            var b = candidate[i];
            if (a.Port != b.Port
                || a.Transport != b.Transport
                || a.Direction != b.Direction
                || a.Decision != b.Decision
                || a.TimestampUtc != b.TimestampUtc
                || !string.Equals(a.ProcessName, b.ProcessName, StringComparison.OrdinalIgnoreCase)
                || !string.Equals(a.Destination, b.Destination, StringComparison.OrdinalIgnoreCase)
                || !string.Equals(a.RuleIdOrReason, b.RuleIdOrReason, StringComparison.Ordinal))
            {
                return false;
            }
        }
        return true;
    }

    private static void MergeMonitorEvents(FirewallMonitorEvent target, FirewallMonitorEvent incoming)
    {
        target.RepeatCount += Math.Max(1, incoming.RepeatCount);
        if (incoming.TimestampUtc >= target.TimestampUtc)
        {
            target.TimestampUtc = incoming.TimestampUtc;
            if (!string.IsNullOrWhiteSpace(incoming.RuleIdOrReason))
            {
                target.RuleIdOrReason = incoming.RuleIdOrReason;
            }
        }
        if (target.AppIcon == null && incoming.AppIcon != null)
        {
            target.AppIcon = incoming.AppIcon;
        }
        if (string.IsNullOrWhiteSpace(target.ProcessPath) && !string.IsNullOrWhiteSpace(incoming.ProcessPath))
        {
            target.ProcessPath = incoming.ProcessPath;
        }
        if (string.IsNullOrWhiteSpace(target.ResolvedDomain) && !string.IsNullOrWhiteSpace(incoming.ResolvedDomain))
        {
            target.ResolvedDomain = incoming.ResolvedDomain;
            target.IsExactForwardDomain = incoming.IsExactForwardDomain;
        }
        if (incoming.IsActiveConnection)
        {
            target.IsActiveConnection = true;
        }
    }

    private void RefreshFilterOrDefer()
    {
        if (_isUiUpdatesPaused)
        {
            _hasPendingFilterRefresh = true;
            return;
        }
        _hasPendingFilterRefresh = false;
        RefreshFilter();
    }

    private async Task OpenPresetModalSafeAsync(object? parameter, OneClickRuleActionKind? actionKind)
    {
        if (parameter is not FirewallMonitorEvent evt) return;
        try
        {
            await OpenPresetModalAsync(evt, actionKind);
        }
        catch (Exception ex)
        {
            string safe = ProxyControl.Diagnostics.SecretSanitizer.Sanitize(ex.Message);
            ProxyControl.Services.AppLoggerService.Instance.Warning("FirewallMonitor", $"Failed to open preset modal: {safe}");
            LastActionStatus = safe;
        }
    }

    public async Task OpenPresetModalAsync(
        FirewallMonitorEvent evt,
        OneClickRuleActionKind? actionKind = null,
        CancellationToken cancellationToken = default)
    {
        if (evt == null) return;

        IReadOnlyList<MonitorPresetProxyProfileOption> profiles =
            await _ruleApplier.GetAvailableProxyProfilesAsync(cancellationToken);
        string? defaultProfileId =
            await _ruleApplier.GetDefaultProxyProfileIdAsync(cancellationToken);

        string resolvedProcess = string.IsNullOrWhiteSpace(evt.ProcessName)
            || string.Equals(evt.ProcessName, "System", StringComparison.OrdinalIgnoreCase)
            || string.Equals(evt.ProcessName, "Unknown", StringComparison.OrdinalIgnoreCase)
            ? "*"
            : (ResolveProcessPath(evt.ProcessName, evt.ProcessPath) ?? evt.ProcessName.Trim());

        OneClickRuleActionKind effectivePreset = actionKind ?? (evt.IsBlocked
            ? (evt.Transport == MonitorTransport.Proxy || !string.IsNullOrWhiteSpace(defaultProfileId)
                ? OneClickRuleActionKind.AllowDomainProxy
                : OneClickRuleActionKind.AllowDomainDirect)
            : OneClickRuleActionKind.BlockForeverOverlay);

        bool isAppWide = effectivePreset is OneClickRuleActionKind.AllowAppProxy
            or OneClickRuleActionKind.AllowAppDirect
            or OneClickRuleActionKind.AllowLanOnly;

        string preferredDest = (evt.PreferredRuleDestination ?? string.Empty).Trim();
        string dest = isAppWide
            ? "*"
            : effectivePreset is OneClickRuleActionKind.AllowWildcardDomainProxy or OneClickRuleActionKind.AllowWildcardDomainDirect
                ? ToWildcardDomain(preferredDest)
                : preferredDest;
        if (string.IsNullOrWhiteSpace(dest)) dest = "*";

        bool isBlock = effectivePreset == OneClickRuleActionKind.BlockForeverOverlay;
        bool isLanOnly = effectivePreset == OneClickRuleActionKind.AllowLanOnly;
        bool isProxy = effectivePreset is OneClickRuleActionKind.AllowDomainProxy
            or OneClickRuleActionKind.AllowWildcardDomainProxy
            or OneClickRuleActionKind.AllowAppProxy;

        string directionText = evt.Direction.ToString();

        void ApplyToUi()
        {
            _availablePresetProxyProfiles.ReplaceAll(profiles);
            PresetProcessName = resolvedProcess;
            PresetDestination = dest;
            PresetCreateFirewallRule = true;
            PresetFirewallAction = isBlock ? "Block" : (isLanOnly ? "LanOnly" : "Allow");
            PresetFirewallDirection = directionText;
            PresetCreateProxyRule = !isBlock && !isLanOnly;
            PresetProxyAction = isBlock ? "Block" : (isProxy ? "Proxy" : "Direct");
            PresetProxyDirection = directionText;
            PresetSelectedProxyProfileId = !string.IsNullOrWhiteSpace(defaultProfileId)
                ? defaultProfileId
                : profiles.FirstOrDefault()?.ProfileId;
            PresetExpirationMode = RuleExpirationMode.Permanent;
            PresetValidationError = string.Empty;
            IsPresetModalVisible = true;
        }

        var app = System.Windows.Application.Current;
        if (app?.Dispatcher != null && !app.Dispatcher.CheckAccess())
        {
            await app.Dispatcher.InvokeAsync(ApplyToUi);
        }
        else
        {
            ApplyToUi();
        }
    }

    private async Task ConfirmPresetModalSafeAsync()
    {
        try
        {
            await ConfirmPresetModalAsync();
        }
        catch (Exception ex)
        {
            string safe = ProxyControl.Diagnostics.SecretSanitizer.Sanitize(ex.Message);
            ProxyControl.Services.AppLoggerService.Instance.Warning("FirewallMonitor", $"ConfirmPresetModal failed: {safe}");
            ReportPresetValidationError(safe);
        }
    }

    public async Task ConfirmPresetModalAsync(CancellationToken cancellationToken = default)
    {
        if (IsPresetModalBusy)
        {
            return;
        }

        IsPresetModalBusy = true;
        PresetValidationError = string.Empty;
        try
        {
            if (!PresetCreateFirewallRule && !PresetCreateProxyRule)
            {
                ReportPresetValidationError(GetLocalizedString(
                    "Fw_PresetModalSelectCheckpointError",
                    "Select at least one checkpoint: FireWall (КПП 1) or Proxy (КПП 2)."));
                return;
            }

            if (PresetCreateFirewallRule
                && string.Equals(PresetFirewallAction, "LanOnly", StringComparison.OrdinalIgnoreCase)
                && !IsValidPresetLanOnlyPattern(PresetDestination))
            {
                ReportPresetValidationError(GetLocalizedString(
                    "Modal_LanOnlyInvalidHostMessage",
                    "LAN-only rule cannot target a public IP or overly broad subnet. Enter '*', a local IP/CIDR, or a local domain."));
                return;
            }

            if (PresetCreateProxyRule
                && string.Equals(PresetProxyAction, "Proxy", StringComparison.OrdinalIgnoreCase)
                && string.IsNullOrWhiteSpace(PresetSelectedProxyProfileId))
            {
                ReportPresetValidationError(GetLocalizedString(
                    "Fw_PresetModalSelectProfileError",
                    "Select a proxy profile for the Proxy (КПП 2) rule, or switch its action to Direct / Block."));
                return;
            }

            var fwDir = Enum.TryParse<TrafficDirection>(PresetFirewallDirection, true, out var parsedFwDir)
                ? parsedFwDir
                : TrafficDirection.Both;
            var proxyDir = Enum.TryParse<TrafficDirection>(PresetProxyDirection, true, out var parsedProxyDir)
                ? parsedProxyDir
                : TrafficDirection.Both;

            var request = new MonitorPresetRuleRequest
            {
                ProcessPattern = string.IsNullOrWhiteSpace(PresetProcessName) ? "*" : PresetProcessName.Trim(),
                DestinationPattern = string.IsNullOrWhiteSpace(PresetDestination) ? "*" : PresetDestination.Trim(),
                CreateFirewallRule = PresetCreateFirewallRule,
                FirewallAction = PresetFirewallAction,
                FirewallDirection = fwDir,
                InheritToChildren = PresetInheritToChildren,
                ExpirationMode = PresetExpirationMode,
                ExpiresAtUtc = ComputeExpiresAtUtc(PresetExpirationMode),
                CreateProxyRule = PresetCreateProxyRule,
                ProxyAction = PresetProxyAction,
                ProxyProfileId = PresetSelectedProxyProfileId,
                ProxyDirection = proxyDir
            };

            try
            {
                await _ruleApplier.ApplyPresetAsync(request, cancellationToken);
                await LoadActiveRulesAsync(cancellationToken);

                void CloseAndReport()
                {
                    PresetValidationError = string.Empty;
                    IsPresetModalVisible = false;
                    string localizedFwAction = GetLocalizedString("Loc_Val_" + request.FirewallAction, request.FirewallAction);
                    string localizedProxyAction = GetLocalizedString("Loc_Val_" + request.ProxyAction, request.ProxyAction);
                    string summary = (request.CreateFirewallRule, request.CreateProxyRule) switch
                    {
                        (true, true) => string.Format(
                            System.Globalization.CultureInfo.CurrentUICulture,
                            GetLocalizedString("Fw_PresetAppliedBothFormat", "Created FireWall ({0}) + Proxy ({1}) rules for {2}"),
                            localizedFwAction,
                            localizedProxyAction,
                            request.DestinationPattern),
                        (true, false) => string.Format(
                            System.Globalization.CultureInfo.CurrentUICulture,
                            GetLocalizedString("Fw_PresetAppliedFwOnlyFormat", "Created FireWall ({0}) rule for {1}"),
                            localizedFwAction,
                            request.DestinationPattern),
                        _ => string.Format(
                            System.Globalization.CultureInfo.CurrentUICulture,
                            GetLocalizedString("Fw_PresetAppliedProxyOnlyFormat", "Created Proxy ({0}) rule for {1}"),
                            localizedProxyAction,
                            request.DestinationPattern)
                    };
                    LastActionStatus = summary;
                }

                var app = System.Windows.Application.Current;
                if (app?.Dispatcher != null && !app.Dispatcher.CheckAccess())
                {
                    await app.Dispatcher.InvokeAsync(CloseAndReport);
                }
                else
                {
                    CloseAndReport();
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                ProxyControl.Services.AppLoggerService.Instance.Debug("FirewallMonitor", "Preset rule apply cancelled.");
            }
            catch (Exception ex)
            {
                string safeMessage = ProxyControl.Diagnostics.SecretSanitizer.Sanitize(ex.Message);
                ProxyControl.Services.AppLoggerService.Instance.Warning("FirewallMonitor", $"Failed to apply preset: {safeMessage}");
                ReportPresetValidationError(safeMessage);
            }
        }
        finally
        {
            IsPresetModalBusy = false;
        }
    }

    internal static string GetLocalizedStringPublic(string key, string fallback) =>
        GetLocalizedString(key, fallback);

    private void ReportPresetValidationError(string message)
    {
        RunOnUi(() =>
        {
            PresetValidationError = message;
            LastActionStatus = message;
        });
        _reportErrorCallback?.Invoke(
            GetLocalizedString("MainVm_FirewallRuleErrorTitle", "Firewall Rule Error"),
            message);
    }

    private static bool IsValidPresetLanOnlyPattern(string? rawPattern) =>
        ProxyControl.Services.UiPolicySynchronizer.IsValidLanOnlyPattern(rawPattern);

    public async Task ApplyOneClickActionAsync(
        FirewallMonitorEvent evt,
        OneClickRuleActionKind actionKind,
        CancellationToken cancellationToken = default)
    {
        if (evt == null) return;
        if (!TryEnterBusy()) return;

        try
        {
            string preferredDest = (evt.PreferredRuleDestination ?? string.Empty).Trim();
            var domainPattern = actionKind is OneClickRuleActionKind.AllowWildcardDomainProxy
                or OneClickRuleActionKind.AllowWildcardDomainDirect
                ? ToWildcardDomain(preferredDest)
                : preferredDest;

            var request = new FirewallMonitorRuleRequest
            {
                ActionKind = actionKind,
                ProcessName = evt.ProcessName,
                ProcessPath = evt.ProcessPath,
                DomainPattern = domainPattern,
                Port = evt.Port,
                Direction = evt.Direction
            };

            await _ruleApplier.ApplyRuleAsync(request, cancellationToken);
            string localizedAction = GetLocalizedString("Loc_Val_" + actionKind, actionKind.ToString());
            string appliedFormat = GetLocalizedString("Fw_RuleAppliedStatusFormat", "{0}: {1}");
            RunOnUi(() => LastActionStatus = string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                appliedFormat,
                localizedAction,
                !string.IsNullOrWhiteSpace(domainPattern) ? domainPattern : evt.ProcessName));
            await LoadActiveRulesAsync(cancellationToken);
        }
        finally
        {
            ExitBusy();
        }
    }

    public void ApplyFirewallDiagnostics(IReadOnlyList<WfpRuleDiagnostic>? diagnostics)
    {
        if (diagnostics == null)
        {
            return;
        }

        var skipped = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var skippedSummaries = new List<string>();
        var skippedDetails = new List<SkippedFirewallRuleDetail>();
        foreach (WfpRuleDiagnostic diag in diagnostics)
        {
            if (diag == null || !SkippedUserRuleDiagnosticCodes.Contains(diag.Code))
            {
                continue;
            }

            string reason = string.IsNullOrWhiteSpace(diag.Message) ? diag.Code : diag.Message;
            if (!string.IsNullOrWhiteSpace(diag.RuleId))
            {
                skipped[diag.RuleId] = reason;
            }

            ActiveRuleItem? matchedRule = !string.IsNullOrWhiteSpace(diag.RuleId)
                ? _allActiveRules.FirstOrDefault(r => string.Equals(r.RuleId, diag.RuleId, StringComparison.OrdinalIgnoreCase))
                : null;

            string ruleDisplay = matchedRule != null
                ? $"{matchedRule.ScopeDisplay} → {matchedRule.Pattern}"
                : (string.IsNullOrWhiteSpace(diag.RuleId) ? diag.Code : diag.RuleId);
            string target = matchedRule != null
                ? (!string.IsNullOrWhiteSpace(matchedRule.Scope) && matchedRule.Scope != "*" ? matchedRule.Scope : matchedRule.Pattern)
                : (string.IsNullOrWhiteSpace(diag.RuleId) ? "—" : diag.RuleId);
            string humanExplanation = diag.Code switch
            {
                var c when string.Equals(c, "UserAppRuleSkippedInvalidPath", StringComparison.OrdinalIgnoreCase) =>
                    GetLocalizedString("Hub_Fw_Skipped_Reason_InvalidPath", "Путь к файлу программы указан неверно, файл не найден на диске или недоступен."),
                var c when string.Equals(c, "UserRuleDomainOnlySkippedInWfp", StringComparison.OrdinalIgnoreCase) =>
                    GetLocalizedString("Hub_Fw_Skipped_Reason_DomainOnly", "В правиле указан только домен без программы. WFP работает на уровне приложений и IP-адресов."),
                var c when string.Equals(c, "ExecutableHashMismatch", StringComparison.OrdinalIgnoreCase) =>
                    GetLocalizedString("Fw_HashStatus_Mismatch", "Хэш исполняемого файла не совпадает с сохранённым SHA-256 — правило временно не применяется в WFP."),
                _ when reason.Contains("proxy", StringComparison.OrdinalIgnoreCase) =>
                    GetLocalizedString("Hub_Fw_Skipped_Reason_NoProxy", "Правило требует активный прокси-узел, но подходящий прокси не настроен."),
                _ => GetLocalizedString("Hub_Fw_Skipped_Reason_Generic", "Не удалось скомпилировать это правило в корректный фильтр WFP.")
            };

            skippedDetails.Add(new SkippedFirewallRuleDetail(
                diag.RuleId ?? string.Empty,
                diag.Code ?? string.Empty,
                ruleDisplay,
                target,
                reason,
                humanExplanation));

            skippedSummaries.Add(string.IsNullOrWhiteSpace(diag.RuleId) ? diag.Code : diag.RuleId);
        }

        RunOnUi(() =>
        {
            _wfpSkipReasonsByRuleId.Clear();
            foreach (var kv in skipped)
            {
                _wfpSkipReasonsByRuleId[kv.Key] = kv.Value;
            }

            SkippedFirewallRules.Clear();
            foreach (var detail in skippedDetails)
            {
                SkippedFirewallRules.Add(detail);
            }
            OnPropertyChanged(nameof(HasSkippedFirewallRules));
            OnPropertyChanged(nameof(SkippedFirewallBannerText));

            ApplyWfpSkipReasonsToAllActiveRules();
            RefreshActiveRulesFilter();

            if (skippedSummaries.Count > 0)
            {
                string preview = string.Join(", ", skippedSummaries.Take(3));
                if (skippedSummaries.Count > 3)
                {
                    preview += $" +{skippedSummaries.Count - 3}";
                }

                string msg = $"WFP пропустил правил: {skippedSummaries.Count} ({preview})";
                LastActionStatus = msg;
                NotificationRequested?.Invoke(msg);
            }
        });
    }

    private void ApplyWfpSkipReasonsToAllActiveRules()
    {
        for (int i = 0; i < _allActiveRules.Count; i++)
        {
            ActiveRuleItem item = _allActiveRules[i];
            if (_wfpSkipReasonsByRuleId.TryGetValue(item.RuleId, out string? reason))
            {
                if (!item.IsSkippedInWfp || !string.Equals(item.WfpSkipReason, reason, StringComparison.Ordinal))
                {
                    _allActiveRules[i] = item.WithWfpSkip(true, reason);
                }
            }
            else if (item.IsSkippedInWfp)
            {
                _allActiveRules[i] = item.WithWfpSkip(false, string.Empty);
            }
        }
    }

    internal async Task ExecuteVerifyAllHashesAsync(CancellationToken cancellationToken = default)
    {
        if (!TryEnterBusy()) return;

        try
        {
            await Task.Run(() => ExecutableHashHelper.ClearCache(), cancellationToken).ConfigureAwait(false);
            await LoadActiveRulesAsync(cancellationToken).ConfigureAwait(false);

            int total = 0;
            int okCount = 0;
            int changedCount = 0;
            int missingCount = 0;

            RunOnUi(() =>
            {
                foreach (ActiveRuleItem item in _allActiveRules)
                {
                    switch (item.HashStatus)
                    {
                        case FirewallRuleHashStatus.Valid:
                            total++;
                            okCount++;
                            break;
                        case FirewallRuleHashStatus.Mismatch:
                        case FirewallRuleHashStatus.PendingCapture:
                            total++;
                            changedCount++;
                            break;
                        case FirewallRuleHashStatus.MissingFile:
                            total++;
                            missingCount++;
                            break;
                    }
                }

                string summary = $"Проверено {total} правил: {okCount} ОК, {changedCount} изменён, {missingCount} не найден";
                LastActionStatus = summary;
                NotificationRequested?.Invoke(summary);
            });
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            ProxyControl.Services.AppLoggerService.Instance.Debug("FirewallMonitor", "Verify all hashes cancelled.");
        }
        catch (Exception ex)
        {
            string safeMessage = ProxyControl.Diagnostics.SecretSanitizer.Sanitize(ex.Message);
            ProxyControl.Services.AppLoggerService.Instance.Warning("FirewallMonitor", $"Error verifying hashes: {safeMessage}");
            RunOnUi(() => LastActionStatus = safeMessage);
        }
        finally
        {
            ExitBusy();
        }
    }

    public async Task LoadActiveRulesAsync(CancellationToken cancellationToken = default)
    {
        var rules = await _ruleApplier.GetActiveRulesAsync(cancellationToken).ConfigureAwait(false);
        var app = System.Windows.Application.Current;
        if (app?.Dispatcher != null && !app.Dispatcher.CheckAccess())
        {
            await app.Dispatcher.InvokeAsync(() =>
            {
                _allActiveRules.Clear();
                _allActiveRules.AddRange(rules);
                ApplyWfpSkipReasonsToAllActiveRules();
                RefreshActiveRulesFilter();
            });
        }
        else
        {
            _allActiveRules.Clear();
            _allActiveRules.AddRange(rules);
            ApplyWfpSkipReasonsToAllActiveRules();
            RefreshActiveRulesFilter();
        }
    }

    public async Task UpdateRuleDirectionAsync(
        ActiveRuleItem? rule,
        string? direction,
        CancellationToken cancellationToken = default)
    {
        if (rule == null || string.IsNullOrWhiteSpace(direction) || string.Equals(rule.Direction, direction, StringComparison.OrdinalIgnoreCase)) return;
        if (!TryEnterBusy()) return;

        try
        {
            try
            {
                await _ruleApplier.UpdateRuleDirectionAsync(rule.RuleId, direction, cancellationToken);
                string localizedDirection = GetLocalizedString("Loc_Val_" + direction, direction);
                string updatedFormat = GetLocalizedString("Fw_RuleDirectionUpdatedFormat", "{0}: {1}");
                LastActionStatus = string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    updatedFormat,
                    rule.Pattern,
                    localizedDirection);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                ProxyControl.Services.AppLoggerService.Instance.Warning(
                    "FirewallMonitor",
                    $"Failed to update rule direction ({rule.RuleId}): {ex.Message}");
                string format = GetLocalizedString(
                    "Fw_RuleDirectionUpdateFailedFormat",
                    "Failed to update rule direction: {0}");
                LastActionStatus = string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    format,
                    ex.Message);
            }

            await LoadActiveRulesAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            ExitBusy();
        }
    }

    public async Task<bool> UpdateRuleActionAsync(
        ActiveRuleItem? item,
        string? newAction,
        CancellationToken cancellationToken = default)
    {
        if (item == null || string.IsNullOrWhiteSpace(newAction)) return false;
        if (item.IsProxySynced)
        {
            LastActionStatus = GetLocalizedString(
                "Fw_ProxySyncedReadOnly",
                "Proxy-synced rules are edited in the Rules tab.");
            return false;
        }

        string? normalizedAction = newAction.Trim().ToLowerInvariant() switch
        {
            "block" => "Block",
            "lanonly" => "LanOnly",
            "allow" or "direct" => "Allow",
            _ => null
        };
        if (normalizedAction == null || string.Equals(item.ActionDisplay, normalizedAction, StringComparison.OrdinalIgnoreCase))
            return false;

        if (!TryEnterBusy()) return false;

        bool updated = false;
        try
        {
            try
            {
                await _ruleApplier.UpdateRuleActionAsync(item.RuleId, normalizedAction, cancellationToken);
                string localizedAction = GetLocalizedString("Loc_Val_" + normalizedAction, normalizedAction);
                string updatedFormat = GetLocalizedString("Fw_RuleActionUpdatedFormat", "{0}: {1}");
                LastActionStatus = string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    updatedFormat,
                    item.Pattern,
                    localizedAction);
                updated = true;
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                ProxyControl.Services.AppLoggerService.Instance.Warning(
                    "FirewallMonitor",
                    $"Failed to update rule action ({item.RuleId}): {ex.Message}");
                string format = GetLocalizedString(
                    "Fw_RuleActionUpdateFailedFormat",
                    "Failed to update rule action: {0}");
                LastActionStatus = string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    format,
                    ex.Message);
            }

            await LoadActiveRulesAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            ExitBusy();
        }

        return updated;
    }

    public async Task UpdateRuleEnabledAsync(
        string ruleId,
        bool isEnabled,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(ruleId)) return;

        ActiveRuleItem? existing = _allActiveRules.FirstOrDefault(r => string.Equals(r.RuleId, ruleId, StringComparison.Ordinal));
        if (existing != null && existing.IsEnabled == isEnabled) return;

        if (!TryEnterBusy()) return;

        try
        {
            try
            {
                await _ruleApplier.UpdateRuleEnabledAsync(ruleId, isEnabled, cancellationToken);
                string localizedState = isEnabled
                    ? GetLocalizedString("Loc_Val_Enabled", "Enabled")
                    : GetLocalizedString("Loc_Val_Disabled", "Disabled");
                string updatedFormat = GetLocalizedString("Fw_RuleEnabledUpdatedFormat", "{0}: {1}");
                LastActionStatus = string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    updatedFormat,
                    existing?.Pattern ?? ruleId,
                    localizedState);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                ProxyControl.Services.AppLoggerService.Instance.Warning(
                    "FirewallMonitor",
                    $"Failed to update rule state ({ruleId}): {ex.Message}");
                string format = GetLocalizedString(
                    "Fw_RuleEnabledUpdateFailedFormat",
                    "Failed to update rule state: {0}");
                LastActionStatus = string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    format,
                    ex.Message);
            }

            await LoadActiveRulesAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            ExitBusy();
        }
    }

    private void RefreshActiveRulesFilter()
    {
        var q = _rulesSearchText.Trim();
        var actionFilter = _selectedFirewallActionFilter;
        var filtered = _allActiveRules
            .Where(r => _showProxySyncedRules || !r.IsProxySynced)
            .Where(r => string.Equals(actionFilter, "All", StringComparison.OrdinalIgnoreCase)
                || string.Equals(r.ActionDisplay, actionFilter, StringComparison.OrdinalIgnoreCase)
                || string.Equals(r.Action, actionFilter, StringComparison.OrdinalIgnoreCase))
            .Where(r => string.IsNullOrEmpty(q)
                || r.Scope.Contains(q, StringComparison.OrdinalIgnoreCase)
                || r.Pattern.Contains(q, StringComparison.OrdinalIgnoreCase)
                || r.ActionDisplay.Contains(q, StringComparison.OrdinalIgnoreCase)
                || r.Direction.Contains(q, StringComparison.OrdinalIgnoreCase))
            .ToList();

        _activeRules.ReplaceAll(filtered);

        var blocked = _allActiveRules
            .Where(r => string.Equals(r.Action, "Block", StringComparison.OrdinalIgnoreCase))
            .ToList();
        _blockedApps.ReplaceAll(blocked);
    }

    private async Task ExecuteAddBlockedAppAsync()
    {
        try
        {
            var picker = new ProxyControl.Views.ProcessPickerWindow
            {
                Owner = System.Windows.Application.Current?.MainWindow
            };
            if (picker.ShowDialog() != true || picker.SelectedProcess == null)
                return;

            var proc = picker.SelectedProcess;
            string processName = proc.ProcessName ?? string.Empty;
            string processPath = proc.FilePath ?? string.Empty;
            if (string.IsNullOrWhiteSpace(processName) && string.IsNullOrWhiteSpace(processPath))
                return;

            if (!TryEnterBusy())
                return;
            try
            {
                await _ruleApplier.ApplyRuleAsync(new FirewallMonitorRuleRequest
                {
                    ActionKind = OneClickRuleActionKind.BlockForeverOverlay,
                    ProcessName = processName,
                    ProcessPath = processPath,
                    DomainPattern = "*",
                    Direction = TrafficDirection.Both
                }).ConfigureAwait(false);

                await LoadActiveRulesAsync().ConfigureAwait(false);
            }
            finally
            {
                ExitBusy();
            }
        }
        catch (Exception ex)
        {
            LastActionStatus = ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"Failed to block app: {ex.Message}");
        }
    }

    private Task ExecuteRemoveBlockedAppAsync(object? parameter)
    {
        var target = parameter as ActiveRuleItem ?? SelectedBlockedApp;
        if (target == null)
            return Task.CompletedTask;

        return ExecuteDeleteRuleAsync(target);
    }

    private static async Task RunSafeFireAndForgetAsync(Func<Task> action, string operationName)
    {
        try
        {
            await action().ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            ProxyControl.Services.AppLoggerService.Instance.Debug("FirewallMonitor", $"{operationName} cancelled.");
        }
        catch (Exception ex)
        {
            ProxyControl.Services.AppLoggerService.Instance.Warning(
                "FirewallMonitor",
                ProxyControl.Diagnostics.SecretSanitizer.Sanitize($"{operationName} failed: {ex.Message}"));
        }
    }

    public async Task ExecuteImportProxyToFirewallAsync(CancellationToken cancellationToken = default)
    {
        if (!TryEnterBusy()) return;

        try
        {
            ProxyToFirewallImportPlan plan = await _ruleApplier.PreviewProxyToFirewallImportAsync(cancellationToken);
            string title = GetLocalizedString("Fw_ImportProxyConfirmTitle", "Import Proxy → FireWall");
            if (plan.RulesToAdd.Count == 0)
            {
                string nothingMsg = string.Format(
                    System.Globalization.CultureInfo.CurrentUICulture,
                    GetLocalizedString("Fw_ImportProxyNothingToAddFormat", "No new Proxy rules to import (duplicates skipped: {0})."),
                    plan.SkippedDuplicatesCount);
                LastActionStatus = nothingMsg;
                _reportErrorCallback?.Invoke(title, nothingMsg);
                return;
            }

            string confirmMessage = string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                GetLocalizedString(
                    "Fw_ImportProxyConfirmFormat",
                    "Add {0} allowing Proxy rule(s) (Proxy/Direct) into FireWall as Allow? Duplicates skipped: {1}. Block rules are not copied and Proxy rules stay unchanged."),
                plan.RulesToAdd.Count,
                plan.SkippedDuplicatesCount);

            if (_confirmActionCallback != null)
            {
                bool confirmed = await _confirmActionCallback(title, confirmMessage);
                if (!confirmed)
                {
                    LastActionStatus = GetLocalizedString("Fw_ImportProxyCancelled", "Proxy → FireWall import cancelled.");
                    return;
                }
            }

            ProxyToFirewallImportResult result = await _ruleApplier.ImportProxyToFirewallAsync(cancellationToken);
            await LoadActiveRulesAsync(cancellationToken);
            LastActionStatus = string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                GetLocalizedString("Fw_ImportProxyDoneFormat", "Imported {0} rule(s) from Proxy to FireWall ({1} duplicate(s) skipped)."),
                result.AddedCount,
                result.SkippedDuplicatesCount);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            ProxyControl.Services.AppLoggerService.Instance.Debug("FirewallMonitor", "Proxy -> FireWall import cancelled.");
        }
        catch (Exception ex)
        {
            string safeMessage = ProxyControl.Diagnostics.SecretSanitizer.Sanitize(ex.Message);
            ProxyControl.Services.AppLoggerService.Instance.Warning("FirewallMonitor", $"Proxy -> FireWall import failed: {safeMessage}");
            LastActionStatus = string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                GetLocalizedString("Fw_ImportProxyFailedFormat", "Proxy → FireWall import failed: {0}"),
                safeMessage);
        }
        finally
        {
            ExitBusy();
        }
    }

    internal async Task ExecuteDeleteAllFirewallRulesAsync(CancellationToken cancellationToken = default)
    {
        if (!TryEnterBusy()) return;

        try
        {
            LastActionStatus = GetLocalizedString("Fw_DeletingAllRules", "Deleting all Firewall rules...");
            await _ruleApplier.DeleteAllFirewallRulesAsync(cancellationToken);
            await LoadActiveRulesAsync(cancellationToken);
            LastActionStatus = GetLocalizedString("Fw_DeletedAllRules", "Deleted all Firewall rules (Proxy rules preserved)");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            ProxyControl.Services.AppLoggerService.Instance.Debug("FirewallMonitor", "Delete all firewall rules cancelled.");
        }
        catch (Exception ex)
        {
            string safeMessage = ProxyControl.Diagnostics.SecretSanitizer.Sanitize(ex.Message);
            ProxyControl.Services.AppLoggerService.Instance.Warning("FirewallMonitor", $"Error deleting firewall rules: {safeMessage}");
            LastActionStatus = string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                GetLocalizedString("Fw_ErrorDeletingRulesFormat", "Error deleting firewall rules: {0}"),
                safeMessage);
        }
        finally
        {
            ExitBusy();
        }
    }

    internal async Task ExecuteAcceptNewHashAsync(object? parameter, CancellationToken cancellationToken = default)
    {
        if (parameter is not ActiveRuleItem rule)
            return;
        if (!TryEnterBusy()) return;

        try
        {
            await _ruleApplier.AcceptNewHashAsync(rule.RuleId, cancellationToken);
            await LoadActiveRulesAsync(cancellationToken);
            RunOnUi(() => LastActionStatus = string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                GetLocalizedString("Fw_AcceptedNewHashFormat", "SHA-256 обновлен для правила: {0}"),
                rule.ScopeDisplay));
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            ProxyControl.Services.AppLoggerService.Instance.Debug("FirewallMonitor", "Accept new hash cancelled.");
        }
        catch (Exception ex)
        {
            string safeMessage = ProxyControl.Diagnostics.SecretSanitizer.Sanitize(ex.Message);
            ProxyControl.Services.AppLoggerService.Instance.Warning("FirewallMonitor", $"Error accepting new hash for {rule.RuleId}: {safeMessage}");
            RunOnUi(() => LastActionStatus = safeMessage);
        }
        finally
        {
            ExitBusy();
        }
    }

    internal async Task ExecuteDeleteRuleAsync(object? parameter, CancellationToken cancellationToken = default)
    {
        if (parameter is not ActiveRuleItem rule)
            return;
        if (!TryEnterBusy()) return;

        try
        {
            LastActionStatus = string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                GetLocalizedString("Fw_DeletingRuleFormat", "Deleting rule {0}..."),
                rule.RuleId);
            await _ruleApplier.DeleteRuleAsync(rule.RuleId, cancellationToken);
            await LoadActiveRulesAsync(cancellationToken);
            LastActionStatus = string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                GetLocalizedString("Fw_DeletedRuleFormat", "Deleted rule: {0} ({1})"),
                rule.Pattern,
                rule.Scope);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            ProxyControl.Services.AppLoggerService.Instance.Debug("FirewallMonitor", "Delete rule cancelled.");
        }
        catch (Exception ex)
        {
            string safeMessage = ProxyControl.Diagnostics.SecretSanitizer.Sanitize(ex.Message);
            ProxyControl.Services.AppLoggerService.Instance.Warning("FirewallMonitor", $"Error deleting rule {rule.RuleId}: {safeMessage}");
            LastActionStatus = string.Format(
                System.Globalization.CultureInfo.CurrentUICulture,
                GetLocalizedString("Fw_ErrorDeletingRuleFormat", "Error deleting rule: {0}"),
                safeMessage);
        }
        finally
        {
            ExitBusy();
        }
    }

    public void HideProcess(object? parameter)
    {
        string? processName = parameter switch
        {
            FirewallMonitorEvent evt => evt.ProcessName,
            string s => s,
            null => SelectedEvent?.ProcessName,
            _ => null
        };

        if (string.IsNullOrWhiteSpace(processName)) return;
        var trimmed = processName.Trim();
        if (!_hiddenProcessSet.Add(trimmed)) return;

        _filterStateVersion++;
        SyncHiddenProcessesCollection(notifyHost: true);
        RefreshFilterOrDefer();
    }

    public void UnhideProcess(string? processName)
    {
        if (string.IsNullOrWhiteSpace(processName)) return;
        if (!_hiddenProcessSet.Remove(processName.Trim())) return;

        if (_hiddenProcessSet.Count == 0)
        {
            IsHiddenProcessesPopupOpen = false;
        }
        _filterStateVersion++;
        SyncHiddenProcessesCollection(notifyHost: true);
        RefreshFilterOrDefer();
    }

    public void ClearHiddenProcesses()
    {
        if (_hiddenProcessSet.Count == 0) return;
        _hiddenProcessSet.Clear();
        IsHiddenProcessesPopupOpen = false;
        _filterStateVersion++;
        SyncHiddenProcessesCollection(notifyHost: true);
        RefreshFilterOrDefer();
    }

    internal void SetHiddenProcessesFromHost(IEnumerable<string>? processes)
    {
        var next = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (processes != null)
        {
            foreach (var p in processes)
            {
                if (!string.IsNullOrWhiteSpace(p))
                {
                    next.Add(p.Trim());
                }
            }
        }

        if (_hiddenProcessSet.SetEquals(next)) return;

        _hiddenProcessSet.Clear();
        foreach (var p in next)
        {
            _hiddenProcessSet.Add(p);
        }

        if (_hiddenProcessSet.Count == 0)
        {
            IsHiddenProcessesPopupOpen = false;
        }
        _filterStateVersion++;
        SyncHiddenProcessesCollection(notifyHost: false);
        RefreshFilterOrDefer();
    }

    private void SyncHiddenProcessesCollection(bool notifyHost)
    {
        var ordered = _hiddenProcessSet.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToList();
        _hiddenProcesses.ReplaceAll(ordered);
        OnPropertyChanged(nameof(HasHiddenProcesses));
        OnPropertyChanged(nameof(HiddenProcessesButtonText));
        if (notifyHost)
        {
            _onHiddenProcessesChanged?.Invoke(ordered);
        }
    }

    private void RefreshFilter()
    {
        if (_filterStateVersion == _lastRefreshedFilterVersion)
        {
            return;
        }
        _lastRefreshedFilterVersion = _filterStateVersion;

        FilterRecalculationCount++;
        FirewallMonitorEvent? previousSelected = _selectedEvent;
        var query = _searchText.Trim();
        IEnumerable<FirewallMonitorEvent> source = BuildVisibleEventSource();
        var filtered = source
            .Where(e => !FeedProcessFilterHelper.MatchesHiddenProcess(_hiddenProcessSet, e.ProcessName, e.ProcessPath))
            .Where(e => !_blockedOnly || e.IsBlocked)
            .Where(e => !_networkErrorsOnly || e.IsNetworkError)
            .Where(e => !_activeOnly || e.IsActiveConnection)
            .Where(e => !_proxyOnly || e.Transport == MonitorTransport.Proxy)
            .Where(e => !_tunOnly || e.Transport == MonitorTransport.Tun)
            .Where(e => !_wfpOnly || e.Transport == MonitorTransport.Wfp)
            .Where(e => !_ignoreIpv6Events || string.IsNullOrEmpty(e.Destination) || !e.Destination.Contains(':'))
            .Where(e => !_ignoreLoopbackEvents || (!e.Destination.StartsWith("127.", StringComparison.Ordinal) && !string.Equals(e.Destination, "::1", StringComparison.Ordinal) && !e.Destination.StartsWith("[::1]", StringComparison.Ordinal)))
            .Where(e => !_ignoreDnsPortEvents || e.Port != 53)
            .Where(e => WfpPathAndEndpointHelper.MatchesDirectionFilter(e.Direction, _selectedDirectionFilter))
            .Where(e => string.IsNullOrEmpty(query)
                || e.ProcessName.Contains(query, StringComparison.OrdinalIgnoreCase)
                || e.Destination.Contains(query, StringComparison.OrdinalIgnoreCase)
                || e.DirectionDisplay.Contains(query, StringComparison.OrdinalIgnoreCase)
                || e.RuleIdOrReason.Contains(query, StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(e => e.TimestampUtc)
            .ToList();

        if (!AreFilteredEventsEqual(_filteredEvents, filtered))
        {
            FilteredEventsAboutToReplace?.Invoke();
            _filteredEvents.ReplaceAll(filtered);
            FilteredEventsReplaced?.Invoke();
        }

        if (previousSelected != null)
        {
            SelectedEvent = ScrollAndSelectionPreserver.FindRestoredSelection(
                filtered,
                previousSelected,
                (e, prev) =>
                    e.Transport == prev.Transport &&
                    e.Direction == prev.Direction &&
                    e.Decision == prev.Decision &&
                    e.Port == prev.Port &&
                    string.Equals(e.ProcessName, prev.ProcessName, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(e.Destination, prev.Destination, StringComparison.OrdinalIgnoreCase),
                (e, prev) => string.Equals(e.Id, prev.Id, StringComparison.Ordinal));
        }
    }

    private static bool AreFilteredEventsEqual(
        IReadOnlyList<FirewallMonitorEvent> current,
        IReadOnlyList<FirewallMonitorEvent> next)
    {
        if (current.Count != next.Count)
        {
            return false;
        }

        for (int i = 0; i < current.Count; i++)
        {
            var a = current[i];
            var b = next[i];
            if (!string.Equals(a.Id, b.Id, StringComparison.Ordinal) ||
                a.Decision != b.Decision ||
                !string.Equals(a.RuleIdOrReason, b.RuleIdOrReason, StringComparison.Ordinal) ||
                a.RepeatCount != b.RepeatCount ||
                a.IsActiveConnection != b.IsActiveConnection)
            {
                return false;
            }
        }

        return true;
    }

    private IEnumerable<FirewallMonitorEvent> BuildVisibleEventSource()
    {
        if (!_hideDuplicates)
        {
            var raw = _streamEvents.GetRawOldestFirst();
            if (_wfpSnapshotEvents.Count == 0)
                return raw;

            raw.AddRange(_wfpSnapshotEvents);
            return raw;
        }

        var stream = _streamEvents.GetAggregatedOldestFirst();
        if (_wfpSnapshotEvents.Count == 0)
            return stream;

        var combined = new Dictionary<MonitorDuplicateKey, FirewallMonitorEvent>(MonitorDuplicateKeyComparer.Instance);
        var ordered = new List<FirewallMonitorEvent>(stream.Count + _wfpSnapshotEvents.Count);
        foreach (var item in stream)
        {
            var key = MonitorDuplicateKey.From(item);
            if (!combined.ContainsKey(key))
            {
                combined[key] = item;
                ordered.Add(item);
            }
        }

        foreach (var wfp in _wfpSnapshotEvents)
        {
            var key = MonitorDuplicateKey.From(wfp);
            if (combined.TryGetValue(key, out var existing))
            {
                if (_streamEvents.TryGetAggregated(key, out var streamAgg) && ReferenceEquals(existing, streamAgg))
                {
                    var copy = existing.CloneForAggregation();
                    MergeMonitorEvents(copy, wfp);
                    combined[key] = copy;
                    int idx = ordered.IndexOf(existing);
                    if (idx >= 0) ordered[idx] = copy;
                }
                else
                {
                    MergeMonitorEvents(existing, wfp);
                }
            }
            else
            {
                var clone = wfp.CloneForAggregation();
                combined[key] = clone;
                ordered.Add(clone);
            }
        }

        return ordered;
    }

    public static string? ResolveProcessPath(string? processName, string? processPath) =>
        ProxyControl.Services.DefaultProcessCatalogService.ResolveExecutablePath(processName, processPath);

    private static string ToWildcardDomain(string destination)
    {
        if (string.IsNullOrWhiteSpace(destination))
            return string.Empty;

        var clean = destination.Trim();
        if (clean.StartsWith("*.", StringComparison.Ordinal))
            return clean;

        var parts = clean.Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 2)
        {
            return $"*.{string.Join('.', parts.Skip(parts.Length - 2))}";
        }

        return $"*.{clean}";
    }
}
