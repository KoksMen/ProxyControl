using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;
using ProxyControl.Contracts;
using pylorak.Windows.WFP;
using WfpInterop = pylorak.Windows.WFP.Interop;

namespace ProxyControl.Firewall.Service;

/// <summary>
/// Real Windows Filtering Platform (BFE) enforcer for ProxyControl NEXT.
/// Uses isolated WfpNextIds (never touches TinyWall objects), atomic WFP transactions,
/// PERSISTENT + BOOTTIME filters compiled by WfpFilterPlanCompiler, a dedicated high-priority BlockOverlay weight,
/// and live FWPM_NET_EVENT_CLASSIFY_DROP subscription for blocked attempt attribution.
/// Only instantiated when Firewall.Service runs with --enable-wfp or --cleanup-wfp (elevated Windows Service / VM).
/// </summary>
public sealed class RealWfpEnforcer : IDisposable
{
    private static readonly (Guid LayerKey, Guid SublayerKey, string Name)[] CoreLayers =
    {
        (LayerKeys.FWPM_LAYER_ALE_AUTH_CONNECT_V4, WfpNextIds.SublayerAleAuthConnectV4, "ALE_AUTH_CONNECT_V4"),
        (LayerKeys.FWPM_LAYER_ALE_AUTH_CONNECT_V6, WfpNextIds.SublayerAleAuthConnectV6, "ALE_AUTH_CONNECT_V6"),
        (LayerKeys.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, WfpNextIds.SublayerAleAuthRecvAcceptV4, "ALE_AUTH_RECV_ACCEPT_V4"),
        (LayerKeys.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, WfpNextIds.SublayerAleAuthRecvAcceptV6, "ALE_AUTH_RECV_ACCEPT_V6"),
        (LayerKeys.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4, WfpNextIds.SublayerAleResourceAssignmentV4, "ALE_RESOURCE_ASSIGNMENT_V4"),
        (LayerKeys.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6, WfpNextIds.SublayerAleResourceAssignmentV6, "ALE_RESOURCE_ASSIGNMENT_V6"),
        (LayerKeys.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4, WfpNextIds.SublayerOutboundIcmpErrorV4, "OUTBOUND_ICMP_ERROR_V4"),
        (LayerKeys.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6, WfpNextIds.SublayerOutboundIcmpErrorV6, "OUTBOUND_ICMP_ERROR_V6"),
        (LayerKeys.FWPM_LAYER_INBOUND_ICMP_ERROR_V4, WfpNextIds.SublayerInboundIcmpErrorV4, "INBOUND_ICMP_ERROR_V4"),
        (LayerKeys.FWPM_LAYER_INBOUND_ICMP_ERROR_V6, WfpNextIds.SublayerInboundIcmpErrorV6, "INBOUND_ICMP_ERROR_V6"),
        (LayerKeys.FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD, WfpNextIds.SublayerInboundTransportDiscardV4, "INBOUND_TRANSPORT_DISCARD_V4"),
        (LayerKeys.FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD, WfpNextIds.SublayerInboundTransportDiscardV6, "INBOUND_TRANSPORT_DISCARD_V6")
    };

    private static readonly (Guid LayerKey, Guid SublayerKey, string Name)[] OverlayLayers =
    {
        (LayerKeys.FWPM_LAYER_ALE_AUTH_CONNECT_V4, WfpNextIds.SublayerBlockOverlayV4, "BLOCK_OVERLAY_V4"),
        (LayerKeys.FWPM_LAYER_ALE_AUTH_CONNECT_V6, WfpNextIds.SublayerBlockOverlayV6, "BLOCK_OVERLAY_V6"),
        (LayerKeys.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, WfpNextIds.SublayerBlockOverlayInboundV4, "BLOCK_OVERLAY_INBOUND_V4"),
        (LayerKeys.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, WfpNextIds.SublayerBlockOverlayInboundV6, "BLOCK_OVERLAY_INBOUND_V6")
    };

    // Idempotent WFP error codes (fwpstypes.h / winerror.h)
    private const uint FWP_E_FILTER_NOT_FOUND = 0x80320003;
    private const uint FWP_E_PROVIDER_NOT_FOUND = 0x80320005;
    private const uint FWP_E_SUBLAYER_NOT_FOUND = 0x80320007;
    private const uint FWP_E_ALREADY_EXISTS = 0x80320009;

    public const int MaxNetEventQueueCapacity = 2048;

    private readonly struct RawWfpNetEvent
    {
        public RawWfpNetEvent(
            DateTimeOffset timestampUtc,
            string? appId,
            string? packageId,
            string destination,
            ushort port,
            string protocol,
            string direction,
            string reasonCode,
            ulong filterId)
        {
            TimestampUtc = timestampUtc;
            AppId = appId;
            PackageId = packageId;
            Destination = destination;
            Port = port;
            Protocol = protocol;
            Direction = direction;
            ReasonCode = reasonCode;
            FilterId = filterId;
        }

        public DateTimeOffset TimestampUtc { get; }
        public string? AppId { get; }
        public string? PackageId { get; }
        public string Destination { get; }
        public ushort Port { get; }
        public string Protocol { get; }
        public string Direction { get; }
        public string ReasonCode { get; }
        public ulong FilterId { get; }
    }

    private readonly Action<BlockedConnectionEventDto> _onBlockedEvent;
    private readonly Action<string>? _onDiagnosticLog;
    private readonly WfpFilterAttributionTracker _attributionTracker = new WfpFilterAttributionTracker();
    private readonly List<(Guid FilterKey, ulong FilterId)> _overlayFilters = new List<(Guid FilterKey, ulong FilterId)>();
    private readonly object _sync = new object();
    private readonly object _netEventQueueLock = new object();
    private readonly Queue<RawWfpNetEvent> _netEventQueue = new Queue<RawWfpNetEvent>(MaxNetEventQueueCapacity);
    private readonly SemaphoreSlim _netEventSignal = new SemaphoreSlim(0);
    private long _droppedNetEventCount;
    private long _lastDropWarningTicks;
    private bool _netEventWorkerStopping;
    private Task? _netEventWorker;
    private Engine? _engine;
    private NetEventSubscription? _netEventSub;
    private bool _disposed;

    public RealWfpEnforcer(Action<BlockedConnectionEventDto> onBlockedEvent, Action<string>? onDiagnosticLog = null)
    {
        _onBlockedEvent = onBlockedEvent ?? throw new ArgumentNullException(nameof(onBlockedEvent));
        _onDiagnosticLog = onDiagnosticLog;
    }

    private void LogWarning(string context, Exception ex)
    {
        string msg = $"[RealWfpEnforcer] {context}: {ex.GetType().Name}: {ex.Message}";
        Trace.TraceWarning(msg);
        _onDiagnosticLog?.Invoke(msg);
    }

    private void IgnoreIdempotentOrLog(Action action, uint idempotentWfpCode, string context)
    {
        try
        {
            action();
        }
        catch (WfpException ex) when (ex.ErrorCode == idempotentWfpCode)
        {
            // Expected idempotent WFP state (e.g. ALREADY_EXISTS or NOT_FOUND)
        }
        catch (Exception ex)
        {
            LogWarning(context, ex);
        }
    }

    public void EnsureInitialized()
    {
        lock (_sync)
        {
            if (_engine != null) return;

            Engine? engine = null;
            NetEventSubscription? netEventSub = null;
            try
            {
                engine = new Engine(
                    WfpNextIds.ProviderDisplayName,
                    WfpNextIds.ProviderDescription,
                    WfpInterop.FWPM_SESSION_FLAGS.None,
                    15000);

                EnsureProviderAndSublayersLocked(engine);

                StartNetEventWorkerLocked();

                try
                {
                    engine.CollectNetEvents = true;
                    netEventSub = engine.SubscribeNetEvent(OnWfpNetEvent, ex => LogWarning("NetEventCallback", ex));
                }
                catch (Exception ex)
                {
                    // NetEvent subscription requires elevation; filter enforcement still proceeds
                    LogWarning("SubscribeNetEvent", ex);
                }

                _engine = engine;
                _netEventSub = netEventSub;
                engine = null;
                netEventSub = null;
            }
            finally
            {
                netEventSub?.Dispose();
                engine?.Dispose();
            }
        }
    }

    public void ApplyCompiledPlan(WfpCompiledPlan compiled)
    {
        if (compiled == null) throw new ArgumentNullException(nameof(compiled));
        EnsureInitialized();
        lock (_sync)
        {
            if (_engine == null) throw new InvalidOperationException("WFP engine not initialized.");

            var registeredFilters = new List<(ulong FilterId, string Reason, WfpLayerKind Layer)>(compiled.Filters.Count);
            var stagedOverlays = new List<(Guid FilterKey, ulong FilterId)>();
            using (var tx = _engine.BeginTransaction())
            {
                // DeleteNextFiltersOnlyLocked enumerates all provider filters per layer key,
                // which already covers both core and overlay sublayers.
                DeleteNextFiltersOnlyLocked();

                foreach (WfpFilterSpec spec in compiled.Filters)
                {
                    try
                    {
                        RegisterFilterSpecLocked(spec, registeredFilters, stagedOverlays);
                    }
                    catch (Exception ex)
                    {
                        LogWarning($"RegisterFilterSpecLocked({spec.Name}, Layer={spec.Layer}, Weight={spec.Weight}, Proto={spec.Protocol}, RemotePort={spec.RemotePort}, LocalPort={spec.LocalPort})", ex);
                        throw new InvalidOperationException(
                            $"WFP filter registration failed for '{spec.Name}': {ex.Message}",
                            ex);
                    }
                }

                tx.Commit();
            }

            _overlayFilters.Clear();
            _overlayFilters.AddRange(stagedOverlays);
            _attributionTracker.CommitPlan(isFirewallDisabled: compiled.Filters.Count == 0, registeredFilters);
        }
    }

    public void ApplyCompiledOverlaysOnly(WfpCompiledPlan compiled)
    {
        if (compiled == null) throw new ArgumentNullException(nameof(compiled));
        EnsureInitialized();
        lock (_sync)
        {
            if (_engine == null) return;

            HashSet<ulong> deletedOverlayIds;
            var registeredOverlays = new List<(ulong FilterId, string Reason, WfpLayerKind Layer)>(compiled.Filters.Count);
            var stagedOverlays = new List<(Guid FilterKey, ulong FilterId)>();
            using (var tx = _engine.BeginTransaction())
            {
                deletedOverlayIds = DeleteOverlayFiltersOnlyLocked(clearTrackedList: false);
                foreach (WfpFilterSpec spec in compiled.Filters)
                {
                    RegisterFilterSpecLocked(spec, registeredOverlays, stagedOverlays);
                }
                tx.Commit();
            }

            _overlayFilters.Clear();
            _overlayFilters.AddRange(stagedOverlays);
            _attributionTracker.ReplaceActiveFilters(deletedOverlayIds, registeredOverlays);
        }
    }

    public void ApplyAdditionalFilters(IReadOnlyList<WfpFilterSpec> filters)
    {
        if (filters == null) throw new ArgumentNullException(nameof(filters));
        if (filters.Count == 0) return;

        EnsureInitialized();
        lock (_sync)
        {
            if (_engine == null) throw new InvalidOperationException("WFP engine not initialized.");

            var registeredFilters = new List<(ulong FilterId, string Reason, WfpLayerKind Layer)>(filters.Count);
            var stagedOverlays = new List<(Guid FilterKey, ulong FilterId)>();
            using (var tx = _engine.BeginTransaction())
            {
                foreach (WfpFilterSpec spec in filters)
                {
                    try
                    {
                        RegisterFilterSpecLocked(spec, registeredFilters, stagedOverlays);
                    }
                    catch (Exception ex)
                    {
                        LogWarning($"ApplyAdditionalFilters({spec.Name}, Layer={spec.Layer}, Weight={spec.Weight}, Proto={spec.Protocol}, RemotePort={spec.RemotePort}, LocalPort={spec.LocalPort})", ex);
                        throw new InvalidOperationException(
                            $"Incremental WFP filter registration failed for '{spec.Name}': {ex.Message}",
                            ex);
                    }
                }

                tx.Commit();
            }

            if (stagedOverlays.Count > 0)
            {
                _overlayFilters.AddRange(stagedOverlays);
            }
            _attributionTracker.AddActiveFilters(registeredFilters);
        }
    }

    public void CleanupAllNextObjects()
    {
        lock (_sync)
        {
            if (_engine == null)
            {
                _engine = new Engine(WfpNextIds.ProviderDisplayName, "Cleanup Session", WfpInterop.FWPM_SESSION_FLAGS.None, 15000);
            }

            using (var tx = _engine.BeginTransaction())
            {
                DeleteNextFiltersOnlyLocked();
                DeleteOverlayFiltersOnlyLocked();
                foreach (var layer in OverlayLayers)
                {
                    Guid sublayerKey = layer.SublayerKey;
                    IgnoreIdempotentOrLog(() => _engine.UnregisterSublayer(sublayerKey), FWP_E_SUBLAYER_NOT_FOUND, $"UnregisterSublayer({layer.Name})");
                }
                foreach (var layer in CoreLayers)
                {
                    Guid sublayerKey = layer.SublayerKey;
                    IgnoreIdempotentOrLog(() => _engine.UnregisterSublayer(sublayerKey), FWP_E_SUBLAYER_NOT_FOUND, $"UnregisterSublayer({layer.Name})");
                }
                IgnoreIdempotentOrLog(() => _engine.UnregisterProvider(WfpNextIds.ProviderKey), FWP_E_PROVIDER_NOT_FOUND, "UnregisterProvider");
                tx.Commit();
            }

            _attributionTracker.CommitPlan(isFirewallDisabled: true);
            _netEventSub?.Dispose();
            _netEventSub = null;
            _engine.Dispose();
            _engine = null;
        }
    }

    private void EnsureProviderAndSublayersLocked(Engine engine)
    {
        if (engine == null) return;
        using (var tx = engine.BeginTransaction())
        {
            var provider = new WfpInterop.FWPM_PROVIDER0
            {
                providerKey = WfpNextIds.ProviderKey,
                displayData = new WfpInterop.FWPM_DISPLAY_DATA0
                {
                    name = WfpNextIds.ProviderDisplayName,
                    description = WfpNextIds.ProviderDescription
                },
                serviceName = WfpNextIds.ServiceName,
                flags = WfpInterop.FWPM_PROVIDER_FLAGS.FWPM_PROVIDER_FLAG_PERSISTENT
            };
            IgnoreIdempotentOrLog(() => engine.RegisterProvider(ref provider), FWP_E_ALREADY_EXISTS, "RegisterProvider");

            RegisterSublayersLocked(engine, CoreLayers, (ushort)(ushort.MaxValue >> 3));
            RegisterSublayersLocked(engine, OverlayLayers, (ushort)(ushort.MaxValue >> 2));

            tx.Commit();
        }
    }

    private void RegisterSublayersLocked(Engine engine, (Guid LayerKey, Guid SublayerKey, string Name)[] layers, ushort weight)
    {
        if (engine == null) return;
        foreach (var layer in layers)
        {
            using (var sublayer = new Sublayer($"ProxyControl NEXT {layer.Name}")
            {
                Description = WfpNextIds.ProviderDescription,
                ProviderKey = WfpNextIds.ProviderKey,
                Weight = weight,
                SublayerKey = layer.SublayerKey,
                Flags = WfpInterop.FWPM_SUBLAYER_FLAGS.FWPM_SUBLAYER_FLAG_PERSISTENT
            })
            {
                IgnoreIdempotentOrLog(() => engine.RegisterSublayer(sublayer), FWP_E_ALREADY_EXISTS, $"RegisterSublayer({layer.Name})");
            }
        }
    }

    private HashSet<ulong> DeleteOverlayFiltersOnlyLocked(bool clearTrackedList = true)
    {
        var deletedIds = new HashSet<ulong>();
        if (_engine == null) return deletedIds;

        foreach ((Guid k, ulong id) in _overlayFilters)
        {
            Guid key = k;
            IgnoreIdempotentOrLog(() => _engine.UnregisterFilter(key), FWP_E_FILTER_NOT_FOUND, $"UnregisterOverlayFilter({key})");
            if (id != 0) deletedIds.Add(id);
        }
        if (clearTrackedList)
        {
            _overlayFilters.Clear();
        }

        foreach (var layer in OverlayLayers)
        {
            var keys = new List<Guid>();
            using (FilterEnumerator en = _engine.EnumerateFilters(false, WfpNextIds.ProviderKey, layer.LayerKey))
            {
                foreach (Filter? f in en)
                {
                    if (f == null) continue;
                    try
                    {
                        if (f.SublayerKey == layer.SublayerKey && f.FilterKey != Guid.Empty)
                        {
                            keys.Add(f.FilterKey);
                            if (f.FilterId != 0) deletedIds.Add(f.FilterId);
                        }
                    }
                    finally
                    {
                        f.Dispose();
                    }
                }
            }
            foreach (Guid k in keys)
            {
                Guid key = k;
                IgnoreIdempotentOrLog(() => _engine.UnregisterFilter(key), FWP_E_FILTER_NOT_FOUND, $"UnregisterEnumeratedOverlayFilter({key})");
            }
        }

        return deletedIds;
    }

    private void DeleteNextFiltersOnlyLocked()
    {
        if (_engine == null) return;
        foreach (var layer in CoreLayers)
        {
            var keys = new List<Guid>();
            using (FilterKeyEnumerator en = _engine.EnumerateFilterKeys(WfpNextIds.ProviderKey, layer.LayerKey))
            {
                foreach (Guid k in en) keys.Add(k);
            }
            foreach (Guid k in keys)
            {
                Guid key = k;
                IgnoreIdempotentOrLog(() => _engine.UnregisterFilter(key), FWP_E_FILTER_NOT_FOUND, $"UnregisterFilter({layer.Name}, {key})");
            }
        }
    }

    private void RegisterFilterSpecLocked(
        WfpFilterSpec spec,
        List<(ulong FilterId, string Reason, WfpLayerKind Layer)>? registeredBuffer = null,
        List<(Guid FilterKey, ulong FilterId)>? overlayBuffer = null)
    {
        if (_engine == null) return;

        (Guid layerKey, Guid sublayerKey) = MapLayer(spec.Layer);
        FilterActions action;
        Guid? calloutKey = null;
        if (spec.UseSilentDropCallout)
        {
            action = FilterActions.FWP_ACTION_CALLOUT_TERMINATING;
            calloutKey = spec.Layer == WfpLayerKind.InboundTransportDiscardV6
                ? BuiltinCallouts.FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V6_SILENT_DROP
                : BuiltinCallouts.FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V4_SILENT_DROP;
        }
        else
        {
            action = spec.Action == FirewallRuleAction.Allow
                ? FilterActions.FWP_ACTION_PERMIT
                : FilterActions.FWP_ACTION_BLOCK;
        }

        var flags = new List<FilterFlags>();
        if (spec.Persistent) flags.Add(FilterFlags.FWPM_FILTER_FLAG_PERSISTENT);
        // BFE rejects FWPM_FILTER_FLAG_BOOTTIME on filters containing FWPM_CONDITION_ALE_APP_ID or FWPM_CONDITION_ALE_USER_ID
        if (spec.BootTime && string.IsNullOrWhiteSpace(spec.AppPath) && string.IsNullOrWhiteSpace(spec.ServiceName))
        {
            flags.Add(FilterFlags.FWPM_FILTER_FLAG_BOOTTIME);
        }

        string filterName = WfpPathAndEndpointHelper.SanitizeWfpDisplayText(spec.Name, "PCN Filter");
        string? filterDesc = string.IsNullOrWhiteSpace(spec.Reason)
            ? null
            : WfpPathAndEndpointHelper.SanitizeWfpDisplayText(spec.Reason, "PCN");

        foreach (FilterFlags flag in flags)
        {
            var conditions = BuildConditions(spec);
            using (var filter = new Filter(filterName, filterDesc, WfpNextIds.ProviderKey, action, spec.Weight, conditions))
            {
                filter.LayerKey = layerKey;
                filter.SublayerKey = sublayerKey;
                filter.Flags = flag;
                if (calloutKey.HasValue)
                {
                    filter.CalloutKey = calloutKey.Value;
                }
                _engine.RegisterFilter(filter);
                registeredBuffer?.Add((filter.FilterId, spec.Reason, spec.Layer));
                if (spec.IsOverlay && filter.FilterKey != Guid.Empty)
                {
                    if (overlayBuffer != null)
                        overlayBuffer.Add((filter.FilterKey, filter.FilterId));
                    else
                        _overlayFilters.Add((filter.FilterKey, filter.FilterId));
                }
            }
        }
    }

    private static FilterConditionList BuildConditions(WfpFilterSpec spec)
    {
        var conditions = new FilterConditionList();

        if (!string.IsNullOrWhiteSpace(spec.AppPath))
        {
            string appPath = spec.AppPath!.Trim();
            if (string.Equals(appPath, "System", StringComparison.OrdinalIgnoreCase))
            {
                conditions.Add(new AppIdFilterCondition("System", false, false));
            }
            else if (TryConvertToKernelDevicePath(appPath, out string kernelPath))
            {
                conditions.Add(new AppIdFilterCondition(kernelPath, false, true));
            }
            else
            {
                conditions.Add(new AppIdFilterCondition(appPath, false, false));
            }
        }

        if (!string.IsNullOrWhiteSpace(spec.ServiceName))
        {
            conditions.Add(new ServiceNameFilterCondition(spec.ServiceName!.Trim()));
        }

        if (!string.IsNullOrWhiteSpace(spec.RemoteAddress) && IPAddress.TryParse(spec.RemoteAddress, out IPAddress? ip))
        {
            byte maxPrefix = (byte)(ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? 128 : 32);
            byte prefix = spec.RemotePrefixLength.HasValue && spec.RemotePrefixLength.Value <= maxPrefix
                ? spec.RemotePrefixLength.Value
                : maxPrefix;
            conditions.Add(new IpFilterCondition(ip, prefix, RemoteOrLocal.Remote));
        }

        if (spec.Protocol.HasValue)
        {
            IpProtocol proto = MapWfpProtocol(spec.Protocol.Value);
            conditions.Add(new ProtocolFilterCondition(proto));
        }

        if (spec.IcmpType.HasValue)
        {
            conditions.Add(new IcmpErrorTypeFilterCondition(spec.IcmpType.Value));
        }

        if (spec.RemotePort.HasValue)
        {
            conditions.Add(new PortFilterCondition(spec.RemotePort.Value, RemoteOrLocal.Remote));
        }

        if (spec.LocalPort.HasValue)
        {
            conditions.Add(new PortFilterCondition(spec.LocalPort.Value, RemoteOrLocal.Local));
        }

        if (spec.RequireRawEndpoint)
        {
            conditions.Add(new FlagsFilterCondition(ConditionFlags.FWP_CONDITION_FLAG_IS_RAW_ENDPOINT, FieldMatchType.FWP_MATCH_FLAGS_ALL_SET));
        }

        if (spec.ExcludeLoopback)
        {
            conditions.Add(new FlagsFilterCondition(ConditionFlags.FWP_CONDITION_FLAG_IS_LOOPBACK, FieldMatchType.FWP_MATCH_FLAGS_NONE_SET));
        }

        return conditions;
    }

    private static IpProtocol MapWfpProtocol(WfpIpProtocol protocol)
    {
        switch (protocol)
        {
            case WfpIpProtocol.Tcp:
                return IpProtocol.TCP;
            case WfpIpProtocol.Udp:
                return IpProtocol.UDP;
            case WfpIpProtocol.IcmpV4:
                return IpProtocol.ICMPv4;
            case WfpIpProtocol.IcmpV6:
                return IpProtocol.ICMPv6;
            default:
                throw new ArgumentOutOfRangeException(nameof(protocol), protocol, "Unsupported WFP IP protocol.");
        }
    }

    private static (Guid LayerKey, Guid SublayerKey) MapLayer(WfpLayerKind kind)
    {
        switch (kind)
        {
            case WfpLayerKind.AleAuthConnectV4:
                return (LayerKeys.FWPM_LAYER_ALE_AUTH_CONNECT_V4, WfpNextIds.SublayerAleAuthConnectV4);
            case WfpLayerKind.AleAuthConnectV6:
                return (LayerKeys.FWPM_LAYER_ALE_AUTH_CONNECT_V6, WfpNextIds.SublayerAleAuthConnectV6);
            case WfpLayerKind.AleAuthRecvAcceptV4:
                return (LayerKeys.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, WfpNextIds.SublayerAleAuthRecvAcceptV4);
            case WfpLayerKind.AleAuthRecvAcceptV6:
                return (LayerKeys.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, WfpNextIds.SublayerAleAuthRecvAcceptV6);
            case WfpLayerKind.BlockOverlayV4:
                return (LayerKeys.FWPM_LAYER_ALE_AUTH_CONNECT_V4, WfpNextIds.SublayerBlockOverlayV4);
            case WfpLayerKind.BlockOverlayV6:
                return (LayerKeys.FWPM_LAYER_ALE_AUTH_CONNECT_V6, WfpNextIds.SublayerBlockOverlayV6);
            case WfpLayerKind.BlockOverlayInboundV4:
                return (LayerKeys.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, WfpNextIds.SublayerBlockOverlayInboundV4);
            case WfpLayerKind.BlockOverlayInboundV6:
                return (LayerKeys.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, WfpNextIds.SublayerBlockOverlayInboundV6);
            case WfpLayerKind.AleResourceAssignmentV4:
                return (LayerKeys.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4, WfpNextIds.SublayerAleResourceAssignmentV4);
            case WfpLayerKind.AleResourceAssignmentV6:
                return (LayerKeys.FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6, WfpNextIds.SublayerAleResourceAssignmentV6);
            case WfpLayerKind.OutboundIcmpErrorV4:
                return (LayerKeys.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4, WfpNextIds.SublayerOutboundIcmpErrorV4);
            case WfpLayerKind.OutboundIcmpErrorV6:
                return (LayerKeys.FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6, WfpNextIds.SublayerOutboundIcmpErrorV6);
            case WfpLayerKind.InboundIcmpErrorV4:
                return (LayerKeys.FWPM_LAYER_INBOUND_ICMP_ERROR_V4, WfpNextIds.SublayerInboundIcmpErrorV4);
            case WfpLayerKind.InboundIcmpErrorV6:
                return (LayerKeys.FWPM_LAYER_INBOUND_ICMP_ERROR_V6, WfpNextIds.SublayerInboundIcmpErrorV6);
            case WfpLayerKind.InboundTransportDiscardV4:
                return (LayerKeys.FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD, WfpNextIds.SublayerInboundTransportDiscardV4);
            case WfpLayerKind.InboundTransportDiscardV6:
                return (LayerKeys.FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD, WfpNextIds.SublayerInboundTransportDiscardV6);
            default:
                throw new ArgumentOutOfRangeException(nameof(kind), kind, "Unsupported WFP layer kind.");
        }
    }

    private void StartNetEventWorkerLocked()
    {
        if (_netEventWorker != null) return;
        lock (_netEventQueueLock)
        {
            _netEventWorkerStopping = false;
        }
        _netEventWorker = Task.Run(ProcessNetEventQueueLoop);
    }

    private void ProcessNetEventQueueLoop()
    {
        while (true)
        {
            try
            {
                _netEventSignal.Wait();
            }
            catch (ObjectDisposedException)
            {
                break;
            }

            RawWfpNetEvent raw;
            bool hasItem;
            lock (_netEventQueueLock)
            {
                if (_netEventWorkerStopping)
                {
                    break;
                }

                if (_netEventQueue.Count > 0)
                {
                    raw = _netEventQueue.Dequeue();
                    hasItem = true;
                }
                else
                {
                    raw = default;
                    hasItem = false;
                }
            }

            if (!hasItem) continue;

            try
            {
                _onBlockedEvent(new BlockedConnectionEventDto
                {
                    TimestampUtc = raw.TimestampUtc,
                    AppId = WfpPathAndEndpointHelper.NormalizeBlockedAppId(raw.AppId, packageId: raw.PackageId),
                    Destination = raw.Destination,
                    Port = raw.Port,
                    Protocol = raw.Protocol,
                    Transport = "WFP",
                    Direction = raw.Direction,
                    ReasonCode = raw.ReasonCode,
                    Explanation = $"WFP ClassifyDrop ({raw.Direction}) filterId={raw.FilterId}"
                });
            }
            catch (Exception ex)
            {
                LogWarning("ProcessNetEventQueueLoop", ex);
            }
        }
    }

    private void OnWfpNetEvent(NetEventData data)
    {
        if (data.EventType != WfpInterop.FWPM_NET_EVENT_TYPE.FWPM_NET_EVENT_TYPE_CLASSIFY_DROP) return;

        ulong fid = data.filterId ?? 0;
        if (!_attributionTracker.TryResolveBlockedEvent(fid, out string reason, out WfpLayerKind? fallbackLayer))
        {
            return;
        }
        string direction = WfpPathAndEndpointHelper.ResolveWfpDirection(
            data.direction.HasValue ? (uint?)data.direction.Value : null,
            fallbackLayer);
        string remoteIp = data.remoteAddr != null ? new IPAddress(data.remoteAddr).ToString() : string.Empty;

        var rawEvent = new RawWfpNetEvent(
            timestampUtc: new DateTimeOffset(data.timeStamp.ToUniversalTime(), TimeSpan.Zero),
            appId: data.appId,
            packageId: data.packageId,
            destination: remoteIp,
            port: data.remotePort ?? 0,
            protocol: data.ipProtocol?.ToString() ?? "IP",
            direction: direction,
            reasonCode: reason,
            filterId: fid);

        EnqueueNetEvent(rawEvent);
    }

    private void EnqueueNetEvent(RawWfpNetEvent rawEvent)
    {
        bool releaseSignal = false;
        bool shouldLogDrop = false;
        long droppedCount = 0;
        lock (_netEventQueueLock)
        {
            if (_netEventWorkerStopping) return;
            if (_netEventQueue.Count >= MaxNetEventQueueCapacity)
            {
                _netEventQueue.Dequeue();
                droppedCount = Interlocked.Increment(ref _droppedNetEventCount);
                long nowTicks = DateTime.UtcNow.Ticks;
                long lastTicks = Interlocked.Read(ref _lastDropWarningTicks);
                if (droppedCount == 1 || droppedCount % 100 == 0 || (nowTicks - lastTicks) >= TimeSpan.FromSeconds(30).Ticks)
                {
                    Interlocked.Exchange(ref _lastDropWarningTicks, nowTicks);
                    shouldLogDrop = true;
                }
            }
            else
            {
                releaseSignal = true;
            }
            _netEventQueue.Enqueue(rawEvent);
        }

        if (shouldLogDrop)
        {
            string msg = $"[RealWfpEnforcer] WFP net event queue full ({MaxNetEventQueueCapacity}); dropped oldest event (total dropped: {droppedCount}).";
            Trace.TraceWarning(msg);
            _onDiagnosticLog?.Invoke(msg);
        }

        if (releaseSignal)
        {
            try
            {
                _netEventSignal.Release();
            }
            catch (ObjectDisposedException)
            {
                // Enforcer is being disposed.
            }
        }
    }

    private const uint FILE_SHARE_READ = 0x00000001;
    private const uint FILE_SHARE_WRITE = 0x00000002;
    private const uint FILE_SHARE_DELETE = 0x00000004;
    private const uint OPEN_EXISTING = 3;
    private const uint FILE_ATTRIBUTE_NORMAL = 0x00000080;
    private const uint VOLUME_NAME_NT = 0x2;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDevice(string lpDeviceName, StringBuilder lpTargetPath, int ucchMax);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandle(
        SafeFileHandle hFile,
        StringBuilder lpszFilePath,
        uint cchFilePath,
        uint dwFlags);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetLongPathName(
        string lpszShortPath,
        StringBuilder lpszLongPath,
        uint cchBuffer);

    private static bool TryGetFinalNtPath(string fullDosPath, out string ntPath)
    {
        ntPath = string.Empty;
        using (SafeFileHandle handle = CreateFile(
            fullDosPath,
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            IntPtr.Zero,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            IntPtr.Zero))
        {
            if (handle.IsInvalid) return false;

            var sb = new StringBuilder(512);
            uint len = GetFinalPathNameByHandle(handle, sb, (uint)sb.Capacity, VOLUME_NAME_NT);
            if (len == 0) return false;

            if (len >= sb.Capacity)
            {
                sb = new StringBuilder((int)len + 1);
                len = GetFinalPathNameByHandle(handle, sb, (uint)sb.Capacity, VOLUME_NAME_NT);
                if (len == 0 || len >= sb.Capacity) return false;
            }

            string candidate = sb.ToString();
            if (!candidate.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            ntPath = candidate.ToLowerInvariant();
            return true;
        }
    }

    internal static bool TryConvertToKernelDevicePath(string dosPath, out string kernelPath)
    {
        return TryConvertToKernelDevicePath(dosPath, out kernelPath, depth: 0, visited: null);
    }

    private const int MaxSubstRecursionDepth = 8;

    private static bool TryConvertToKernelDevicePath(string dosPath, out string kernelPath, int depth, HashSet<string>? visited)
    {
        kernelPath = string.Empty;
        if (string.IsNullOrWhiteSpace(dosPath)) return false;
        if (depth > MaxSubstRecursionDepth)
        {
            Trace.TraceWarning($"[RealWfpEnforcer] TryConvertToKernelDevicePath aborted: max recursion depth ({MaxSubstRecursionDepth}) exceeded for '{dosPath}'.");
            return false;
        }

        string trimmed = dosPath.Trim();
        if (trimmed.StartsWith(@"\device\", StringComparison.OrdinalIgnoreCase))
        {
            kernelPath = trimmed.ToLowerInvariant();
            return true;
        }

        try
        {
            string full = System.IO.Path.GetFullPath(trimmed);
            visited ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (!visited.Add(full))
            {
                Trace.TraceWarning($"[RealWfpEnforcer] TryConvertToKernelDevicePath aborted: cyclic mapping detected for '{full}'.");
                return false;
            }

            // Prefer GetFinalPathNameByHandle(VOLUME_NAME_NT) for existing files:
            // canonicalizes 8.3 short paths, symlinks, junctions, and subst drives directly into NT kernel device paths.
            if (TryGetFinalNtPath(full, out string finalNtPath))
            {
                kernelPath = finalNtPath;
                return true;
            }

            // Fallback for non-existent/unopenable paths: expand 8.3 if possible and translate drive via QueryDosDevice.
            var longSb = new StringBuilder(512);
            uint longLen = GetLongPathName(full, longSb, (uint)longSb.Capacity);
            if (longLen > 0 && longLen < longSb.Capacity)
            {
                full = longSb.ToString();
            }

            if (full.Length < 2 || full[1] != ':') return false;

            string drive = full.Substring(0, 2);
            var sb = new StringBuilder(512);
            uint len = QueryDosDevice(drive, sb, sb.Capacity);
            if (len == 0) return false;

            string devicePrefix = sb.ToString();
            int nullIdx = devicePrefix.IndexOf('\0');
            if (nullIdx >= 0) devicePrefix = devicePrefix.Substring(0, nullIdx);

            if (devicePrefix.StartsWith(@"\??\", StringComparison.Ordinal))
            {
                string substituted = devicePrefix.Substring(4).TrimEnd('\\') + full.Substring(2);
                return TryConvertToKernelDevicePath(substituted, out kernelPath, depth + 1, visited);
            }

            if (!devicePrefix.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            kernelPath = (devicePrefix.TrimEnd('\\') + full.Substring(2)).ToLowerInvariant();
            return true;
        }
        catch (Exception ex)
        {
            Trace.TraceWarning($"[RealWfpEnforcer] TryConvertToKernelDevicePath failed for '{dosPath}': {ex.Message}");
            return false;
        }
    }

    public void Dispose()
    {
        Task? workerToWait;
        lock (_sync)
        {
            if (_disposed) return;
            _disposed = true;
            _netEventSub?.Dispose();
            _netEventSub = null;
            _engine?.Dispose();
            _engine = null;
            workerToWait = _netEventWorker;
            _netEventWorker = null;
        }

        lock (_netEventQueueLock)
        {
            _netEventWorkerStopping = true;
        }

        try
        {
            _netEventSignal.Release();
        }
        catch (ObjectDisposedException)
        {
        }

        bool workerExited = true;
        if (workerToWait != null)
        {
            try
            {
                workerExited = workerToWait.Wait(TimeSpan.FromSeconds(2));
            }
            catch (AggregateException)
            {
                workerExited = true;
            }
        }

        if (workerExited)
        {
            _netEventSignal.Dispose();
        }
    }
}
