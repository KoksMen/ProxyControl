using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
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

    private readonly Action<BlockedConnectionEventDto> _onBlockedEvent;
    private readonly Action<string>? _onDiagnosticLog;
    private readonly ConcurrentDictionary<ulong, string> _filterIdToReason = new ConcurrentDictionary<ulong, string>();
    private readonly ConcurrentDictionary<ulong, WfpLayerKind> _filterIdToLayer = new ConcurrentDictionary<ulong, WfpLayerKind>();
    private readonly List<Guid> _overlayFilterKeys = new List<Guid>();
    private readonly object _sync = new object();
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

            _engine = new Engine(
                WfpNextIds.ProviderDisplayName,
                WfpNextIds.ProviderDescription,
                WfpInterop.FWPM_SESSION_FLAGS.None,
                15000);

            EnsureProviderAndSublayersLocked();

            try
            {
                _engine.CollectNetEvents = true;
                _netEventSub = _engine.SubscribeNetEvent(OnWfpNetEvent);
            }
            catch (Exception ex)
            {
                // NetEvent subscription requires elevation; filter enforcement still proceeds
                LogWarning("SubscribeNetEvent", ex);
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

            using (var tx = _engine.BeginTransaction())
            {
                DeleteNextFiltersOnlyLocked();
                DeleteOverlayFiltersOnlyLocked();
                _overlayFilterKeys.Clear();
                _filterIdToReason.Clear();
                _filterIdToLayer.Clear();

                foreach (WfpFilterSpec spec in compiled.Filters)
                {
                    try
                    {
                        RegisterFilterSpecLocked(spec);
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
        }
    }

    public void ApplyCompiledOverlaysOnly(WfpCompiledPlan compiled)
    {
        if (compiled == null) throw new ArgumentNullException(nameof(compiled));
        EnsureInitialized();
        lock (_sync)
        {
            if (_engine == null) return;

            using (var tx = _engine.BeginTransaction())
            {
                DeleteOverlayFiltersOnlyLocked();
                foreach (WfpFilterSpec spec in compiled.Filters)
                {
                    RegisterFilterSpecLocked(spec);
                }
                tx.Commit();
            }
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
                _overlayFilterKeys.Clear();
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

            _filterIdToReason.Clear();
            _filterIdToLayer.Clear();
            _netEventSub?.Dispose();
            _netEventSub = null;
            _engine.Dispose();
            _engine = null;
        }
    }

    private void EnsureProviderAndSublayersLocked()
    {
        if (_engine == null) return;
        using (var tx = _engine.BeginTransaction())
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
            IgnoreIdempotentOrLog(() => _engine.RegisterProvider(ref provider), FWP_E_ALREADY_EXISTS, "RegisterProvider");

            RegisterSublayersLocked(CoreLayers, (ushort)(ushort.MaxValue >> 3));
            RegisterSublayersLocked(OverlayLayers, (ushort)(ushort.MaxValue >> 2));

            tx.Commit();
        }
    }

    private void RegisterSublayersLocked((Guid LayerKey, Guid SublayerKey, string Name)[] layers, ushort weight)
    {
        if (_engine == null) return;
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
                IgnoreIdempotentOrLog(() => _engine.RegisterSublayer(sublayer), FWP_E_ALREADY_EXISTS, $"RegisterSublayer({layer.Name})");
            }
        }
    }

    private void DeleteOverlayFiltersOnlyLocked()
    {
        if (_engine == null) return;
        foreach (Guid k in _overlayFilterKeys)
        {
            Guid key = k;
            IgnoreIdempotentOrLog(() => _engine.UnregisterFilter(key), FWP_E_FILTER_NOT_FOUND, $"UnregisterOverlayFilter({key})");
        }
        _overlayFilterKeys.Clear();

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

    private void RegisterFilterSpecLocked(WfpFilterSpec spec)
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
                _filterIdToReason[filter.FilterId] = spec.Reason;
                _filterIdToLayer[filter.FilterId] = spec.Layer;
                if (spec.IsOverlay && filter.FilterKey != Guid.Empty)
                {
                    _overlayFilterKeys.Add(filter.FilterKey);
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

    private void OnWfpNetEvent(NetEventData data)
    {
        if (data.EventType != WfpInterop.FWPM_NET_EVENT_TYPE.FWPM_NET_EVENT_TYPE_CLASSIFY_DROP) return;

        ulong fid = data.filterId ?? 0;
        string reason = _filterIdToReason.TryGetValue(fid, out string? mapped) ? mapped : "ExternalOrUnknownWfpFilter";
        WfpLayerKind? fallbackLayer = _filterIdToLayer.TryGetValue(fid, out WfpLayerKind knownLayer) ? knownLayer : null;
        string direction = WfpPathAndEndpointHelper.ResolveWfpDirection(
            data.direction.HasValue ? (uint?)data.direction.Value : null,
            fallbackLayer);
        string remoteIp = data.remoteAddr != null ? new IPAddress(data.remoteAddr).ToString() : string.Empty;

        _onBlockedEvent(new BlockedConnectionEventDto
        {
            TimestampUtc = new DateTimeOffset(data.timeStamp.ToUniversalTime(), TimeSpan.Zero),
            AppId = ResolveBlockedEventAppId(data.appId),
            Destination = remoteIp,
            Port = data.remotePort ?? 0,
            Protocol = data.ipProtocol?.ToString() ?? "IP",
            Transport = "WFP",
            Direction = direction,
            ReasonCode = reason,
            Explanation = $"WFP ClassifyDrop ({direction}) filterId={fid}"
        });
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
        kernelPath = string.Empty;
        if (string.IsNullOrWhiteSpace(dosPath)) return false;

        string trimmed = dosPath.Trim();
        if (trimmed.StartsWith(@"\device\", StringComparison.OrdinalIgnoreCase))
        {
            kernelPath = trimmed.ToLowerInvariant();
            return true;
        }

        try
        {
            string full = System.IO.Path.GetFullPath(trimmed);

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
                return TryConvertToKernelDevicePath(substituted, out kernelPath);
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

    internal static string ResolveBlockedEventAppId(string? rawAppId)
        => WfpPathAndEndpointHelper.NormalizeBlockedAppId(rawAppId, ResolveKernelDevicePathToDosPath);

    internal static string? ResolveKernelDevicePathToDosPath(string ntPath)
    {
        if (string.IsNullOrWhiteSpace(ntPath)) return null;
        string trimmed = ntPath.Trim();
        if (!trimmed.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        string? bestPrefix = null;
        string? bestDrive = null;

        try
        {
            foreach (string logicalDrive in Environment.GetLogicalDrives())
            {
                string drive = logicalDrive.TrimEnd('\\');
                if (drive.Length != 2 || drive[1] != ':') continue;

                var sb = new StringBuilder(512);
                uint len = QueryDosDevice(drive, sb, sb.Capacity);
                if (len == 0) continue;

                string target = sb.ToString();
                int nullIdx = target.IndexOf('\0');
                if (nullIdx >= 0) target = target.Substring(0, nullIdx);
                target = target.TrimEnd('\\');
                if (string.IsNullOrEmpty(target)) continue;

                bool matchesExact = string.Equals(trimmed, target, StringComparison.OrdinalIgnoreCase);
                bool matchesPrefix = trimmed.Length > target.Length
                    && trimmed.StartsWith(target, StringComparison.OrdinalIgnoreCase)
                    && trimmed[target.Length] == '\\';

                if ((matchesExact || matchesPrefix)
                    && (bestPrefix == null || target.Length > bestPrefix.Length))
                {
                    bestPrefix = target;
                    bestDrive = drive;
                }
            }
        }
        catch (Exception ex)
        {
            Trace.TraceWarning($"[RealWfpEnforcer] ResolveKernelDevicePathToDosPath failed for '{ntPath}': {ex.Message}");
            return null;
        }

        if (bestPrefix == null || bestDrive == null)
        {
            return null;
        }

        return bestDrive + trimmed.Substring(bestPrefix.Length);
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed) return;
            _disposed = true;
            _netEventSub?.Dispose();
            _netEventSub = null;
            _engine?.Dispose();
            _engine = null;
        }
    }
}
