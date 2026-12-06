using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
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
        (LayerKeys.FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, WfpNextIds.SublayerAleAuthRecvAcceptV6, "ALE_AUTH_RECV_ACCEPT_V6")
    };

    private static readonly (Guid LayerKey, Guid SublayerKey, string Name)[] OverlayLayers =
    {
        (LayerKeys.FWPM_LAYER_ALE_AUTH_CONNECT_V4, WfpNextIds.SublayerBlockOverlayV4, "BLOCK_OVERLAY_V4"),
        (LayerKeys.FWPM_LAYER_ALE_AUTH_CONNECT_V6, WfpNextIds.SublayerBlockOverlayV6, "BLOCK_OVERLAY_V6")
    };

    private readonly Action<BlockedConnectionEventDto> _onBlockedEvent;
    private readonly ConcurrentDictionary<ulong, string> _filterIdToReason = new ConcurrentDictionary<ulong, string>();
    private readonly List<Guid> _overlayFilterKeys = new List<Guid>();
    private readonly object _sync = new object();
    private Engine? _engine;
    private NetEventSubscription? _netEventSub;
    private bool _disposed;

    public RealWfpEnforcer(Action<BlockedConnectionEventDto> onBlockedEvent)
    {
        _onBlockedEvent = onBlockedEvent ?? throw new ArgumentNullException(nameof(onBlockedEvent));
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
            catch
            {
                // NetEvent subscription requires elevation; filter enforcement still proceeds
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
                _overlayFilterKeys.Clear();
                _filterIdToReason.Clear();

                foreach (WfpFilterSpec spec in compiled.Filters)
                {
                    try
                    {
                        RegisterFilterSpecLocked(spec);
                    }
                    catch (Exception ex) when (spec.AppPath != null && !string.IsNullOrWhiteSpace(spec.AppPath) && !spec.IsOverlay)
                    {
                        string appPath = spec.AppPath!;
                        _onBlockedEvent(new BlockedConnectionEventDto
                        {
                            TimestampUtc = DateTimeOffset.UtcNow,
                            AppId = System.IO.Path.GetFileName(appPath),
                            Destination = spec.RemoteAddress ?? "*",
                            Port = spec.RemotePort ?? 0,
                            Protocol = spec.Protocol?.ToString() ?? "IP",
                            Transport = "WFP",
                            ReasonCode = "WfpFilterRegistrationFailed",
                            Explanation = $"Skipped invalid app filter '{spec.Name}': {ex.Message}"
                        });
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
                    try
                    {
                        RegisterFilterSpecLocked(spec);
                    }
                    catch (Exception ex) when (spec.AppPath != null && !string.IsNullOrWhiteSpace(spec.AppPath) && !spec.IsOverlay)
                    {
                        string appPath = spec.AppPath!;
                        _onBlockedEvent(new BlockedConnectionEventDto
                        {
                            TimestampUtc = DateTimeOffset.UtcNow,
                            AppId = System.IO.Path.GetFileName(appPath),
                            Destination = spec.RemoteAddress ?? "*",
                            Port = spec.RemotePort ?? 0,
                            Protocol = spec.Protocol?.ToString() ?? "IP",
                            Transport = "WFP",
                            ReasonCode = "WfpFilterRegistrationFailed",
                            Explanation = $"Skipped invalid app filter '{spec.Name}': {ex.Message}"
                        });
                    }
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
                _overlayFilterKeys.Clear();
                foreach (var layer in OverlayLayers)
                {
                    try { _engine.UnregisterSublayer(layer.SublayerKey); } catch { }
                }
                foreach (var layer in CoreLayers)
                {
                    try { _engine.UnregisterSublayer(layer.SublayerKey); } catch { }
                }
                try { _engine.UnregisterProvider(WfpNextIds.ProviderKey); } catch { }
                tx.Commit();
            }

            _filterIdToReason.Clear();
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
            try { _engine.RegisterProvider(ref provider); } catch { }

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
                try { _engine.RegisterSublayer(sublayer); } catch { }
            }
        }
    }

    private void DeleteOverlayFiltersOnlyLocked()
    {
        if (_engine == null) return;
        foreach (Guid k in _overlayFilterKeys)
        {
            try { _engine.UnregisterFilter(k); } catch { }
        }
        _overlayFilterKeys.Clear();

        foreach (var layer in OverlayLayers)
        {
            var keys = new List<Guid>();
            using (FilterEnumerator en = _engine.EnumerateFilters(false, WfpNextIds.ProviderKey, layer.LayerKey))
            {
                foreach (Filter f in en)
                {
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
                try { _engine.UnregisterFilter(k); } catch { }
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
                try { _engine.UnregisterFilter(k); } catch { }
            }
        }
    }

    private void RegisterFilterSpecLocked(WfpFilterSpec spec)
    {
        if (_engine == null) return;

        (Guid layerKey, Guid sublayerKey) = MapLayer(spec.Layer);
        FilterActions action = spec.Action == FirewallRuleAction.Allow
            ? FilterActions.FWP_ACTION_PERMIT
            : FilterActions.FWP_ACTION_BLOCK;

        var flags = new List<FilterFlags>();
        if (spec.Persistent) flags.Add(FilterFlags.FWPM_FILTER_FLAG_PERSISTENT);
        // BFE rejects FWPM_FILTER_FLAG_BOOTTIME on filters containing FWPM_CONDITION_ALE_APP_ID
        if (spec.BootTime && string.IsNullOrWhiteSpace(spec.AppPath))
        {
            flags.Add(FilterFlags.FWPM_FILTER_FLAG_BOOTTIME);
        }

        foreach (FilterFlags flag in flags)
        {
            var conditions = BuildConditions(spec);
            using (var filter = new Filter(spec.Name, spec.Reason, WfpNextIds.ProviderKey, action, spec.Weight, conditions))
            {
                filter.LayerKey = layerKey;
                filter.SublayerKey = sublayerKey;
                filter.Flags = flag;
                _engine.RegisterFilter(filter);
                _filterIdToReason[filter.FilterId] = spec.Reason;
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
            IpProtocol proto = spec.Protocol.Value == WfpIpProtocol.Udp ? IpProtocol.UDP : IpProtocol.TCP;
            conditions.Add(new ProtocolFilterCondition(proto));
        }

        if (spec.RemotePort.HasValue)
        {
            conditions.Add(new PortFilterCondition(spec.RemotePort.Value, RemoteOrLocal.Remote));
        }

        if (spec.LocalPort.HasValue)
        {
            conditions.Add(new PortFilterCondition(spec.LocalPort.Value, RemoteOrLocal.Local));
        }

        return conditions;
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
            default:
                throw new ArgumentOutOfRangeException(nameof(kind), kind, "Unsupported WFP layer kind.");
        }
    }

    private void OnWfpNetEvent(NetEventData data)
    {
        if (data.EventType != WfpInterop.FWPM_NET_EVENT_TYPE.FWPM_NET_EVENT_TYPE_CLASSIFY_DROP) return;

        ulong fid = data.filterId ?? 0;
        string reason = _filterIdToReason.TryGetValue(fid, out string? mapped) ? mapped : "ExternalOrUnknownWfpFilter";
        string remoteIp = data.remoteAddr != null ? new IPAddress(data.remoteAddr).ToString() : string.Empty;

        _onBlockedEvent(new BlockedConnectionEventDto
        {
            TimestampUtc = new DateTimeOffset(data.timeStamp.ToUniversalTime(), TimeSpan.Zero),
            AppId = string.IsNullOrWhiteSpace(data.appId) ? "unknown" : System.IO.Path.GetFileName(data.appId),
            Destination = remoteIp,
            Port = data.remotePort ?? 0,
            Protocol = data.ipProtocol?.ToString() ?? "IP",
            Transport = "WFP",
            ReasonCode = reason,
            Explanation = $"WFP ClassifyDrop filterId={fid}"
        });
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDevice(string lpDeviceName, StringBuilder lpTargetPath, int ucchMax);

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
        catch
        {
            return false;
        }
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
