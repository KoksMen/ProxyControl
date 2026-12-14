using System;

namespace ProxyControl.Firewall.Service;

/// <summary>
/// Dedicated WFP provider and sublayer GUIDs for ProxyControl NEXT.
/// Completely isolated from TinyWall ({66CA412C-4453-4F1E-A973-C16E433E34D0}).
/// </summary>
public static class WfpNextIds
{
    public const string ProviderDisplayName = "ProxyControl NEXT";
    public const string ProviderDescription = "ProxyControl NEXT WFP Firewall Provider";
    public const string ServiceName = "ProxyControl.Firewall.Service";

    public static readonly Guid ProviderKey = new Guid("9E4B2F18-6C3A-4D7E-8A12-5F0C7B9D3E41");
    public static readonly Guid SublayerAleAuthConnectV4 = new Guid("A1F01C22-4B5D-48E9-9C10-1B2A3C4D5E01");
    public static readonly Guid SublayerAleAuthConnectV6 = new Guid("A1F01C22-4B5D-48E9-9C10-1B2A3C4D5E02");
    public static readonly Guid SublayerAleAuthRecvAcceptV4 = new Guid("A1F01C22-4B5D-48E9-9C10-1B2A3C4D5E03");
    public static readonly Guid SublayerAleAuthRecvAcceptV6 = new Guid("A1F01C22-4B5D-48E9-9C10-1B2A3C4D5E04");
    public static readonly Guid SublayerAleResourceAssignmentV4 = new Guid("A1F01C22-4B5D-48E9-9C10-1B2A3C4D5E05");
    public static readonly Guid SublayerAleResourceAssignmentV6 = new Guid("A1F01C22-4B5D-48E9-9C10-1B2A3C4D5E06");
    public static readonly Guid SublayerBlockOverlayV4 = new Guid("A1F01C22-4B5D-48E9-9C10-1B2A3C4D5E07");
    public static readonly Guid SublayerBlockOverlayV6 = new Guid("A1F01C22-4B5D-48E9-9C10-1B2A3C4D5E08");
    public static readonly Guid SublayerBlockOverlayInboundV4 = new Guid("A1F01C22-4B5D-48E9-9C10-1B2A3C4D5E09");
    public static readonly Guid SublayerBlockOverlayInboundV6 = new Guid("A1F01C22-4B5D-48E9-9C10-1B2A3C4D5E0A");
    public static readonly Guid SublayerOutboundIcmpErrorV4 = new Guid("A1F01C22-4B5D-48E9-9C10-1B2A3C4D5E0B");
    public static readonly Guid SublayerOutboundIcmpErrorV6 = new Guid("A1F01C22-4B5D-48E9-9C10-1B2A3C4D5E0C");
    public static readonly Guid SublayerInboundIcmpErrorV4 = new Guid("A1F01C22-4B5D-48E9-9C10-1B2A3C4D5E0D");
    public static readonly Guid SublayerInboundIcmpErrorV6 = new Guid("A1F01C22-4B5D-48E9-9C10-1B2A3C4D5E0E");
    public static readonly Guid SublayerInboundTransportDiscardV4 = new Guid("A1F01C22-4B5D-48E9-9C10-1B2A3C4D5E0F");
    public static readonly Guid SublayerInboundTransportDiscardV6 = new Guid("A1F01C22-4B5D-48E9-9C10-1B2A3C4D5E10");
}
