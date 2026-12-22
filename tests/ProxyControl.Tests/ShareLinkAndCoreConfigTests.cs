using System.Text;
using System.Text.Json;
using ProxyControl.Cores;
using ProxyControl.Domain;
using Xunit;

namespace ProxyControl.Tests;

public sealed class ShareLinkAndCoreConfigTests
{
    [Fact]
    public void ShareLinkParser_Parses_Vmess_Base64_And_StandardUri()
    {
        string vmessJson = """{"v":"2","ps":"VMessNode","add":"example.invalid","port":"443","id":"00000000-0000-0000-0000-000000000001","aid":"0","scy":"aes-128-gcm","net":"ws","type":"none","host":"cdn.example.invalid","path":"/ws?ed=2048","tls":"tls","sni":"sni.example.invalid","fp":"chrome"}""";
        string b64Uri = "vmess://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(vmessJson));

        ShareLinkParseResult r1 = ShareLinkParser.Parse(b64Uri);
        Assert.True(r1.Success, r1.Error);
        Assert.Equal(ProfileProtocol.VMess, r1.Profile!.Protocol);
        Assert.Equal("VMessNode", r1.Profile.Name);
        Assert.Equal("aes-128-gcm", r1.Profile.Encryption);
        Assert.Equal(StreamTransportKind.Ws, r1.Profile.Transport!.Kind);
        Assert.Equal("/ws", r1.Profile.Transport.Path);
        Assert.Equal(2048, r1.Profile.Transport.MaxEarlyData);
        Assert.Equal(StreamSecurityKind.Tls, r1.Profile.Security!.Kind);

        string stdUri = "vmess://00000000-0000-0000-0000-000000000001@example.invalid:443?encryption=unknown-cipher&security=tls&type=grpc&serviceName=svc#StdVMess";
        ShareLinkParseResult r2 = ShareLinkParser.Parse(stdUri);
        Assert.True(r2.Success, r2.Error);
        Assert.Equal("auto", r2.Profile!.Encryption); // unknown encryption falls back to auto
        Assert.Equal(StreamTransportKind.Grpc, r2.Profile.Transport!.Kind);
        Assert.Equal("svc", r2.Profile.Transport.ServiceName);
    }

    [Fact]
    public void ShareLinkParser_Parses_Vless_Reality_And_Trojan_And_Shadowsocks()
    {
        // VLESS + REALITY + Vision
        string vless = "vless://00000000-0000-0000-0000-000000000002@example.invalid:443?encryption=none&flow=xtls-rprx-vision-udp443&security=reality&sni=example.invalid&fp=chrome&pbk=TEST_PUBLIC_KEY&sid=0102&spx=%2F#VlessReality";
        ShareLinkParseResult vRes = ShareLinkParser.Parse(vless);
        Assert.True(vRes.Success, vRes.Error);
        Assert.Equal(ProfileProtocol.VLess, vRes.Profile!.Protocol);
        Assert.Equal(StreamSecurityKind.Reality, vRes.Profile.Security!.Kind);
        Assert.Equal("TEST_PUBLIC_KEY", vRes.Profile.Security.PublicKey);
        Assert.Equal("0102", vRes.Profile.Security.ShortId);

        // Trojan with encoded credentials & allowInsecure
        string trojan = "trojan://p%40ss%3Aword@example.invalid:443?allowInsecure=1&sni=example.invalid&type=ws&path=%2Ftr#TrojanNode";
        ShareLinkParseResult tRes = ShareLinkParser.Parse(trojan);
        Assert.True(tRes.Success, tRes.Error);
        Assert.Equal("p@ss:word", tRes.Profile!.Password);
        Assert.True(tRes.Profile.Security!.AllowInsecure);

        // Shadowsocks SS-2022 plain userinfo
        string ss2022 = "ss://2022-blake3-aes-128-gcm:test%2Bkey%3D@example.invalid:8388#SS2022";
        ShareLinkParseResult sRes = ShareLinkParser.Parse(ss2022);
        Assert.True(sRes.Success, sRes.Error);
        Assert.Equal("2022-blake3-aes-128-gcm", sRes.Profile!.Encryption);
        Assert.Equal("test+key=", sRes.Profile.Password);

        // Shadowsocks v2ray-plugin with mux=1 must be rejected
        string ssMux = "ss://" + Convert.ToBase64String(Encoding.UTF8.GetBytes("aes-256-gcm:secret")) + "@example.invalid:8388?plugin=v2ray-plugin%3Bmode%3Dwebsocket%3Bmux%3D1#BadMux";
        ShareLinkParseResult badMux = ShareLinkParser.Parse(ssMux);
        Assert.False(badMux.Success);
    }

    [Fact]
    public void ShareLinkParser_Parses_Sip008_Object_And_Array()
    {
        string objJson = """{"version":1,"servers":[{"server":"example.invalid","server_port":"8388","password":"pw","method":"aes-256-gcm","remarks":"S1"}]}""";
        string arrJson = """[{"server":"example.invalid","server_port":8389,"password":"pw2","method":"chacha20-ietf-poly1305","remarks":"S2"}]""";

        IReadOnlyList<ProxyProfile> r1 = ShareLinkParser.ParseSip008(objJson, "sub-1");
        IReadOnlyList<ProxyProfile> r2 = ShareLinkParser.ParseSip008(arrJson, "sub-1");

        Assert.Single(r1);
        Assert.Equal(8388, r1[0].Port);
        Assert.Single(r2);
        Assert.Equal(8389, r2[0].Port);
    }

    [Fact]
    public void CoreGenerators_Generate_Valid_Xray_And_SingBox_ProxyOnly_Configs()
    {
        string vlessUri = "vless://00000000-0000-0000-0000-000000000002@example.invalid:443?encryption=none&flow=xtls-rprx-vision-udp443&security=reality&sni=example.invalid&fp=chrome&pbk=TEST_PUBLIC_KEY&sid=0102&type=tcp#VlessNode";
        ProxyProfile profile = ShareLinkParser.Parse(vlessUri).Profile!;

        string xrayJson = XrayConfigGenerator.GenerateProxyOnlyConfig(profile);
        using (JsonDocument xDoc = JsonDocument.Parse(xrayJson))
        {
            Assert.Equal("vless", xDoc.RootElement.GetProperty("outbounds")[0].GetProperty("protocol").GetString());
            Assert.Equal("reality", xDoc.RootElement.GetProperty("outbounds")[0].GetProperty("streamSettings").GetProperty("security").GetString());
        }

        string sbJson = SingBoxConfigGenerator.GenerateProxyOnlyConfig(profile);
        using (JsonDocument sDoc = JsonDocument.Parse(sbJson))
        {
            JsonElement outbound = sDoc.RootElement.GetProperty("outbounds")[0];
            Assert.Equal("vless", outbound.GetProperty("type").GetString());
            Assert.Equal("xtls-rprx-vision", outbound.GetProperty("flow").GetString()); // normalized from udp443
            Assert.Equal("xudp", outbound.GetProperty("packet_encoding").GetString());
            Assert.False(outbound.GetProperty("tls").GetProperty("insecure").GetBoolean());
            Assert.True(outbound.GetProperty("tls").GetProperty("reality").GetProperty("enabled").GetBoolean());
        }
    }

    [Fact]
    public void ProfileCoreValidator_Enforces_CoreSpecific_Transports_And_Shadowsocks_Ciphers()
    {
        var xhttpProfile = new ProxyProfile(
            "p-xhttp", "XHttp", ProfileProtocol.VLess, "example.invalid", 443,
            Password: "00000000-0000-0000-0000-000000000002",
            Transport: new StreamTransportSettings(StreamTransportKind.XHttp));

        Assert.True(ProfileCoreValidator.Validate(xhttpProfile, CoreEngineKind.Xray).IsValid);
        Assert.False(ProfileCoreValidator.Validate(xhttpProfile, CoreEngineKind.SingBox).IsValid);

        // Upstream v2rayN bug fix: Shadowsocks 'plain' cipher is valid on Xray, invalid on sing-box
        var ssPlain = new ProxyProfile(
            "p-ss", "SSPlain", ProfileProtocol.Shadowsocks, "example.invalid", 8388,
            Password: "pw", Encryption: "plain");

        Assert.True(ProfileCoreValidator.Validate(ssPlain, CoreEngineKind.Xray).IsValid);
        Assert.False(ProfileCoreValidator.Validate(ssPlain, CoreEngineKind.SingBox).IsValid);

        // REALITY without PublicKey must fail
        var badReality = new ProxyProfile(
            "p-real", "BadReal", ProfileProtocol.VLess, "example.invalid", 443,
            Password: "00000000-0000-0000-0000-000000000002",
            Security: new StreamSecuritySettings(StreamSecurityKind.Reality, PublicKey: ""));

        Assert.False(ProfileCoreValidator.Validate(badReality, CoreEngineKind.Xray).IsValid);
    }

    [Fact]
    public void ShareLinkParser_Parses_Http_Https_Socks_And_Socks5_Links()
    {
        ShareLinkParseResult httpRes = ShareLinkParser.Parse("http://user:p%40ss@proxy.example.invalid:8080#HttpProxy", "sub-1");
        Assert.True(httpRes.Success, httpRes.Error);
        Assert.Equal(ProfileProtocol.Http, httpRes.Profile!.Protocol);
        Assert.Equal("proxy.example.invalid", httpRes.Profile.Host);
        Assert.Equal(8080, httpRes.Profile.Port);
        Assert.Equal("user", httpRes.Profile.Username);
        Assert.Equal("p@ss", httpRes.Profile.Password);
        Assert.False(httpRes.Profile.UseTls);
        Assert.Equal("HttpProxy", httpRes.Profile.Name);

        ShareLinkParseResult httpsRes = ShareLinkParser.Parse("https://secure.example.invalid:8443?sni=cdn.example.invalid&allowInsecure=1#HttpsProxy", "sub-1");
        Assert.True(httpsRes.Success, httpsRes.Error);
        Assert.Equal(ProfileProtocol.Https, httpsRes.Profile!.Protocol);
        Assert.True(httpsRes.Profile.UseTls);
        Assert.Null(httpsRes.Profile.Username);
        Assert.Equal(StreamSecurityKind.Tls, httpsRes.Profile.Security!.Kind);
        Assert.Equal("cdn.example.invalid", httpsRes.Profile.Security.ServerName);
        Assert.True(httpsRes.Profile.Security.AllowInsecure);

        ShareLinkParseResult socks5Res = ShareLinkParser.Parse("socks5://alice:bob@socks.example.invalid:1080#Socks5Node", "sub-1");
        Assert.True(socks5Res.Success, socks5Res.Error);
        Assert.Equal(ProfileProtocol.Socks5, socks5Res.Profile!.Protocol);
        Assert.Equal("alice", socks5Res.Profile.Username);
        Assert.Equal("bob", socks5Res.Profile.Password);

        ShareLinkParseResult openSocks = ShareLinkParser.Parse("socks://1.2.3.4:1080#OpenSocks", "sub-1");
        Assert.True(openSocks.Success, openSocks.Error);
        Assert.Equal(ProfileProtocol.Socks5, openSocks.Profile!.Protocol);
        Assert.Null(openSocks.Profile.Username);

        string b64UserInfo = Convert.ToBase64String(Encoding.UTF8.GetBytes("alice:s3cr3t"));
        ShareLinkParseResult b64Socks = ShareLinkParser.Parse($"socks://{b64UserInfo}@1.2.3.4:1080#B64Socks", "sub-1");
        Assert.True(b64Socks.Success, b64Socks.Error);
        Assert.Equal("alice", b64Socks.Profile!.Username);
        Assert.Equal("s3cr3t", b64Socks.Profile.Password);

        string b64Full = Convert.ToBase64String(Encoding.UTF8.GetBytes("u2:p2@5.6.7.8:1081"));
        ShareLinkParseResult legacySocks = ShareLinkParser.Parse($"socks://{b64Full}#LegacySocks", "sub-1");
        Assert.True(legacySocks.Success, legacySocks.Error);
        Assert.Equal("5.6.7.8", legacySocks.Profile!.Host);
        Assert.Equal(1081, legacySocks.Profile.Port);
        Assert.Equal("u2", legacySocks.Profile.Username);
        Assert.Equal("p2", legacySocks.Profile.Password);
    }
}
