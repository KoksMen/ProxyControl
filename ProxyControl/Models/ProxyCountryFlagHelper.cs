using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Media;

namespace ProxyControl.Models;

/// <summary>
/// Resolves an emoji country flag for a proxy node from its CountryCode, Name, or host/address.
/// Priority:
/// 1. Explicit emoji flag already present in the proxy name.
/// 2. Valid 2-letter ISO CountryCode property.
/// 3. Country name (EN/RU) or standalone 2-letter ISO token in the proxy name.
/// 4. Non-generic country-code TLD of the proxy host.
/// Returns an empty string when the country cannot be determined reliably.
/// </summary>
public static class ProxyCountryFlagHelper
{
    private static readonly Regex IsoTokenRegex = new(
        @"(?<![A-Za-z])([A-Za-z]{2})(?![A-Za-z])",
        RegexOptions.Compiled);

    private static readonly HashSet<string> ValidIsoCodes = new(StringComparer.OrdinalIgnoreCase)
    {
        "AD","AE","AF","AL","AM","AR","AT","AU","AZ",
        "BA","BD","BE","BG","BH","BR","BY",
        "CA","CH","CL","CN","CO","CY","CZ",
        "DE","DK","DZ",
        "EC","EE","EG","ES",
        "FI","FR",
        "GB","GE","GR",
        "HK","HR","HU",
        "ID","IE","IL","IN","IQ","IR","IS","IT",
        "JO","JP",
        "KG","KH","KR","KW","KZ",
        "LA","LB","LT","LU","LV",
        "MA","MD","ME","MK","MM","MN","MO","MT","MX","MY",
        "NG","NL","NO","NZ",
        "OM",
        "PA","PE","PH","PK","PL","PT",
        "QA",
        "RO","RS","RU",
        "SA","SE","SG","SI","SK",
        "TH","TJ","TM","TN","TR","TW",
        "UA","UK","US","UZ",
        "VE","VN",
        "ZA"
    };

    // Ambiguous tokens that commonly appear in proxy names (protocols, tags, numbers) and are not countries.
    private static readonly HashSet<string> IgnoredTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "ID","IP","IS","IN","IT","AT","ON","OF","OR","NO","TO","BY","GO","ME","MY","DO","SO","UP","HI","OK",
        "VS","WS","V4","V6","TX","RX","HD","4K","TV","AI","HQ","DC","EU","NA","AS","LA","SA","AM","PM","GB",
        "MB","KB","MS","SS","VM","VL","TR","TG","VIP","PRO","NEW","OLD","TLS","SSL","TCP","UDP","CDN","DNS",
        "VPN","SSH","FTP","WEB","APP","API","RAW","NET","COM","ORG","EDU","GOV","SUB","ALL","ANY","LOW","TOP"
    };

    private static readonly Dictionary<string, string> CountryNameMap = new(StringComparer.OrdinalIgnoreCase)
    {
        // English
        ["united states"] = "US",
        ["usa"] = "US",
        ["america"] = "US",
        ["germany"] = "DE",
        ["deutschland"] = "DE",
        ["netherlands"] = "NL",
        ["holland"] = "NL",
        ["united kingdom"] = "GB",
        ["great britain"] = "GB",
        ["england"] = "GB",
        ["britain"] = "GB",
        ["france"] = "FR",
        ["finland"] = "FI",
        ["sweden"] = "SE",
        ["switzerland"] = "CH",
        ["poland"] = "PL",
        ["austria"] = "AT",
        ["belgium"] = "BE",
        ["spain"] = "ES",
        ["italy"] = "IT",
        ["portugal"] = "PT",
        ["ireland"] = "IE",
        ["norway"] = "NO",
        ["denmark"] = "DK",
        ["iceland"] = "IS",
        ["czech"] = "CZ",
        ["czechia"] = "CZ",
        ["slovakia"] = "SK",
        ["slovenia"] = "SI",
        ["hungary"] = "HU",
        ["romania"] = "RO",
        ["bulgaria"] = "BG",
        ["greece"] = "GR",
        ["croatia"] = "HR",
        ["serbia"] = "RS",
        ["estonia"] = "EE",
        ["latvia"] = "LV",
        ["lithuania"] = "LT",
        ["ukraine"] = "UA",
        ["belarus"] = "BY",
        ["moldova"] = "MD",
        ["russia"] = "RU",
        ["kazakhstan"] = "KZ",
        ["uzbekistan"] = "UZ",
        ["georgia"] = "GE",
        ["armenia"] = "AM",
        ["azerbaijan"] = "AZ",
        ["turkey"] = "TR",
        ["turkiye"] = "TR",
        ["israel"] = "IL",
        ["uae"] = "AE",
        ["dubai"] = "AE",
        ["cyprus"] = "CY",
        ["canada"] = "CA",
        ["brazil"] = "BR",
        ["argentina"] = "AR",
        ["mexico"] = "MX",
        ["chile"] = "CL",
        ["colombia"] = "CO",
        ["japan"] = "JP",
        ["tokyo"] = "JP",
        ["osaka"] = "JP",
        ["singapore"] = "SG",
        ["hong kong"] = "HK",
        ["hongkong"] = "HK",
        ["taiwan"] = "TW",
        ["south korea"] = "KR",
        ["korea"] = "KR",
        ["seoul"] = "KR",
        ["china"] = "CN",
        ["india"] = "IN",
        ["indonesia"] = "ID",
        ["malaysia"] = "MY",
        ["thailand"] = "TH",
        ["vietnam"] = "VN",
        ["philippines"] = "PH",
        ["australia"] = "AU",
        ["sydney"] = "AU",
        ["new zealand"] = "NZ",
        ["south africa"] = "ZA",
        ["egypt"] = "EG",
        ["luxembourg"] = "LU",
        ["albania"] = "AL",
        ["montenegro"] = "ME",
        ["bosnia"] = "BA",
        ["macedonia"] = "MK",
        ["malta"] = "MT",
        // Cities commonly used in node labels
        ["frankfurt"] = "DE",
        ["berlin"] = "DE",
        ["munich"] = "DE",
        ["amsterdam"] = "NL",
        ["rotterdam"] = "NL",
        ["helsinki"] = "FI",
        ["stockholm"] = "SE",
        ["zurich"] = "CH",
        ["geneva"] = "CH",
        ["paris"] = "FR",
        ["marseille"] = "FR",
        ["london"] = "GB",
        ["manchester"] = "GB",
        ["warsaw"] = "PL",
        ["krakow"] = "PL",
        ["vienna"] = "AT",
        ["prague"] = "CZ",
        ["milan"] = "IT",
        ["rome"] = "IT",
        ["madrid"] = "ES",
        ["barcelona"] = "ES",
        ["lisbon"] = "PT",
        ["dublin"] = "IE",
        ["oslo"] = "NO",
        ["copenhagen"] = "DK",
        ["riga"] = "LV",
        ["tallinn"] = "EE",
        ["vilnius"] = "LT",
        ["istanbul"] = "TR",
        ["almaty"] = "KZ",
        ["astana"] = "KZ",
        ["yerevan"] = "AM",
        ["tbilisi"] = "GE",
        ["moscow"] = "RU",
        ["new york"] = "US",
        ["los angeles"] = "US",
        ["dallas"] = "US",
        ["miami"] = "US",
        ["seattle"] = "US",
        ["chicago"] = "US",
        ["ashburn"] = "US",
        ["toronto"] = "CA",
        ["montreal"] = "CA",
        ["vancouver"] = "CA",
        // Russian
        ["германия"] = "DE",
        ["германии"] = "DE",
        ["нидерланды"] = "NL",
        ["голландия"] = "NL",
        ["амстердам"] = "NL",
        ["финляндия"] = "FI",
        ["хельсинки"] = "FI",
        ["швеция"] = "SE",
        ["стокгольм"] = "SE",
        ["швейцария"] = "CH",
        ["цюрих"] = "CH",
        ["франция"] = "FR",
        ["париж"] = "FR",
        ["польша"] = "PL",
        ["варшава"] = "PL",
        ["великобритания"] = "GB",
        ["англия"] = "GB",
        ["лондон"] = "GB",
        ["сша"] = "US",
        ["америка"] = "US",
        ["австрия"] = "AT",
        ["вена"] = "AT",
        ["бельгия"] = "BE",
        ["испания"] = "ES",
        ["италия"] = "IT",
        ["португалия"] = "PT",
        ["ирландия"] = "IE",
        ["норвегия"] = "NO",
        ["дания"] = "DK",
        ["исландия"] = "IS",
        ["чехия"] = "CZ",
        ["прага"] = "CZ",
        ["словакия"] = "SK",
        ["словения"] = "SI",
        ["венгрия"] = "HU",
        ["румыния"] = "RO",
        ["болгария"] = "BG",
        ["греция"] = "GR",
        ["хорватия"] = "HR",
        ["сербия"] = "RS",
        ["эстония"] = "EE",
        ["таллин"] = "EE",
        ["латвия"] = "LV",
        ["рига"] = "LV",
        ["литва"] = "LT",
        ["вильнюс"] = "LT",
        ["украина"] = "UA",
        ["беларусь"] = "BY",
        ["белоруссия"] = "BY",
        ["молдова"] = "MD",
        ["россия"] = "RU",
        ["москва"] = "RU",
        ["казахстан"] = "KZ",
        ["узбекистан"] = "UZ",
        ["грузия"] = "GE",
        ["тбилиси"] = "GE",
        ["армения"] = "AM",
        ["ереван"] = "AM",
        ["азербайджан"] = "AZ",
        ["турция"] = "TR",
        ["стамбул"] = "TR",
        ["израиль"] = "IL",
        ["оаэ"] = "AE",
        ["дубай"] = "AE",
        ["кипр"] = "CY",
        ["канада"] = "CA",
        ["бразилия"] = "BR",
        ["аргентина"] = "AR",
        ["мексика"] = "MX",
        ["япония"] = "JP",
        ["токио"] = "JP",
        ["сингапур"] = "SG",
        ["гонконг"] = "HK",
        ["тайвань"] = "TW",
        ["корея"] = "KR",
        ["китай"] = "CN",
        ["индия"] = "IN",
        ["индонезия"] = "ID",
        ["малайзия"] = "MY",
        ["таиланд"] = "TH",
        ["вьетнам"] = "VN",
        ["австралия"] = "AU",
        ["люксембург"] = "LU",
        ["албания"] = "AL",
        ["черногория"] = "ME",
        ["франкфурт"] = "DE",
        ["берлин"] = "DE"
    };

    private static readonly HashSet<string> GenericOrAmbiguousTlds = new(StringComparer.OrdinalIgnoreCase)
    {
        "com","net","org","edu","gov","mil","int","info","biz","name","pro","app","dev","io","ai","co","me","tv","cc","ws","to","gg","fm","ly","sh","is","it","in","at","id","la","so","vc","im","to","ac","ag","nu","cx"
    };

    private static readonly ConcurrentDictionary<string, ImageSource> FlagImageCache =
        new(StringComparer.OrdinalIgnoreCase);

    public static string? ResolveCountryCode(string? countryCode, string? name, string? host)
    {
        // 1. Existing emoji flag inside name -> convert regional indicators back to ISO2
        if (!string.IsNullOrEmpty(name))
        {
            string? embedded = ExtractEmojiFlag(name);
            if (!string.IsNullOrEmpty(embedded))
            {
                string? fromEmoji = EmojiFlagToIso(embedded);
                if (fromEmoji != null)
                {
                    return fromEmoji;
                }
            }
        }

        // 2. Explicit CountryCode
        string? normalizedCode = NormalizeIsoCode(countryCode);
        if (normalizedCode != null)
        {
            return normalizedCode;
        }

        // 3. Country/city name or standalone ISO token in Name
        if (!string.IsNullOrWhiteSpace(name))
        {
            string? fromName = TryResolveCodeFromName(name);
            if (fromName != null)
            {
                return fromName;
            }
        }

        // 4. ccTLD of host
        if (!string.IsNullOrWhiteSpace(host))
        {
            string? fromHost = TryResolveCodeFromHost(host);
            if (fromHost != null)
            {
                return fromHost;
            }
        }

        return null;
    }

    public static string ResolveFlag(string? countryCode, string? name, string? host)
    {
        if (!string.IsNullOrEmpty(name))
        {
            string? embedded = ExtractEmojiFlag(name);
            if (!string.IsNullOrEmpty(embedded))
            {
                return embedded;
            }
        }

        string? code = ResolveCountryCode(countryCode, name, host);
        return code != null ? IsoToFlagEmoji(code) : string.Empty;
    }

    public static ImageSource? CreateFlagImage(string? countryCode)
    {
        string? code = NormalizeIsoCode(countryCode);
        if (code == null)
        {
            return null;
        }

        return FlagImageCache.GetOrAdd(code, BuildFlagDrawingImage);
    }

    private static string? EmojiFlagToIso(string emoji)
    {
        if (emoji.Length < 4 ||
            !char.IsHighSurrogate(emoji[0]) || !char.IsLowSurrogate(emoji[1]) ||
            !char.IsHighSurrogate(emoji[2]) || !char.IsLowSurrogate(emoji[3]))
        {
            return null;
        }

        int cp1 = char.ConvertToUtf32(emoji[0], emoji[1]);
        int cp2 = char.ConvertToUtf32(emoji[2], emoji[3]);
        if (!IsRegionalIndicator(cp1) || !IsRegionalIndicator(cp2))
        {
            return null;
        }

        char c1 = (char)('A' + (cp1 - 0x1F1E6));
        char c2 = (char)('A' + (cp2 - 0x1F1E6));
        return NormalizeIsoCode(new string(new[] { c1, c2 }));
    }

    private static SolidColorBrush Hex(string hex)
    {
        var color = (Color)ColorConverter.ConvertFromString(hex);
        var brush = new SolidColorBrush(color);
        brush.Freeze();
        return brush;
    }

    private static void Rect(DrawingGroup g, string hex, double x, double y, double w, double h)
    {
        var geo = new RectangleGeometry(new Rect(x, y, w, h));
        geo.Freeze();
        var gd = new GeometryDrawing(Hex(hex), null, geo);
        gd.Freeze();
        g.Children.Add(gd);
    }

    private static void HStripes(DrawingGroup g, params string[] colors)
    {
        double h = 14.0 / colors.Length;
        for (int i = 0; i < colors.Length; i++)
        {
            Rect(g, colors[i], 0, i * h, 20, h + 0.05);
        }
    }

    private static void VStripes(DrawingGroup g, params string[] colors)
    {
        double w = 20.0 / colors.Length;
        for (int i = 0; i < colors.Length; i++)
        {
            Rect(g, colors[i], i * w, 0, w + 0.05, 14);
        }
    }

    private static void Circle(DrawingGroup g, string hex, double cx, double cy, double r)
    {
        var geo = new EllipseGeometry(new Point(cx, cy), r, r);
        geo.Freeze();
        var gd = new GeometryDrawing(Hex(hex), null, geo);
        gd.Freeze();
        g.Children.Add(gd);
    }

    private static void Poly(DrawingGroup g, string hex, params Point[] pts)
    {
        var geo = new StreamGeometry();
        using (var ctx = geo.Open())
        {
            ctx.BeginFigure(pts[0], true, true);
            for (int i = 1; i < pts.Length; i++)
            {
                ctx.LineTo(pts[i], false, false);
            }
        }
        geo.Freeze();
        var gd = new GeometryDrawing(Hex(hex), null, geo);
        gd.Freeze();
        g.Children.Add(gd);
    }

    private static void NordicCross(DrawingGroup g, string bg, string cross, double crossX = 6, double crossW = 2.6, string? innerCross = null, double innerW = 1.4)
    {
        Rect(g, bg, 0, 0, 20, 14);
        Rect(g, cross, crossX, 0, crossW, 14);
        Rect(g, cross, 0, (14 - crossW) / 2, 20, crossW);
        if (innerCross != null)
        {
            Rect(g, innerCross, crossX + (crossW - innerW) / 2, 0, innerW, 14);
            Rect(g, innerCross, 0, (14 - innerW) / 2, 20, innerW);
        }
    }

    private static void Line(DrawingGroup g, string hex, double x1, double y1, double x2, double y2, double thickness)
    {
        var pen = new Pen(Hex(hex), thickness);
        pen.Freeze();
        var geo = new LineGeometry(new Point(x1, y1), new Point(x2, y2));
        geo.Freeze();
        var gd = new GeometryDrawing(null, pen, geo);
        gd.Freeze();
        g.Children.Add(gd);
    }

    private static void UnionJack(DrawingGroup g)
    {
        Rect(g, "#012169", 0, 0, 20, 14);
        Line(g, "#FFFFFF", 0, 0, 20, 14, 3.2);
        Line(g, "#FFFFFF", 20, 0, 0, 14, 3.2);
        Line(g, "#C8102E", 0, 0, 20, 14, 1.4);
        Line(g, "#C8102E", 20, 0, 0, 14, 1.4);
        Rect(g, "#FFFFFF", 8, 0, 4, 14);
        Rect(g, "#FFFFFF", 0, 5, 20, 4);
        Rect(g, "#C8102E", 8.8, 0, 2.4, 14);
        Rect(g, "#C8102E", 0, 5.8, 20, 2.4);
    }

    private static void UnionCanton(DrawingGroup g, string bg, string starColor)
    {
        // Miniature Union Jack in upper-left canton
        Rect(g, bg, 0, 0, 20, 14);
        Rect(g, "#012169", 0, 0, 10, 7);
        Line(g, "#FFFFFF", 0, 0, 10, 7, 1.8);
        Line(g, "#FFFFFF", 10, 0, 0, 7, 1.8);
        Line(g, "#C8102E", 0, 0, 10, 7, 0.8);
        Line(g, "#C8102E", 10, 0, 0, 7, 0.8);
        Rect(g, "#FFFFFF", 4, 0, 2, 7);
        Rect(g, "#FFFFFF", 0, 2.5, 10, 2);
        Rect(g, "#C8102E", 4.4, 0, 1.2, 7);
        Rect(g, "#C8102E", 0, 2.9, 10, 1.2);
        Circle(g, starColor, 15.2, 3.4, 0.9);
        Circle(g, starColor, 17.5, 5.8, 0.8);
        Circle(g, starColor, 13.0, 6.2, 0.8);
        Circle(g, starColor, 15.2, 10.6, 1.0);
    }

    private static ImageSource BuildFlagDrawingImage(string code)
    {
        var g = new DrawingGroup();
        var clip = new RectangleGeometry(new Rect(0, 0, 20, 14));
        clip.Freeze();
        g.ClipGeometry = clip;

        switch (code.ToUpperInvariant())
        {
            case "US":
                HStripes(g, "#B22234", "#FFFFFF", "#B22234", "#FFFFFF", "#B22234", "#FFFFFF", "#B22234");
                Rect(g, "#3C3B6E", 0, 0, 9, 7.6);
                for (int r = 0; r < 3; r++)
                    for (int c = 0; c < 4; c++)
                        Circle(g, "#FFFFFF", 1.3 + c * 2.1, 1.4 + r * 2.3, 0.45);
                break;
            case "DE": HStripes(g, "#000000", "#DD0000", "#FFCE00"); break;
            case "NL": HStripes(g, "#AE1C28", "#FFFFFF", "#21468B"); break;
            case "GB": UnionJack(g); break;
            case "FR": VStripes(g, "#002395", "#FFFFFF", "#ED2939"); break;
            case "FI": NordicCross(g, "#FFFFFF", "#003580"); break;
            case "SE": NordicCross(g, "#006AA7", "#FECC00"); break;
            case "NO": NordicCross(g, "#BA0C2F", "#FFFFFF", 6, 3.4, "#00205B", 1.7); break;
            case "DK": NordicCross(g, "#C60C30", "#FFFFFF", 6, 2.2); break;
            case "IS": NordicCross(g, "#02529C", "#FFFFFF", 6, 3.2, "#DC1E35", 1.6); break;
            case "CH":
                Rect(g, "#DA291C", 0, 0, 20, 14);
                Rect(g, "#FFFFFF", 8.4, 2.8, 3.2, 8.4);
                Rect(g, "#FFFFFF", 5.8, 5.4, 8.4, 3.2);
                break;
            case "AT": HStripes(g, "#ED2939", "#FFFFFF", "#ED2939"); break;
            case "PL": HStripes(g, "#FFFFFF", "#DC143C"); break;
            case "CZ":
                HStripes(g, "#FFFFFF", "#D7141A");
                Poly(g, "#11457E", new Point(0, 0), new Point(9.5, 7), new Point(0, 14));
                break;
            case "IT": VStripes(g, "#009246", "#FFFFFF", "#CE2B37"); break;
            case "ES":
                Rect(g, "#AA151B", 0, 0, 20, 14);
                Rect(g, "#F1BF00", 0, 3.5, 20, 7);
                break;
            case "PT":
                Rect(g, "#006600", 0, 0, 8, 14);
                Rect(g, "#FF0000", 8, 0, 12, 14);
                Circle(g, "#FFCC00", 8, 7, 2.2);
                Circle(g, "#FFFFFF", 8, 7, 1.3);
                break;
            case "BE": VStripes(g, "#000000", "#FAE042", "#ED2939"); break;
            case "IE": VStripes(g, "#169B62", "#FFFFFF", "#FF883E"); break;
            case "RO": VStripes(g, "#002B7F", "#FCD116", "#CE1126"); break;
            case "BG": HStripes(g, "#FFFFFF", "#00966E", "#D62612"); break;
            case "HU": HStripes(g, "#CE2939", "#FFFFFF", "#477050"); break;
            case "UA": HStripes(g, "#0057B7", "#FFD700"); break;
            case "RU": HStripes(g, "#FFFFFF", "#0039A6", "#D52B1E"); break;
            case "BY":
                Rect(g, "#D22730", 0, 0, 20, 9.3);
                Rect(g, "#009739", 0, 9.3, 20, 4.7);
                Rect(g, "#FFFFFF", 0, 0, 2.4, 14);
                Rect(g, "#D22730", 0.7, 1.5, 1.0, 11);
                break;
            case "KZ":
                Rect(g, "#00AFCA", 0, 0, 20, 14);
                Circle(g, "#FEC50C", 10, 6.8, 2.5);
                Rect(g, "#FEC50C", 0.8, 1.5, 1.0, 11);
                break;
            case "TR":
                Rect(g, "#E30A17", 0, 0, 20, 14);
                Circle(g, "#FFFFFF", 7.8, 7, 3.4);
                Circle(g, "#E30A17", 8.8, 7, 2.7);
                Circle(g, "#FFFFFF", 12.2, 7, 1.1);
                break;
            case "IL":
                Rect(g, "#FFFFFF", 0, 0, 20, 14);
                Rect(g, "#0038B8", 0, 1.6, 20, 1.8);
                Rect(g, "#0038B8", 0, 10.6, 20, 1.8);
                Poly(g, "#0038B8", new Point(10, 4.4), new Point(12.2, 8.4), new Point(7.8, 8.4));
                Poly(g, "#0038B8", new Point(10, 9.6), new Point(12.2, 5.6), new Point(7.8, 5.6));
                Circle(g, "#FFFFFF", 10, 7, 0.9);
                break;
            case "AE":
                HStripes(g, "#00732F", "#FFFFFF", "#000000");
                Rect(g, "#FF0000", 0, 0, 5.2, 14);
                break;
            case "JP":
                Rect(g, "#FFFFFF", 0, 0, 20, 14);
                Circle(g, "#BC002D", 10, 7, 3.9);
                break;
            case "SG":
                HStripes(g, "#EF3340", "#FFFFFF");
                Circle(g, "#FFFFFF", 4.6, 3.5, 2.2);
                Circle(g, "#EF3340", 5.4, 3.5, 1.85);
                Circle(g, "#FFFFFF", 6.5, 2.4, 0.45);
                Circle(g, "#FFFFFF", 7.5, 3.4, 0.45);
                Circle(g, "#FFFFFF", 6.5, 4.5, 0.45);
                break;
            case "HK":
                Rect(g, "#DE2910", 0, 0, 20, 14);
                Circle(g, "#FFFFFF", 10, 7, 2.8);
                Circle(g, "#DE2910", 10, 7, 1.1);
                break;
            case "KR":
                Rect(g, "#FFFFFF", 0, 0, 20, 14);
                Circle(g, "#CD2E3A", 10, 7, 3.4);
                Poly(g, "#0047A0", new Point(6.6, 7), new Point(13.4, 7), new Point(12.4, 9.6), new Point(10, 10.4), new Point(7.6, 9.6));
                Line(g, "#000000", 3.2, 2.4, 5.4, 4.6, 1.0);
                Line(g, "#000000", 16.8, 2.4, 14.6, 4.6, 1.0);
                Line(g, "#000000", 3.2, 11.6, 5.4, 9.4, 1.0);
                Line(g, "#000000", 16.8, 11.6, 14.6, 9.4, 1.0);
                break;
            case "TW":
                Rect(g, "#FE0000", 0, 0, 20, 14);
                Rect(g, "#000095", 0, 0, 10, 7);
                Circle(g, "#FFFFFF", 5, 3.5, 2.0);
                break;
            case "IN":
                HStripes(g, "#FF9933", "#FFFFFF", "#138808");
                Circle(g, "#000080", 10, 7, 1.6);
                Circle(g, "#FFFFFF", 10, 7, 1.0);
                Circle(g, "#000080", 10, 7, 0.45);
                break;
            case "AU": UnionCanton(g, "#00008B", "#FFFFFF"); break;
            case "NZ": UnionCanton(g, "#00247D", "#CC142B"); break;
            case "CA":
                Rect(g, "#FF0000", 0, 0, 5, 14);
                Rect(g, "#FFFFFF", 5, 0, 10, 14);
                Rect(g, "#FF0000", 15, 0, 5, 14);
                Poly(g, "#FF0000", new Point(10, 3.4), new Point(11.3, 6.2), new Point(12.8, 5.8), new Point(11.8, 8.2), new Point(10.5, 8.6), new Point(10.4, 10.6), new Point(9.6, 10.6), new Point(9.5, 8.6), new Point(8.2, 8.2), new Point(7.2, 5.8), new Point(8.7, 6.2));
                break;
            case "BR":
                Rect(g, "#009B3A", 0, 0, 20, 14);
                Poly(g, "#FEDF00", new Point(10, 1.6), new Point(17.8, 7), new Point(10, 12.4), new Point(2.2, 7));
                Circle(g, "#002776", 10, 7, 2.8);
                Line(g, "#FFFFFF", 7.4, 6.4, 12.6, 7.6, 0.7);
                break;
            case "MX":
                VStripes(g, "#006847", "#FFFFFF", "#CE1126");
                Circle(g, "#8C5A2B", 10, 7, 1.4);
                break;
            case "AR":
                HStripes(g, "#74ACDF", "#FFFFFF", "#74ACDF");
                Circle(g, "#F6B40E", 10, 7, 1.5);
                break;
            case "CL":
                HStripes(g, "#FFFFFF", "#D52B1E");
                Rect(g, "#0039A6", 0, 0, 7, 7);
                Circle(g, "#FFFFFF", 3.5, 3.5, 1.4);
                break;
            case "ZA":
                Rect(g, "#E03C31", 0, 0, 20, 4.7);
                Rect(g, "#FFFFFF", 0, 4.7, 20, 4.6);
                Rect(g, "#001489", 0, 9.3, 20, 4.7);
                Poly(g, "#007749", new Point(0, 0), new Point(10, 7), new Point(20, 7), new Point(20, 8.2), new Point(10, 8.2), new Point(0, 14), new Point(0, 11.4), new Point(6.6, 7), new Point(0, 2.6));
                Poly(g, "#FFB81C", new Point(0, 2.2), new Point(6.8, 7), new Point(0, 11.8), new Point(0, 10.2), new Point(4.6, 7), new Point(0, 3.8));
                Poly(g, "#000000", new Point(0, 3.6), new Point(4.8, 7), new Point(0, 10.4));
                break;
            case "LT": HStripes(g, "#FDB913", "#006A44", "#C1272D"); break;
            case "LV":
                Rect(g, "#9E3039", 0, 0, 20, 5.6);
                Rect(g, "#FFFFFF", 0, 5.6, 20, 2.8);
                Rect(g, "#9E3039", 0, 8.4, 20, 5.6);
                break;
            case "EE": HStripes(g, "#0072CE", "#000000", "#FFFFFF"); break;
            case "MD":
                VStripes(g, "#0046AE", "#FFD200", "#CC092F");
                Circle(g, "#8C5A2B", 10, 7, 1.3);
                break;
            case "GE":
                Rect(g, "#FFFFFF", 0, 0, 20, 14);
                Rect(g, "#FF0000", 8.6, 0, 2.8, 14);
                Rect(g, "#FF0000", 0, 5.6, 20, 2.8);
                Circle(g, "#FF0000", 4.3, 2.8, 0.9);
                Circle(g, "#FF0000", 15.7, 2.8, 0.9);
                Circle(g, "#FF0000", 4.3, 11.2, 0.9);
                Circle(g, "#FF0000", 15.7, 11.2, 0.9);
                break;
            case "AM": HStripes(g, "#D90012", "#0033A0", "#F2A800"); break;
            case "AZ":
                HStripes(g, "#00B5E2", "#EF3340", "#509E2F");
                Circle(g, "#FFFFFF", 9.6, 7, 1.6);
                Circle(g, "#EF3340", 10.1, 7, 1.3);
                Circle(g, "#FFFFFF", 11.6, 7, 0.6);
                break;
            case "UZ":
                Rect(g, "#1EB53A", 0, 0, 20, 14);
                Rect(g, "#FFFFFF", 0, 4.4, 20, 5.2);
                Rect(g, "#0099B5", 0, 0, 20, 4.2);
                Rect(g, "#CE1126", 0, 4.2, 20, 0.5);
                Rect(g, "#CE1126", 0, 9.3, 20, 0.5);
                Rect(g, "#1EB53A", 0, 9.8, 20, 4.2);
                Circle(g, "#FFFFFF", 3.6, 2.1, 1.2);
                Circle(g, "#0099B5", 4.1, 2.1, 1.0);
                break;
            case "RS": HStripes(g, "#C6363C", "#0C4076", "#FFFFFF"); break;
            case "HR":
                HStripes(g, "#FF0000", "#FFFFFF", "#171796");
                Rect(g, "#FF0000", 8.4, 4.4, 3.2, 4.2);
                Rect(g, "#FFFFFF", 8.4, 4.4, 1.6, 2.1);
                Rect(g, "#FFFFFF", 10.0, 6.5, 1.6, 2.1);
                break;
            case "SK":
                HStripes(g, "#FFFFFF", "#0B4EA2", "#EE1C25");
                Circle(g, "#EE1C25", 5.5, 7, 2.2);
                Rect(g, "#FFFFFF", 5.1, 5.3, 0.8, 3.0);
                Rect(g, "#FFFFFF", 4.2, 6.1, 2.6, 0.7);
                break;
            case "SI":
                HStripes(g, "#FFFFFF", "#005CE6", "#FF0000");
                Circle(g, "#005CE6", 5.2, 4.8, 1.6);
                break;
            case "GR":
                HStripes(g, "#0D5EAF", "#FFFFFF", "#0D5EAF", "#FFFFFF", "#0D5EAF", "#FFFFFF", "#0D5EAF", "#FFFFFF", "#0D5EAF");
                Rect(g, "#0D5EAF", 0, 0, 7.8, 7.8);
                Rect(g, "#FFFFFF", 3.1, 0, 1.6, 7.8);
                Rect(g, "#FFFFFF", 0, 3.1, 7.8, 1.6);
                break;
            case "CY":
                Rect(g, "#FFFFFF", 0, 0, 20, 14);
                Poly(g, "#D57800", new Point(6, 7.8), new Point(10.5, 5.2), new Point(14.5, 4.4), new Point(12.2, 7.2), new Point(8.2, 8.8));
                Line(g, "#4E5B31", 7.2, 10.6, 10, 11.4, 0.8);
                Line(g, "#4E5B31", 12.8, 10.6, 10, 11.4, 0.8);
                break;
            case "MT":
                Rect(g, "#FFFFFF", 0, 0, 10, 14);
                Rect(g, "#CF142B", 10, 0, 10, 14);
                Rect(g, "#CCCCCC", 2.0, 2.0, 2.2, 2.2);
                break;
            case "LU": HStripes(g, "#ED2939", "#FFFFFF", "#00A1DE"); break;
            case "CN":
                Rect(g, "#DE2910", 0, 0, 20, 14);
                Circle(g, "#FFDE00", 4.2, 4.2, 1.7);
                Circle(g, "#FFDE00", 7.2, 2.0, 0.55);
                Circle(g, "#FFDE00", 8.2, 3.5, 0.55);
                Circle(g, "#FFDE00", 8.0, 5.4, 0.55);
                Circle(g, "#FFDE00", 6.8, 6.6, 0.55);
                break;
            case "VN":
                Rect(g, "#DA251D", 0, 0, 20, 14);
                Poly(g, "#FFFF00", new Point(10, 3.2), new Point(11.1, 6.2), new Point(14.2, 6.2), new Point(11.7, 8.0), new Point(12.6, 11.0), new Point(10, 9.2), new Point(7.4, 11.0), new Point(8.3, 8.0), new Point(5.8, 6.2), new Point(8.9, 6.2));
                break;
            case "TH":
                Rect(g, "#A51931", 0, 0, 20, 14);
                Rect(g, "#F4F5F8", 0, 2.3, 20, 9.4);
                Rect(g, "#2D2A4A", 0, 4.6, 20, 4.8);
                break;
            case "ID": HStripes(g, "#CE1126", "#FFFFFF"); break;
            case "MY":
                HStripes(g, "#CC0001", "#FFFFFF", "#CC0001", "#FFFFFF", "#CC0001", "#FFFFFF", "#CC0001");
                Rect(g, "#010066", 0, 0, 10, 7.6);
                Circle(g, "#FFCC00", 4.6, 3.8, 2.1);
                Circle(g, "#010066", 5.3, 3.8, 1.75);
                Circle(g, "#FFCC00", 7.0, 3.8, 0.85);
                break;
            case "PH":
                HStripes(g, "#0038A8", "#CE1126");
                Poly(g, "#FFFFFF", new Point(0, 0), new Point(9, 7), new Point(0, 14));
                Circle(g, "#FCD116", 3.1, 7, 1.6);
                break;
            default:
                // Fallback clean pill with neutral bands for unlisted ISO codes
                HStripes(g, "#4B5563", "#9CA3AF", "#4B5563");
                break;
        }

        g.Freeze();
        var image = new DrawingImage(g);
        image.Freeze();
        return image;
    }

    public static string? ExtractEmojiFlag(string text)
    {
        for (int i = 0; i <= text.Length - 4; i++)
        {
            if (char.IsHighSurrogate(text[i]) && char.IsLowSurrogate(text[i + 1]) &&
                char.IsHighSurrogate(text[i + 2]) && char.IsLowSurrogate(text[i + 3]))
            {
                int cp1 = char.ConvertToUtf32(text[i], text[i + 1]);
                int cp2 = char.ConvertToUtf32(text[i + 2], text[i + 3]);
                if (IsRegionalIndicator(cp1) && IsRegionalIndicator(cp2))
                {
                    return text.Substring(i, 4);
                }
            }
        }

        return null;
    }

    private static bool IsRegionalIndicator(int codePoint) => codePoint is >= 0x1F1E6 and <= 0x1F1FF;

    private static string? NormalizeIsoCode(string? code)
    {
        if (string.IsNullOrWhiteSpace(code))
        {
            return null;
        }

        string trimmed = code.Trim().ToUpperInvariant();
        if (trimmed.Length != 2)
        {
            return null;
        }

        if (trimmed == "UK")
        {
            trimmed = "GB";
        }

        return ValidIsoCodes.Contains(trimmed) ? trimmed : null;
    }

    private static string? TryResolveCodeFromName(string name)
    {
        string lower = name.ToLowerInvariant();
        foreach (var kv in CountryNameMap)
        {
            if (lower.Contains(kv.Key, StringComparison.Ordinal))
            {
                return kv.Value;
            }
        }

        foreach (Match match in IsoTokenRegex.Matches(name))
        {
            string token = match.Groups[1].Value.ToUpperInvariant();
            if (IgnoredTokens.Contains(token))
            {
                continue;
            }

            if (token == "UK")
            {
                return "GB";
            }

            if (ValidIsoCodes.Contains(token))
            {
                return token;
            }
        }

        return null;
    }

    private static string? TryResolveCodeFromHost(string host)
    {
        string trimmed = host.Trim().TrimEnd('.');
        int lastDot = trimmed.LastIndexOf('.');
        if (lastDot < 0 || lastDot == trimmed.Length - 1)
        {
            return null;
        }

        string tld = trimmed[(lastDot + 1)..];
        if (tld.Length != 2 || !char.IsAsciiLetter(tld[0]) || !char.IsAsciiLetter(tld[1]))
        {
            return null;
        }

        if (GenericOrAmbiguousTlds.Contains(tld))
        {
            return null;
        }

        return NormalizeIsoCode(tld);
    }

    public static string IsoToFlagEmoji(string iso2)
    {
        if (string.IsNullOrWhiteSpace(iso2) || iso2.Length != 2)
        {
            return string.Empty;
        }

        char c1 = char.ToUpperInvariant(iso2[0]);
        char c2 = char.ToUpperInvariant(iso2[1]);
        if (c1 is < 'A' or > 'Z' || c2 is < 'A' or > 'Z')
        {
            return string.Empty;
        }

        int ri1 = 0x1F1E6 + (c1 - 'A');
        int ri2 = 0x1F1E6 + (c2 - 'A');
        return char.ConvertFromUtf32(ri1) + char.ConvertFromUtf32(ri2);
    }
}
