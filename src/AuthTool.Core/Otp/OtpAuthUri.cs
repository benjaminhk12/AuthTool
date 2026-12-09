using System.Text;

namespace AuthTool.Core.Otp;

/// <summary>Parses and builds otpauth://totp/... URIs (the format inside 2FA QR codes).</summary>
public static class OtpAuthUri
{
    public static OtpSettings Parse(string uri)
    {
        uri = uri.Trim();
        if (!uri.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase))
            throw new FormatException("Not an otpauth:// link.");

        string rest = uri["otpauth://".Length..];
        int slash = rest.IndexOf('/');
        if (slash < 0) throw new FormatException("The otpauth link has no label.");
        string type = rest[..slash].ToLowerInvariant();
        if (type == "hotp")
            throw new NotSupportedException("Counter-based (HOTP) codes are not supported, only time-based (TOTP).");
        if (type != "totp") throw new FormatException($"Unknown otpauth type '{type}'.");

        rest = rest[(slash + 1)..];
        string labelPart = rest, query = "";
        int q = rest.IndexOf('?');
        if (q >= 0) { labelPart = rest[..q]; query = rest[(q + 1)..]; }

        string label = Uri.UnescapeDataString(labelPart.Replace('+', ' '));
        string issuer = "", account = label;
        int colon = label.IndexOf(':');
        if (colon >= 0) { issuer = label[..colon].Trim(); account = label[(colon + 1)..].Trim(); }

        var p = ParseQuery(query);
        if (!p.TryGetValue("secret", out var secret) || secret.Length == 0)
            throw new FormatException("The otpauth link has no secret.");
        if (p.TryGetValue("issuer", out var iss) && iss.Length > 0) issuer = iss;

        return new OtpSettings
        {
            Secret = Base32.Decode(secret),
            Issuer = issuer,
            Account = account,
            Algorithm = ParseAlgorithm(p.GetValueOrDefault("algorithm")),
            Digits = int.TryParse(p.GetValueOrDefault("digits"), out int d) ? d : 6,
            Period = int.TryParse(p.GetValueOrDefault("period"), out int per) && per > 0 ? per : 30,
        };
    }

    public static string Build(OtpSettings s)
    {
        string label = s.Issuer.Length > 0 ? $"{s.Issuer}:{s.Account}" : s.Account;
        var sb = new StringBuilder("otpauth://totp/");
        sb.Append(Uri.EscapeDataString(label)).Append("?secret=").Append(s.SecretBase32);
        if (s.Issuer.Length > 0) sb.Append("&issuer=").Append(Uri.EscapeDataString(s.Issuer));
        if (s.Algorithm != OtpAlgorithm.Sha1) sb.Append("&algorithm=").Append(AlgorithmName(s.Algorithm));
        if (s.Digits != 6) sb.Append("&digits=").Append(s.Digits);
        if (s.Period != 30) sb.Append("&period=").Append(s.Period);
        return sb.ToString();
    }

    public static OtpAlgorithm ParseAlgorithm(string? name)
    {
        string n = (name ?? "").ToUpperInvariant().Replace("-", "").Replace("HMAC", "");
        return n switch
        {
            "SHA256" => OtpAlgorithm.Sha256,
            "SHA512" => OtpAlgorithm.Sha512,
            "" or "SHA1" => OtpAlgorithm.Sha1,
            _ => throw new NotSupportedException($"Unsupported OTP algorithm '{name}'."),
        };
    }

    public static string AlgorithmName(OtpAlgorithm a) => a switch
    {
        OtpAlgorithm.Sha256 => "SHA256",
        OtpAlgorithm.Sha512 => "SHA512",
        _ => "SHA1",
    };

    internal static Dictionary<string, string> ParseQuery(string query)
    {
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var part in query.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = part.IndexOf('=');
            string k = eq < 0 ? part : part[..eq];
            string v = eq < 0 ? "" : part[(eq + 1)..];
            d[Uri.UnescapeDataString(k.Replace('+', ' '))] = Uri.UnescapeDataString(v.Replace('+', ' '));
        }
        return d;
    }
}
