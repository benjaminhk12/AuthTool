using System.Text.Json;
using System.Text.RegularExpressions;
using AuthTool.Core.Otp;

namespace AuthTool.Core.Import;

/// <summary>
/// Pulls 2FA accounts out of whatever the user pastes or loads:
/// otpauth:// links, Google Authenticator otpauth-migration:// links,
/// and JSON backups such as the "Authenticator" Chrome extension's.
/// </summary>
public static partial class OtpImportParser
{
    public sealed class Result
    {
        public List<OtpSettings> Accounts { get; } = [];
        public List<string> Problems { get; } = [];
        public List<string> Notes { get; } = [];
    }

    [GeneratedRegex(@"otpauth(-migration)?://[^\s""'<>\\]+", RegexOptions.IgnoreCase)]
    private static partial Regex LinkRegex();

    public static Result Parse(string text)
    {
        var result = new Result();
        text = text.Trim();
        if (text.Length == 0) return result;

        if (text.StartsWith('{') || text.StartsWith('['))
        {
            try
            {
                using var doc = JsonDocument.Parse(text);
                int before = result.Accounts.Count;
                WalkJson(doc.RootElement, result);
                if (result.Accounts.Count > before || result.Problems.Count > 0) return Dedupe(result);
            }
            catch (JsonException)
            {
                // Not JSON after all (or an encrypted backup); fall through to link scanning.
            }
        }

        foreach (Match m in LinkRegex().Matches(text))
            AddLink(m.Value, result);

        if (result.Accounts.Count == 0 && result.Problems.Count == 0)
            result.Problems.Add("No 2FA links or secrets were found. Paste otpauth:// links, a Google Authenticator export link, or a JSON backup.");
        return Dedupe(result);
    }

    public static void AddLink(string link, Result result)
    {
        try
        {
            if (GoogleAuthenticatorMigration.IsMigrationUri(link))
            {
                var g = GoogleAuthenticatorMigration.Parse(link);
                result.Accounts.AddRange(g.Accounts);
                result.Problems.AddRange(g.Skipped);
                if (g.BatchSize > 1)
                    result.Notes.Add($"Google Authenticator export part {g.BatchIndex + 1} of {g.BatchSize}. Scan every QR code to get all accounts.");
            }
            else
            {
                result.Accounts.Add(OtpAuthUri.Parse(link));
            }
        }
        catch (Exception ex) when (ex is FormatException or NotSupportedException)
        {
            result.Problems.Add($"{Shorten(link)}: {ex.Message}");
        }
    }

    private static void WalkJson(JsonElement e, Result result)
    {
        switch (e.ValueKind)
        {
            case JsonValueKind.Array:
                foreach (var item in e.EnumerateArray()) WalkJson(item, result);
                break;
            case JsonValueKind.Object:
                bool encrypted = TryGetString(e, "enc", out _) ||
                    e.TryGetProperty("encrypted", out var enc) && enc.ValueKind == JsonValueKind.True;
                if (encrypted)
                {
                    const string msg = "This backup is encrypted. Export it again without a password, or export as plain text / QR codes.";
                    if (!result.Problems.Contains(msg)) result.Problems.Add(msg);
                    break;
                }
                if (TryGetString(e, "secret", out var secret))
                {
                    AddJsonAccount(e, secret, result);
                    break;
                }
                foreach (var prop in e.EnumerateObject()) WalkJson(prop.Value, result);
                break;
            case JsonValueKind.String:
                var s = e.GetString() ?? "";
                if (s.StartsWith("otpauth", StringComparison.OrdinalIgnoreCase)) AddLink(s, result);
                break;
        }
    }

    private static void AddJsonAccount(JsonElement e, string secret, Result result)
    {
        string issuer = TryGetString(e, "issuer", out var i) ? i : "";
        string account = TryGetString(e, "account", out var a) ? a
            : TryGetString(e, "name", out var n) ? n
            : TryGetString(e, "label", out var l) ? l : "";
        string type = TryGetString(e, "type", out var t) ? t.ToLowerInvariant() : "totp";
        string label = issuer.Length > 0 ? $"{issuer} ({account})" : account;

        if (type is "hotp" or "hhex") { result.Problems.Add($"{label}: counter-based (HOTP) codes are not supported"); return; }
        if (type is "battle" or "steam") { result.Problems.Add($"{label}: {type} codes are not supported"); return; }

        try
        {
            byte[] key = type == "hex" ? Convert.FromHexString(secret) : Base32.Decode(secret);
            result.Accounts.Add(new OtpSettings
            {
                Secret = key,
                Issuer = issuer,
                Account = account,
                Algorithm = OtpAuthUri.ParseAlgorithm(TryGetString(e, "algorithm", out var alg) ? alg : null),
                Digits = TryGetInt(e, "digits") ?? 6,
                Period = TryGetInt(e, "period") is int p and > 0 ? p : 30,
            });
        }
        catch (Exception ex) when (ex is FormatException or NotSupportedException)
        {
            result.Problems.Add($"{label}: {ex.Message}");
        }
    }

    private static bool TryGetString(JsonElement e, string name, out string value)
    {
        foreach (var p in e.EnumerateObject())
        {
            if (string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase) && p.Value.ValueKind == JsonValueKind.String)
            {
                value = p.Value.GetString() ?? "";
                return true;
            }
        }
        value = "";
        return false;
    }

    private static int? TryGetInt(JsonElement e, string name)
    {
        foreach (var p in e.EnumerateObject())
        {
            if (!string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase)) continue;
            if (p.Value.ValueKind == JsonValueKind.Number && p.Value.TryGetInt32(out int n)) return n;
            if (p.Value.ValueKind == JsonValueKind.String && int.TryParse(p.Value.GetString(), out n)) return n;
        }
        return null;
    }

    private static Result Dedupe(Result r)
    {
        var seen = new HashSet<string>();
        r.Accounts.RemoveAll(a => !seen.Add(a.SecretBase32 + "|" + a.Issuer + "|" + a.Account));
        return r;
    }

    private static string Shorten(string s) => s.Length <= 48 ? s : s[..45] + "...";
}
