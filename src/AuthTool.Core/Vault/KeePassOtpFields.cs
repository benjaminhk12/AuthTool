using System.Text;
using AuthTool.Core.Otp;
using KeePassLib;
using KeePassLib.Security;

namespace AuthTool.Core.Vault;

/// <summary>
/// Reads and writes TOTP settings stored in KeePass entries.
/// Writes KeePass 2's native format (2.47+), the one its own OTP dialog and
/// {TIMEOTP} placeholder use. Also reads the KeePassXC "otp" field and the
/// older KeeTrayTOTP / TrayTOTP plugin fields.
/// </summary>
public static class KeePassOtpFields
{
    public const string SecretBase32 = "TimeOtp-Secret-Base32";
    public const string SecretUtf8 = "TimeOtp-Secret";
    public const string SecretHex = "TimeOtp-Secret-Hex";
    public const string SecretBase64 = "TimeOtp-Secret-Base64";
    public const string Length = "TimeOtp-Length";
    public const string Period = "TimeOtp-Period";
    public const string Algorithm = "TimeOtp-Algorithm";
    public const string KeePassXcOtp = "otp";
    public const string TrayTotpSeed = "TOTP Seed";
    public const string TrayTotpSettings = "TOTP Settings";

    public static bool HasOtp(PwEntry e) =>
        e.Strings.Exists(SecretBase32) || e.Strings.Exists(SecretUtf8) || e.Strings.Exists(SecretHex) ||
        e.Strings.Exists(SecretBase64) || e.Strings.Exists(KeePassXcOtp) || e.Strings.Exists(TrayTotpSeed);

    /// <summary>Returns null if the entry has no (valid) TOTP settings.</summary>
    public static OtpSettings? Read(PwEntry e)
    {
        try { return ReadOrThrow(e); }
        catch (Exception ex) when (ex is FormatException or NotSupportedException or ArgumentException) { return null; }
    }

    private static OtpSettings? ReadOrThrow(PwEntry e)
    {
        string title = Get(e, PwDefs.TitleField);
        string user = Get(e, PwDefs.UserNameField);

        byte[]? secret = null;
        if (Has(e, SecretBase32)) secret = Base32.Decode(Get(e, SecretBase32));
        else if (Has(e, SecretHex)) secret = Convert.FromHexString(Get(e, SecretHex).Replace(" ", ""));
        else if (Has(e, SecretBase64)) secret = Convert.FromBase64String(Get(e, SecretBase64).Trim());
        else if (Has(e, SecretUtf8)) secret = Encoding.UTF8.GetBytes(Get(e, SecretUtf8));

        if (secret != null)
        {
            return new OtpSettings
            {
                Secret = secret,
                Issuer = title,
                Account = user,
                Digits = int.TryParse(Get(e, Length), out int d) ? d : 6,
                Period = int.TryParse(Get(e, Period), out int p) && p > 0 ? p : 30,
                Algorithm = OtpAuthUri.ParseAlgorithm(Get(e, Algorithm)),
            };
        }

        if (Has(e, KeePassXcOtp))
        {
            string v = Get(e, KeePassXcOtp).Trim();
            if (v.StartsWith("otpauth://", StringComparison.OrdinalIgnoreCase)) return OtpAuthUri.Parse(v);
            return new OtpSettings { Secret = Base32.Decode(v), Issuer = title, Account = user };
        }

        if (Has(e, TrayTotpSeed))
        {
            // TOTP Settings looks like "30;6" or "30;8;https://time-server".
            int period = 30, digits = 6;
            var parts = Get(e, TrayTotpSettings).Split(';');
            if (parts.Length > 0 && int.TryParse(parts[0], out int p) && p > 0) period = p;
            if (parts.Length > 1 && int.TryParse(parts[1], out int d)) digits = d;
            return new OtpSettings { Secret = Base32.Decode(Get(e, TrayTotpSeed)), Issuer = title, Account = user, Period = period, Digits = digits };
        }

        return null;
    }

    /// <summary>Writes the settings in KeePass 2's native format, replacing any existing TOTP fields.</summary>
    public static void Write(PwEntry e, OtpSettings s)
    {
        foreach (var k in new[] { SecretBase32, SecretUtf8, SecretHex, SecretBase64, Length, Period, Algorithm })
            e.Strings.Remove(k);

        e.Strings.Set(SecretBase32, new ProtectedString(true, s.SecretBase32));
        if (s.Digits != 6) e.Strings.Set(Length, new ProtectedString(false, s.Digits.ToString()));
        if (s.Period != 30) e.Strings.Set(Period, new ProtectedString(false, s.Period.ToString()));
        if (s.Algorithm != OtpAlgorithm.Sha1)
            e.Strings.Set(Algorithm, new ProtectedString(false, s.Algorithm == OtpAlgorithm.Sha256 ? "HMAC-SHA-256" : "HMAC-SHA-512"));
    }

    private static bool Has(PwEntry e, string key) => !e.Strings.GetSafe(key).IsEmpty;
    private static string Get(PwEntry e, string key) => e.Strings.ReadSafe(key);
}
