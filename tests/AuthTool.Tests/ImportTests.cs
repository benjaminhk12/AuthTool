using System.Text;
using AuthTool.Core.Import;
using AuthTool.Core.Otp;

namespace AuthTool.Tests;

public class ImportTests
{
    // Minimal protobuf writer to build Google Authenticator export payloads.
    private static void Varint(List<byte> o, ulong v) { while (v >= 0x80) { o.Add((byte)(v | 0x80)); v >>= 7; } o.Add((byte)v); }
    private static void Field(List<byte> o, int f, byte[] b) { Varint(o, (ulong)(f << 3 | 2)); Varint(o, (ulong)b.Length); o.AddRange(b); }
    private static void Field(List<byte> o, int f, ulong v) { Varint(o, (ulong)(f << 3)); Varint(o, v); }

    private static byte[] Otp(byte[] secret, string name, string issuer, ulong alg = 1, ulong digits = 1, ulong type = 2)
    {
        var o = new List<byte>();
        Field(o, 1, secret); Field(o, 2, Encoding.UTF8.GetBytes(name)); Field(o, 3, Encoding.UTF8.GetBytes(issuer));
        Field(o, 4, alg); Field(o, 5, digits); Field(o, 6, type);
        return o.ToArray();
    }

    private static string MigrationLink(params byte[][] otps)
    {
        var o = new List<byte>();
        foreach (var p in otps) Field(o, 1, p);
        Field(o, 2, 1); Field(o, 3, 1); Field(o, 4, 0); Field(o, 5, 12345);
        return "otpauth-migration://offline?data=" + Uri.EscapeDataString(Convert.ToBase64String(o.ToArray()));
    }

    [Fact]
    public void DecodesGoogleAuthenticatorExport()
    {
        byte[] secret = Encoding.ASCII.GetBytes("12345678901234567890");
        string link = MigrationLink(
            Otp(secret, "GitHub:ben@example.com", "GitHub"),
            Otp(secret, "work@example.com", "Microsoft", alg: 2, digits: 2),
            Otp(secret, "old", "Legacy", type: 1));

        var r = OtpImportParser.Parse(link);
        Assert.Equal(2, r.Accounts.Count);
        Assert.Equal("GitHub", r.Accounts[0].Issuer);
        Assert.Equal("ben@example.com", r.Accounts[0].Account);
        Assert.Equal(secret, r.Accounts[0].Secret);
        Assert.Equal(OtpAlgorithm.Sha256, r.Accounts[1].Algorithm);
        Assert.Equal(8, r.Accounts[1].Digits);
        Assert.Single(r.Problems); // The HOTP one.
        Assert.Contains("HOTP", r.Problems[0]);
    }

    [Fact]
    public void DecodesUnescapedBase64WithPlusAndSlash()
    {
        // Links copied from QR scanners are often not URL-encoded.
        byte[] secret = new byte[20];
        for (int i = 0; i < secret.Length; i++) secret[i] = (byte)(0xF8 + i % 8); // Forces '+' and '/' in Base64.
        string encoded = MigrationLink(Otp(secret, "x", "Y"));
        string raw = Uri.UnescapeDataString(encoded);
        Assert.Contains("+", raw.Split("data=")[1] + "+"); // sanity
        var r = OtpImportParser.Parse(raw);
        Assert.Single(r.Accounts);
        Assert.Equal(secret, r.Accounts[0].Secret);
    }

    [Fact]
    public void FindsLinksInFreeText()
    {
        string text = """
            Exported accounts:
            otpauth://totp/Dropbox:me%40x.com?secret=JBSWY3DPEHPK3PXP&issuer=Dropbox
            otpauth://totp/AWS:root?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=AWS

            otpauth://totp/AWS:root?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=AWS
            """;
        var r = OtpImportParser.Parse(text);
        Assert.Equal(2, r.Accounts.Count); // Duplicate removed.
        Assert.Equal("me@x.com", r.Accounts[0].Account);
    }

    [Fact]
    public void ReadsChromeAuthenticatorExtensionJsonBackup()
    {
        // Shape of the "Authenticator" extension's (authenticator.cc) unencrypted backup.
        string json = """
            {
              "8a1c...": { "account": "ben@example.com", "issuer": "Google", "secret": "JBSWY3DPEHPK3PXP", "type": "totp", "encrypted": false, "hash": "8a1c", "index": 0, "counter": 0 },
              "9b2d...": { "account": "admin", "issuer": "Router", "secret": "3132333435363738393031323334353637383930", "type": "hex", "encrypted": false, "period": 60, "digits": 8, "algorithm": "SHA256" },
              "aaaa...": { "account": "x", "issuer": "Steam", "secret": "JBSWY3DPEHPK3PXP", "type": "steam" }
            }
            """;
        var r = OtpImportParser.Parse(json);
        Assert.Equal(2, r.Accounts.Count);
        Assert.Equal("Google", r.Accounts[0].Issuer);
        Assert.Equal(Encoding.ASCII.GetBytes("12345678901234567890"), r.Accounts[1].Secret);
        Assert.Equal(60, r.Accounts[1].Period);
        Assert.Equal(8, r.Accounts[1].Digits);
        Assert.Equal(OtpAlgorithm.Sha256, r.Accounts[1].Algorithm);
        Assert.Single(r.Problems);
    }

    [Fact]
    public void ReportsEncryptedBackup()
    {
        var r = OtpImportParser.Parse("""{ "key": { "enc": "abc", "hash": "x" }, "abc": { "enc": "zzz", "hash": "y" } }""");
        Assert.Empty(r.Accounts);
        Assert.Contains(r.Problems, p => p.Contains("encrypted"));
    }

    [Fact]
    public void ExplainsWhenNothingFound()
    {
        var r = OtpImportParser.Parse("hello world");
        Assert.Empty(r.Accounts);
        Assert.Single(r.Problems);
    }
}
