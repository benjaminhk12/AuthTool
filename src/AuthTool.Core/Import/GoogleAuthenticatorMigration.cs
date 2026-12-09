using AuthTool.Core.Otp;

namespace AuthTool.Core.Import;

/// <summary>
/// Decodes Google Authenticator's "Transfer accounts" export:
/// otpauth-migration://offline?data=BASE64, where data is a protobuf MigrationPayload.
/// </summary>
public static class GoogleAuthenticatorMigration
{
    public sealed record Result(List<OtpSettings> Accounts, List<string> Skipped, int BatchIndex, int BatchSize);

    public static bool IsMigrationUri(string s) =>
        s.TrimStart().StartsWith("otpauth-migration://", StringComparison.OrdinalIgnoreCase);

    public static Result Parse(string uri)
    {
        uri = uri.Trim();
        int q = uri.IndexOf('?');
        if (!IsMigrationUri(uri) || q < 0) throw new FormatException("Not a Google Authenticator export link.");
        var p = OtpAuthUri.ParseQuery(uri[(q + 1)..]);
        if (!p.TryGetValue("data", out var data) || data.Length == 0)
            throw new FormatException("The export link has no data.");

        // ParseQuery turned '+' into ' '; in this Base64 a space can only have been '+'.
        data = data.Replace(' ', '+').Replace('-', '+').Replace('_', '/');
        data = data.PadRight(data.Length + (4 - data.Length % 4) % 4, '=');
        byte[] bytes = Convert.FromBase64String(data);
        return ParsePayload(bytes);
    }

    internal static Result ParsePayload(byte[] bytes)
    {
        var accounts = new List<OtpSettings>();
        var skipped = new List<string>();
        int batchIndex = 0, batchSize = 1;
        var r = new ProtoReader(bytes);
        while (r.TryReadTag(out int field, out int wire))
        {
            switch (field)
            {
                case 1 when wire == 2:
                    var (otp, why) = ParseOtpParameters(r.ReadBytes());
                    if (otp != null) accounts.Add(otp); else skipped.Add(why!);
                    break;
                case 3 when wire == 0: batchSize = (int)r.ReadVarint(); break;
                case 4 when wire == 0: batchIndex = (int)r.ReadVarint(); break;
                default: r.Skip(wire); break;
            }
        }
        return new Result(accounts, skipped, batchIndex, batchSize);
    }

    private static (OtpSettings?, string?) ParseOtpParameters(byte[] bytes)
    {
        byte[] secret = [];
        string name = "", issuer = "";
        long algorithm = 1, digits = 1, type = 2;
        var r = new ProtoReader(bytes);
        while (r.TryReadTag(out int field, out int wire))
        {
            switch (field)
            {
                case 1 when wire == 2: secret = r.ReadBytes(); break;
                case 2 when wire == 2: name = r.ReadString(); break;
                case 3 when wire == 2: issuer = r.ReadString(); break;
                case 4 when wire == 0: algorithm = r.ReadVarint(); break;
                case 5 when wire == 0: digits = r.ReadVarint(); break;
                case 6 when wire == 0: type = r.ReadVarint(); break;
                default: r.Skip(wire); break;
            }
        }

        // Google puts "Issuer:account" in name when the issuer is also in the label.
        string account = name;
        int colon = name.IndexOf(':');
        if (colon >= 0)
        {
            if (issuer.Length == 0) issuer = name[..colon].Trim();
            account = name[(colon + 1)..].Trim();
        }
        string label = issuer.Length > 0 ? $"{issuer} ({account})" : account;

        if (type == 1) return (null, $"{label}: counter-based (HOTP) codes are not supported");
        if (algorithm == 4) return (null, $"{label}: MD5 codes are not supported");
        if (secret.Length == 0) return (null, $"{label}: no secret");

        return (new OtpSettings
        {
            Secret = secret,
            Issuer = issuer,
            Account = account,
            Algorithm = algorithm switch { 2 => OtpAlgorithm.Sha256, 3 => OtpAlgorithm.Sha512, _ => OtpAlgorithm.Sha1 },
            Digits = digits == 2 ? 8 : 6,
            Period = 30,
        }, null);
    }

    private sealed class ProtoReader(byte[] data)
    {
        private int _pos;

        public bool TryReadTag(out int field, out int wire)
        {
            field = wire = 0;
            if (_pos >= data.Length) return false;
            ulong tag = ReadVarintRaw();
            field = (int)(tag >> 3);
            wire = (int)(tag & 7);
            return true;
        }

        public long ReadVarint() => (long)ReadVarintRaw();

        private ulong ReadVarintRaw()
        {
            ulong result = 0;
            for (int shift = 0; shift < 64; shift += 7)
            {
                if (_pos >= data.Length) throw new FormatException("Truncated export data.");
                byte b = data[_pos++];
                result |= (ulong)(b & 0x7F) << shift;
                if ((b & 0x80) == 0) return result;
            }
            throw new FormatException("Invalid export data.");
        }

        public byte[] ReadBytes()
        {
            int len = checked((int)ReadVarintRaw());
            if (len < 0 || _pos + len > data.Length) throw new FormatException("Truncated export data.");
            byte[] b = data.AsSpan(_pos, len).ToArray();
            _pos += len;
            return b;
        }

        public string ReadString() => System.Text.Encoding.UTF8.GetString(ReadBytes());

        public void Skip(int wire)
        {
            switch (wire)
            {
                case 0: ReadVarintRaw(); break;
                case 1: _pos += 8; break;
                case 2: ReadBytes(); break;
                case 5: _pos += 4; break;
                default: throw new FormatException("Invalid export data.");
            }
        }
    }
}
