using System.Buffers.Binary;
using System.Security.Cryptography;

namespace AuthTool.Core.Otp;

/// <summary>RFC 6238 time-based one-time passwords.</summary>
public static class Totp
{
    public static string Generate(OtpSettings s, DateTimeOffset now)
    {
        if (s.Secret.Length == 0) throw new ArgumentException("The secret is empty.");
        if (s.Period <= 0) throw new ArgumentException("The period must be positive.");
        if (s.Digits is < 4 or > 10) throw new ArgumentException("Digits must be between 4 and 10.");

        long counter = now.ToUnixTimeSeconds() / s.Period;
        Span<byte> msg = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(msg, counter);

        byte[] hash = s.Algorithm switch
        {
            OtpAlgorithm.Sha256 => HMACSHA256.HashData(s.Secret, msg),
            OtpAlgorithm.Sha512 => HMACSHA512.HashData(s.Secret, msg),
            _ => HMACSHA1.HashData(s.Secret, msg),
        };

        int offset = hash[^1] & 0x0F;
        long binary = ((hash[offset] & 0x7F) << 24)
                    | (hash[offset + 1] << 16)
                    | (hash[offset + 2] << 8)
                    | hash[offset + 3];
        long mod = (long)Math.Pow(10, s.Digits);
        return (binary % mod).ToString().PadLeft(s.Digits, '0');
    }

    public static int SecondsRemaining(int period, DateTimeOffset now)
    {
        long t = now.ToUnixTimeSeconds();
        return (int)(period - (t % period));
    }

    /// <summary>"123456" becomes "123 456" for display.</summary>
    public static string Format(string code) => code.Length switch
    {
        6 => $"{code[..3]} {code[3..]}",
        8 => $"{code[..4]} {code[4..]}",
        _ => code,
    };
}
