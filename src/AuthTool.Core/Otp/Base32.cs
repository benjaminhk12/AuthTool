using System.Text;

namespace AuthTool.Core.Otp;

/// <summary>RFC 4648 Base32, tolerant of spaces, dashes, lower case and missing padding.</summary>
public static class Base32
{
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public static byte[] Decode(string input)
    {
        ArgumentNullException.ThrowIfNull(input);
        var clean = new StringBuilder(input.Length);
        foreach (char ch in input)
        {
            if (char.IsWhiteSpace(ch) || ch == '-' || ch == '=') continue;
            clean.Append(char.ToUpperInvariant(ch));
        }
        if (clean.Length == 0) throw new FormatException("The secret is empty.");

        var output = new List<byte>(clean.Length * 5 / 8);
        int buffer = 0, bits = 0;
        foreach (char ch in clean.ToString())
        {
            int value = Alphabet.IndexOf(ch);
            if (value < 0) throw new FormatException($"'{ch}' is not a valid Base32 character.");
            buffer = (buffer << 5) | value;
            bits += 5;
            if (bits >= 8)
            {
                bits -= 8;
                output.Add((byte)(buffer >> bits));
                buffer &= (1 << bits) - 1;
            }
        }
        return output.ToArray();
    }

    public static bool TryDecode(string input, out byte[] bytes)
    {
        try { bytes = Decode(input); return bytes.Length > 0; }
        catch (FormatException) { bytes = []; return false; }
    }

    public static string Encode(ReadOnlySpan<byte> data)
    {
        var sb = new StringBuilder((data.Length + 4) / 5 * 8);
        int buffer = 0, bits = 0;
        foreach (byte b in data)
        {
            buffer = (buffer << 8) | b;
            bits += 8;
            while (bits >= 5)
            {
                bits -= 5;
                sb.Append(Alphabet[(buffer >> bits) & 31]);
            }
            buffer &= (1 << bits) - 1;
        }
        if (bits > 0) sb.Append(Alphabet[(buffer << (5 - bits)) & 31]);
        return sb.ToString(); // No padding: KeePass and authenticator apps accept this.
    }
}
