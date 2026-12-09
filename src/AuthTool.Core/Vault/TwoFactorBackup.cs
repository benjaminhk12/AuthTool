using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AuthTool.Core.Otp;

namespace AuthTool.Core.Vault;

/// <summary>
/// A password-protected backup of AuthTool's 2FA codes that any PC can restore (unlike the store itself,
/// which only this Windows account can read). The file is JSON: PBKDF2-SHA256 turns the password into an
/// AES-256-GCM key, which encrypts the list of codes.
/// </summary>
public static class TwoFactorBackup
{
    public const string FileExtension = ".authtool2fa";
    public const int MinPasswordLength = 8;

    private const string Format = "AuthTool 2FA backup";
    private const int Version = 1;
    private const int Iterations = 600_000;

    /// <summary>One code in a backup, with the folder it was in ("" for none).</summary>
    public sealed record Code(OtpSettings Settings, string Folder);

    public static byte[] Write(IEnumerable<Code> codes, string password)
    {
        if (password.Length < MinPasswordLength)
            throw new ArgumentException($"Use a password of at least {MinPasswordLength} characters.");

        var list = codes.Select(c => new CodeJson
        {
            Issuer = c.Settings.Issuer, Account = c.Settings.Account, Secret = c.Settings.SecretBase32,
            Algorithm = c.Settings.Algorithm, Digits = c.Settings.Digits, Period = c.Settings.Period, Folder = c.Folder,
        }).ToList();
        byte[] plain = JsonSerializer.SerializeToUtf8Bytes(list);
        byte[] salt = RandomNumberGenerator.GetBytes(16), nonce = RandomNumberGenerator.GetBytes(12);
        byte[] key = DeriveKey(password, salt, Iterations);
        byte[] cipher = new byte[plain.Length + 16];
        try
        {
            using var aes = new AesGcm(key, 16);
            aes.Encrypt(nonce, plain, cipher.AsSpan(0, plain.Length), cipher.AsSpan(plain.Length), Aad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
            CryptographicOperations.ZeroMemory(key);
        }

        var envelope = new Envelope
        {
            Format = Format, Version = Version, Kdf = "PBKDF2-SHA256", Iterations = Iterations,
            Salt = Convert.ToBase64String(salt), Nonce = Convert.ToBase64String(nonce),
            Data = Convert.ToBase64String(cipher), Count = list.Count, Created = DateTimeOffset.UtcNow,
        };
        return JsonSerializer.SerializeToUtf8Bytes(envelope, new JsonSerializerOptions { WriteIndented = true });
    }

    /// <summary>True if the bytes look like an AuthTool backup (so the caller can ask for its password).</summary>
    public static bool IsBackup(byte[] data)
    {
        try { return JsonSerializer.Deserialize<Envelope>(data)?.Format == Format; }
        catch (JsonException) { return false; }
    }

    /// <summary>Decrypts a backup. Throws InvalidDataException for a wrong password or a damaged file.</summary>
    public static List<Code> Read(byte[] data, string password)
    {
        Envelope env;
        try { env = JsonSerializer.Deserialize<Envelope>(data) ?? throw new InvalidDataException("Empty file."); }
        catch (JsonException) { throw new InvalidDataException("This isn't an AuthTool 2FA backup."); }
        if (env.Format != Format) throw new InvalidDataException("This isn't an AuthTool 2FA backup.");
        if (env.Version > Version) throw new InvalidDataException("This backup was made by a newer AuthTool. Update AuthTool first.");
        if (env.Kdf != "PBKDF2-SHA256" || env.Iterations is < 100_000 or > 10_000_000)
            throw new InvalidDataException("This backup uses settings AuthTool doesn't recognise.");

        byte[] salt = Convert.FromBase64String(env.Salt), nonce = Convert.FromBase64String(env.Nonce);
        byte[] cipher = Convert.FromBase64String(env.Data);
        if (cipher.Length < 16 || nonce.Length != 12) throw new InvalidDataException("The backup file is damaged.");
        byte[] key = DeriveKey(password, salt, env.Iterations);
        byte[] plain = new byte[cipher.Length - 16];
        try
        {
            using var aes = new AesGcm(key, 16);
            aes.Decrypt(nonce, cipher.AsSpan(0, plain.Length), cipher.AsSpan(plain.Length), plain, Aad);
            var list = JsonSerializer.Deserialize<List<CodeJson>>(plain) ?? [];
            var result = new List<Code>();
            foreach (var c in list)
            {
                if (!Base32.TryDecode(c.Secret, out var secret) || secret.Length == 0) continue;
                result.Add(new Code(new OtpSettings
                {
                    Secret = secret, Issuer = c.Issuer, Account = c.Account,
                    Algorithm = c.Algorithm, Digits = c.Digits, Period = c.Period,
                }, c.Folder ?? ""));
            }
            return result;
        }
        catch (AuthenticationTagMismatchException)
        {
            throw new InvalidDataException("Wrong password, or the backup file is damaged.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static readonly byte[] Aad = Encoding.UTF8.GetBytes(Format + "/" + Version);

    private static byte[] DeriveKey(string password, byte[] salt, int iterations) =>
        Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), salt, iterations, HashAlgorithmName.SHA256, 32);

    private sealed class Envelope
    {
        public string Format { get; set; } = "";
        public int Version { get; set; }
        public string Kdf { get; set; } = "";
        public int Iterations { get; set; }
        public string Salt { get; set; } = "";
        public string Nonce { get; set; } = "";
        public string Data { get; set; } = "";
        public int Count { get; set; }
        public DateTimeOffset Created { get; set; }
    }

    private sealed class CodeJson
    {
        public string Issuer { get; set; } = "";
        public string Account { get; set; } = "";
        public string Secret { get; set; } = "";
        public OtpAlgorithm Algorithm { get; set; } = OtpAlgorithm.Sha1;
        public int Digits { get; set; } = 6;
        public int Period { get; set; } = 30;
        public string? Folder { get; set; }
    }
}
