using System.Security.Cryptography;
using System.Text.Json;

namespace AuthTool.Core.Vault;

public enum HelloSignStatus { Signed, Cancelled, KeyMissing, Unavailable }

public sealed record HelloSignResult(HelloSignStatus Status, byte[]? Signature = null);

/// <summary>
/// Signs with the Windows Hello key. Windows asks for fingerprint, face or PIN on every signature, and the
/// private key never leaves the PC (it sits in the TPM where there is one).
/// </summary>
public interface IHelloSigner
{
    /// <summary>Signs data with the existing key, or with a new one when <paramref name="create"/> is set.</summary>
    Task<HelloSignResult> SignAsync(byte[] data, bool create);

    Task DeleteKeyAsync();
}

/// <summary>
/// Windows Hello protection for AuthTool's saved secrets (master passwords, 2FA codes).
///
/// A random data key encrypts the secrets. The data key itself is stored wrapped with a key that only a
/// Windows Hello signature can produce: Hello signs a random salt, and the signature (deterministic for an
/// RSA Hello key) is turned into the wrapping key. Without the gesture there is no signature, so a program
/// that reads the files gets only ciphertext. While AuthTool is unlocked the data key is in memory;
/// <see cref="Close"/> wipes it.
/// </summary>
public sealed class HelloLock(string path, IHelloSigner signer)
{
    private static readonly byte[] Magic = "ATH1"u8.ToArray();
    private static readonly byte[] WrapInfo = "AuthTool hello wrap v1"u8.ToArray();
    private const int NonceSize = 12, TagSize = 16, KeySize = 32;

    private readonly object _gate = new();
    private byte[]? _key;
    private bool _sealNew = File.Exists(path);

    /// <summary>Secrets are (being) protected with Windows Hello.</summary>
    public bool IsEnabled => File.Exists(path);

    /// <summary>The data key is in memory: secrets can be read and written.</summary>
    public bool IsOpen { get { lock (_gate) return _key != null; } }

    /// <summary>New and rewritten secrets should be sealed.</summary>
    public bool SealsNewData { get { lock (_gate) return _sealNew; } }

    /// <summary>Asks for Windows Hello and loads the data key.</summary>
    public async Task<HelloSignStatus> OpenAsync()
    {
        var file = Read();
        var signed = await signer.SignAsync(file.Salt, create: false);
        if (signed.Status != HelloSignStatus.Signed) return signed.Status;
        byte[] key = Unwrap(file, signed.Signature!);
        lock (_gate) { ZeroKey(); _key = key; _sealNew = true; }
        return HelloSignStatus.Signed;
    }

    /// <summary>
    /// Creates the Windows Hello key and a new data key, and leaves the lock open. The caller then rewrites
    /// the secrets so they're sealed.
    /// </summary>
    public async Task<HelloSignStatus> EnableAsync()
    {
        byte[] salt = RandomNumberGenerator.GetBytes(32);
        var signed = await signer.SignAsync(salt, create: true);
        if (signed.Status != HelloSignStatus.Signed) return signed.Status;

        byte[] key = RandomNumberGenerator.GetBytes(KeySize);
        byte[] wrapKey = WrapKey(signed.Signature!, salt);
        try
        {
            var file = new FileData { Version = 1, Salt = salt, Wrapped = Encrypt(wrapKey, key, salt) };
            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
            string tmp = path + ".tmp";
            File.WriteAllBytes(tmp, JsonSerializer.SerializeToUtf8Bytes(file));
            File.Move(tmp, path, true);
        }
        finally { CryptographicOperations.ZeroMemory(wrapKey); }
        lock (_gate) { ZeroKey(); _key = key; _sealNew = true; }
        return HelloSignStatus.Signed;
    }

    /// <summary>
    /// First step of turning protection off: rewrites from here on are not sealed, but sealed data can still be
    /// read. The caller rewrites the secrets, then calls <see cref="FinishDisableAsync"/>.
    /// </summary>
    public void BeginDisable() { lock (_gate) _sealNew = false; }

    /// <summary>Removes the wrapped key and the Windows Hello key.</summary>
    public async Task FinishDisableAsync()
    {
        lock (_gate) { ZeroKey(); _sealNew = false; }
        if (File.Exists(path)) File.Delete(path);
        try { await signer.DeleteKeyAsync(); } catch (Exception) { } // Harmless if it lingers: it unlocks nothing now.
    }

    /// <summary>Forgets the data key. Sealed secrets can't be read until <see cref="OpenAsync"/>.</summary>
    public void Close() { lock (_gate) ZeroKey(); }

    public static bool IsSealed(byte[] data) => data.Length >= Magic.Length && data.AsSpan(0, Magic.Length).SequenceEqual(Magic);

    /// <summary>Encrypts with the data key: "ATH1", nonce, tag, ciphertext.</summary>
    public byte[] Seal(byte[] plain)
    {
        lock (_gate)
        {
            if (_key == null) throw new InvalidOperationException("Locked: Windows Hello is needed first.");
            byte[] nonce = RandomNumberGenerator.GetBytes(NonceSize);
            byte[] output = new byte[Magic.Length + NonceSize + TagSize + plain.Length];
            Magic.CopyTo(output, 0);
            nonce.CopyTo(output, Magic.Length);
            using var aes = new AesGcm(_key, TagSize);
            aes.Encrypt(nonce, plain, output.AsSpan(Magic.Length + NonceSize + TagSize), output.AsSpan(Magic.Length + NonceSize, TagSize), Magic);
            return output;
        }
    }

    public byte[] Unseal(byte[] data)
    {
        if (!IsSealed(data) || data.Length < Magic.Length + NonceSize + TagSize) throw new CryptographicException("Not sealed data.");
        lock (_gate)
        {
            if (_key == null) throw new InvalidOperationException("Locked: Windows Hello is needed first.");
            var nonce = data.AsSpan(Magic.Length, NonceSize);
            var tag = data.AsSpan(Magic.Length + NonceSize, TagSize);
            var cipher = data.AsSpan(Magic.Length + NonceSize + TagSize);
            byte[] plain = new byte[cipher.Length];
            using var aes = new AesGcm(_key, TagSize);
            aes.Decrypt(nonce, cipher, tag, plain, Magic);
            return plain;
        }
    }

    private FileData Read() =>
        JsonSerializer.Deserialize<FileData>(File.ReadAllBytes(path)) is { Version: 1, Salt.Length: 32, Wrapped.Length: > 0 } f
            ? f : throw new InvalidDataException("The Windows Hello lock file is damaged.");

    private static byte[] Unwrap(FileData file, byte[] signature)
    {
        byte[] wrapKey = WrapKey(signature, file.Salt);
        try { return Decrypt(wrapKey, file.Wrapped, file.Salt); }
        catch (CryptographicException)
        {
            throw new CryptographicException("Windows Hello gave a different key than the one these secrets were locked with.");
        }
        finally { CryptographicOperations.ZeroMemory(wrapKey); }
    }

    private static byte[] WrapKey(byte[] signature, byte[] salt) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, signature, KeySize, salt, WrapInfo);

    private static byte[] Encrypt(byte[] key, byte[] plain, byte[] aad)
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceSize);
        byte[] output = new byte[NonceSize + TagSize + plain.Length];
        nonce.CopyTo(output, 0);
        using var aes = new AesGcm(key, TagSize);
        aes.Encrypt(nonce, plain, output.AsSpan(NonceSize + TagSize), output.AsSpan(NonceSize, TagSize), aad);
        return output;
    }

    private static byte[] Decrypt(byte[] key, byte[] data, byte[] aad)
    {
        byte[] plain = new byte[data.Length - NonceSize - TagSize];
        using var aes = new AesGcm(key, TagSize);
        aes.Decrypt(data.AsSpan(0, NonceSize), data.AsSpan(NonceSize + TagSize), data.AsSpan(NonceSize, TagSize), plain, aad);
        return plain;
    }

    private void ZeroKey()
    {
        if (_key != null) CryptographicOperations.ZeroMemory(_key);
        _key = null;
    }

    private sealed class FileData
    {
        public int Version { get; set; }
        public byte[] Salt { get; set; } = [];
        public byte[] Wrapped { get; set; } = [];
    }
}

/// <summary>
/// Windows account encryption, with Windows Hello sealing inside it when Hello protection is on. Reads both
/// sealed and unsealed data, so a half-finished switch-over never loses anything.
/// </summary>
public sealed class HelloAwareProtector(ISecretProtector account, HelloLock hello) : ISecretProtector
{
    public byte[] Protect(byte[] plain)
    {
        if (!hello.SealsNewData) return account.Protect(plain);
        byte[] sealedData = hello.Seal(plain);
        return account.Protect(sealedData);
    }

    public byte[] Unprotect(byte[] encrypted)
    {
        byte[] inner = account.Unprotect(encrypted);
        if (!HelloLock.IsSealed(inner)) return inner;
        try { return hello.Unseal(inner); }
        finally { CryptographicOperations.ZeroMemory(inner); }
    }
}
