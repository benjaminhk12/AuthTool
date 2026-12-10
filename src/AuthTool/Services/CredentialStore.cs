using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AuthTool.Core.Vault;

namespace AuthTool.Services;

/// <summary>
/// Remembers master passwords on this PC, encrypted with Windows DPAPI for the
/// current Windows user (the same protection KeePass's "Windows user account" key
/// and browsers' saved passwords use). Only this Windows account can decrypt them.
/// With Windows Hello protection on, each password is also sealed with the Hello-bound key
/// (see <see cref="HelloLock"/>), so reading one needs fingerprint, face or PIN.
/// </summary>
internal sealed class CredentialStore
{
    private readonly HelloLock _hello;
    private static readonly string FilePath = Path.Combine(AppSettings.Folder, "credentials.dat");
    private readonly Dictionary<string, string> _items;

    public CredentialStore(HelloLock hello)
    {
        _hello = hello;
        try
        {
            _items = File.Exists(FilePath)
                ? JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(FilePath)) ?? []
                : [];
        }
        catch (Exception) { _items = []; }
    }

    public bool Has(string dbPath) => _items.ContainsKey(Key(dbPath));

    /// <summary>Saves a password. Returns false if it couldn't be saved now (Hello protection is on but locked).</summary>
    public bool Save(string dbPath, string password)
    {
        byte[] plain = Encoding.UTF8.GetBytes(password);
        try { return SaveBytes(dbPath, plain); }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    private bool SaveBytes(string dbPath, byte[] plain)
    {
        if (_hello.SealsNewData && !_hello.IsOpen) return false;
        byte[] inner = _hello.SealsNewData ? _hello.Seal(plain) : plain;
        byte[] enc = ProtectedData.Protect(inner, Entropy(dbPath), DataProtectionScope.CurrentUser);
        if (inner != plain) CryptographicOperations.ZeroMemory(inner);
        _items[Key(dbPath)] = Convert.ToBase64String(enc);
        Write();
        return true;
    }

    /// <summary>
    /// The saved password, or null if there's none or it can't be decrypted (another Windows account, damaged).
    /// Throws if it's sealed with Windows Hello and AuthTool is locked: that isn't a reason to forget it.
    /// </summary>
    public string? Load(string dbPath)
    {
        if (!_items.TryGetValue(Key(dbPath), out var b64)) return null;
        byte[] plain;
        try { plain = ProtectedData.Unprotect(Convert.FromBase64String(b64), Entropy(dbPath), DataProtectionScope.CurrentUser); }
        catch (Exception) { return null; }
        try
        {
            if (!HelloLock.IsSealed(plain)) return Encoding.UTF8.GetString(plain);
            if (!_hello.IsOpen) throw new InvalidOperationException("Windows Hello is needed to read saved passwords.");
            byte[] open;
            try { open = _hello.Unseal(plain); }
            catch (CryptographicException) { return null; }
            try { return Encoding.UTF8.GetString(open); }
            finally { CryptographicOperations.ZeroMemory(open); }
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    /// <summary>Rewrites every saved password the way new ones are saved now (sealed or not). Needs them readable.</summary>
    public void Reprotect()
    {
        foreach (var key in _items.Keys.ToList())
        {
            if (Load(key) is not { } pw) continue;
            Save(key, pw);
        }
    }

    public void Remove(string dbPath)
    {
        if (_items.Remove(Key(dbPath))) Write();
    }

    public void Clear()
    {
        _items.Clear();
        try { if (File.Exists(FilePath)) File.Delete(FilePath); } catch (Exception) { }
    }

    private static string Key(string dbPath) => Path.GetFullPath(dbPath).ToUpperInvariant();

    private static byte[] Entropy(string dbPath) => SHA256.HashData(Encoding.UTF8.GetBytes("AuthTool/v1/" + Key(dbPath)));

    private void Write()
    {
        Directory.CreateDirectory(AppSettings.Folder);
        string tmp = FilePath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(_items));
        File.Move(tmp, FilePath, true);
    }
}
