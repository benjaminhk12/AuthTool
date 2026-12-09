using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace AuthTool.Services;

/// <summary>
/// Remembers master passwords on this PC, encrypted with Windows DPAPI for the
/// current Windows user (the same protection KeePass's "Windows user account" key
/// and browsers' saved passwords use). Only this Windows account can decrypt them.
/// </summary>
internal sealed class CredentialStore
{
    private static readonly string FilePath = Path.Combine(AppSettings.Folder, "credentials.dat");
    private readonly Dictionary<string, string> _items;

    public CredentialStore()
    {
        try
        {
            _items = File.Exists(FilePath)
                ? JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(FilePath)) ?? []
                : [];
        }
        catch (Exception) { _items = []; }
    }

    public bool Has(string dbPath) => _items.ContainsKey(Key(dbPath));

    public void Save(string dbPath, string password)
    {
        byte[] plain = Encoding.UTF8.GetBytes(password);
        try
        {
            byte[] enc = ProtectedData.Protect(plain, Entropy(dbPath), DataProtectionScope.CurrentUser);
            _items[Key(dbPath)] = Convert.ToBase64String(enc);
            Write();
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    public string? Load(string dbPath)
    {
        if (!_items.TryGetValue(Key(dbPath), out var b64)) return null;
        try
        {
            byte[] plain = ProtectedData.Unprotect(Convert.FromBase64String(b64), Entropy(dbPath), DataProtectionScope.CurrentUser);
            try { return Encoding.UTF8.GetString(plain); }
            finally { CryptographicOperations.ZeroMemory(plain); }
        }
        catch (Exception) { return null; }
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
