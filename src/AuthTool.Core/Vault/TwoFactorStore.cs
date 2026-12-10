using System.Security.Cryptography;
using System.Text.Json;
using AuthTool.Core.Otp;
using KeePassLib;

namespace AuthTool.Core.Vault;

/// <summary>Encrypts the 2FA store's file. The app uses Windows DPAPI (the current Windows account).</summary>
public interface ISecretProtector
{
    byte[] Protect(byte[] plain);
    byte[] Unprotect(byte[] encrypted);
}

/// <summary>
/// AuthTool's own 2FA codes, kept apart from KeePass in one encrypted file. It opens without a prompt
/// and locks along with the rest of the app. Codes can sit in folders ("Work / Clients").
/// </summary>
public sealed class TwoFactorStore(string path, ISecretProtector protector) : IEntrySource
{
    public const string Key = "authtool:2fa";
    public const string FolderSeparator = " / ";

    private readonly object _gate = new();
    private FileData? _data; // Null while locked.

    public string SourceKey => Key;
    public string Name => "2FA";
    public string FilePath => path;
    public bool IsUnlocked { get { lock (_gate) return _data != null; } }
    public string? LastError { get; private set; }
    public IReadOnlyList<VaultEntry> Entries { get; private set; } = [];

    /// <summary>When the codes were last backed up, or null if never.</summary>
    public DateTimeOffset? LastBackup { get { lock (_gate) return _data?.LastBackup; } }

    /// <summary>There are codes that no backup has yet.</summary>
    public bool NeedsBackup
    {
        get
        {
            lock (_gate)
                return _data is { Accounts.Count: > 0 } d && (d.LastBackup is not { } b || d.LastChange > b);
        }
    }

    /// <summary>Folder paths in use, sorted, for "Move to folder".</summary>
    public IReadOnlyList<string> Folders
    {
        get
        {
            lock (_gate)
                return (_data?.Accounts ?? []).Select(a => a.Folder).Where(f => f.Length > 0)
                    .Distinct(StringComparer.CurrentCultureIgnoreCase).Order(StringComparer.CurrentCultureIgnoreCase).ToList();
        }
    }

    public event EventHandler? Changed;

    /// <summary>Reads and decrypts the file (an empty store if there's none yet).</summary>
    public bool TryUnlock()
    {
        try
        {
            var data = new FileData();
            if (File.Exists(path))
            {
                byte[] plain = protector.Unprotect(File.ReadAllBytes(path));
                try { data = JsonSerializer.Deserialize<FileData>(plain, Json) ?? new FileData(); }
                finally { CryptographicOperations.ZeroMemory(plain); }
            }
            lock (_gate)
            {
                _data = data;
                Entries = BuildEntries();
                LastError = null;
            }
        }
        catch (Exception ex)
        {
            // Never overwrite a file we couldn't read: it may belong to another Windows account or be damaged.
            LastError = "Couldn't open the 2FA codes: " + ex.Message;
            return false;
        }
        Changed?.Invoke(this, EventArgs.Empty);
        return true;
    }

    public void Lock()
    {
        lock (_gate)
        {
            _data = null;
            Entries = [];
        }
        Changed?.Invoke(this, EventArgs.Empty);
    }

    public bool Contains(byte[] secret)
    {
        lock (_gate) return _data?.Accounts.Any(a => SameSecret(a, secret)) == true;
    }

    /// <summary>Adds codes and saves. Codes whose secret is already stored are skipped. Returns how many were added.</summary>
    public int Add(IEnumerable<OtpSettings> codes, string folder = "") =>
        AddMany(codes.Select(c => new TwoFactorBackup.Code(c, folder)));

    /// <summary>Changes a code's service name, account and folder.</summary>
    public bool Update(PwUuid id, string issuer, string account, string folder) => Mutate(id, a =>
    {
        a.Issuer = issuer.Trim();
        a.Account = account.Trim();
        a.Folder = NormalizeFolder(folder);
    });

    public bool Move(PwUuid id, string folder) => Mutate(id, a => a.Folder = NormalizeFolder(folder));

    public bool Remove(PwUuid id)
    {
        lock (_gate)
        {
            if (_data == null || _data.Accounts.RemoveAll(a => IdOf(a).Equals(id)) == 0) return false;
            _data.LastChange = DateTimeOffset.UtcNow;
            SaveNoLock();
            Entries = BuildEntries();
        }
        Changed?.Invoke(this, EventArgs.Empty);
        return true;
    }

    /// <summary>The folder a code is in ("" for none), or null if it isn't here.</summary>
    public string? FolderOf(PwUuid id)
    {
        lock (_gate) return _data?.Accounts.FirstOrDefault(a => IdOf(a).Equals(id))?.Folder;
    }

    /// <summary>Writes a password-protected backup of every code and remembers when.</summary>
    public byte[] ExportBackup(string password)
    {
        byte[] file;
        lock (_gate)
        {
            var data = _data ?? throw new InvalidOperationException("The 2FA codes are locked.");
            file = TwoFactorBackup.Write(data.Accounts.Select(a => new TwoFactorBackup.Code(ToSettings(a)!, a.Folder)), password);
        }
        return file;
    }

    /// <summary>Call after the backup file was written, so "not backed up" reminders stop.</summary>
    public void MarkBackedUp()
    {
        lock (_gate)
        {
            if (_data == null) return;
            _data.LastBackup = DateTimeOffset.UtcNow;
            SaveNoLock();
        }
        Changed?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>Restores codes from a backup, skipping ones already here. Returns (added, skipped).</summary>
    public (int Added, int Skipped) ImportBackup(byte[] file, string password)
    {
        var codes = TwoFactorBackup.Read(file, password);
        int added = AddMany(codes);
        return (added, codes.Count - added);
    }

    public string? ReadField(PwUuid uuid, string field)
    {
        lock (_gate)
        {
            var a = _data?.Accounts.FirstOrDefault(x => IdOf(x).Equals(uuid));
            return a == null ? null : field == PwDefs.UserNameField ? a.Account : null;
        }
    }

    private int AddMany(IEnumerable<TwoFactorBackup.Code> codes)
    {
        int added = 0;
        lock (_gate)
        {
            var data = _data ?? throw new InvalidOperationException("The 2FA codes are locked.");
            foreach (var (c, folder) in codes)
            {
                if (data.Accounts.Any(a => SameSecret(a, c.Secret))) continue;
                data.Accounts.Add(new StoredCode
                {
                    Id = Guid.NewGuid(),
                    Issuer = c.Issuer.Trim(),
                    Account = c.Account.Trim(),
                    Secret = c.SecretBase32,
                    Algorithm = c.Algorithm,
                    Digits = c.Digits,
                    Period = c.Period,
                    Folder = NormalizeFolder(folder),
                    Added = DateTimeOffset.UtcNow,
                });
                added++;
            }
            if (added > 0)
            {
                data.LastChange = DateTimeOffset.UtcNow;
                SaveNoLock();
            }
            Entries = BuildEntries();
        }
        if (added > 0) Changed?.Invoke(this, EventArgs.Empty);
        return added;
    }

    private bool Mutate(PwUuid id, Action<StoredCode> change)
    {
        lock (_gate)
        {
            var a = _data?.Accounts.FirstOrDefault(x => IdOf(x).Equals(id));
            if (a == null) return false;
            change(a);
            _data!.LastChange = DateTimeOffset.UtcNow;
            SaveNoLock();
            Entries = BuildEntries();
        }
        Changed?.Invoke(this, EventArgs.Empty);
        return true;
    }

    /// <summary>"Work/ Clients " → "Work / Clients"; slashes split folders.</summary>
    public static string NormalizeFolder(string? folder) =>
        string.Join(FolderSeparator, (folder ?? "").Split(['/', '\\'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));

    /// <summary>
    /// Every code as an otpauth:// link (the text inside a 2FA QR code), which other authenticator apps import.
    /// The links hold the secrets unencrypted.
    /// </summary>
    public IReadOnlyList<string> ExportLinks()
    {
        lock (_gate)
            return (_data?.Accounts ?? []).Select(ToSettings).OfType<OtpSettings>().Select(OtpAuthUri.Build).ToList();
    }

    /// <summary>Writes the file again, e.g. after the protection changed. False if the codes aren't open.</summary>
    public bool Rewrite()
    {
        lock (_gate)
        {
            if (_data == null) return false;
            SaveNoLock();
            return true;
        }
    }

    private void SaveNoLock()
    {
        byte[] plain = JsonSerializer.SerializeToUtf8Bytes(_data, Json);
        try
        {
            byte[] enc = protector.Protect(plain);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            string tmp = path + ".tmp";
            File.WriteAllBytes(tmp, enc);
            File.Move(tmp, path, true);
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    private List<VaultEntry> BuildEntries()
    {
        var list = new List<VaultEntry>();
        foreach (var a in _data?.Accounts ?? [])
        {
            if (ToSettings(a) is not { } otp) continue;
            var folders = a.Folder.Split(FolderSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            list.Add(new VaultEntry
            {
                Source = this,
                Uuid = IdOf(a),
                Title = otp.Issuer,
                UserName = a.Account,
                Url = "",
                GroupPath = a.Folder,
                GroupNames = folders,
                GroupOrder = 0, // Folders sort by name.
                HasPassword = false,
                Otp = otp,
            });
        }
        return list;
    }

    private static OtpSettings? ToSettings(StoredCode a)
    {
        if (!Base32.TryDecode(a.Secret, out var secret)) return null;
        string title = a.Issuer.Length > 0 ? a.Issuer : a.Account.Length > 0 ? a.Account : "(untitled)";
        return new OtpSettings
        {
            Secret = secret, Algorithm = a.Algorithm, Digits = a.Digits, Period = a.Period,
            Issuer = title, Account = a.Account,
        };
    }

    private static bool SameSecret(StoredCode a, byte[] secret) =>
        Base32.TryDecode(a.Secret, out var s) && CryptographicOperations.FixedTimeEquals(s, secret);

    private static PwUuid IdOf(StoredCode a) => new(a.Id.ToByteArray());

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = false };

    private sealed class FileData
    {
        public int Version { get; set; } = 1;
        public List<StoredCode> Accounts { get; set; } = [];
        public DateTimeOffset? LastBackup { get; set; }
        public DateTimeOffset LastChange { get; set; }
    }

    private sealed class StoredCode
    {
        public Guid Id { get; set; }
        public string Issuer { get; set; } = "";
        public string Account { get; set; } = "";
        public string Secret { get; set; } = "";
        public OtpAlgorithm Algorithm { get; set; } = OtpAlgorithm.Sha1;
        public int Digits { get; set; } = 6;
        public int Period { get; set; } = 30;
        public string Folder { get; set; } = "";
        public DateTimeOffset Added { get; set; }
    }
}
