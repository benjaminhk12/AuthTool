using KeePassLib;
using KeePassLib.Interfaces;
using KeePassLib.Keys;
using KeePassLib.Security;
using KeePassLib.Serialization;

namespace AuthTool.Core.Vault;

/// <summary>One KeePass database: locked, or open in memory with its key.</summary>
public sealed class VaultDatabase : IEntrySource, IDisposable
{
    private readonly object _gate = new();
    private PwDatabase? _db;
    private CompositeKey? _key;

    public VaultDatabase(DatabaseConfig config) => Config = config;

    // KeePassLib fills its cipher and key-derivation lists on first use without locking; fill them once here,
    // before databases open in parallel.
    static VaultDatabase()
    {
        _ = KeePassLib.Cryptography.KeyDerivation.KdfPool.Engines.Count();
        _ = KeePassLib.Cryptography.Cipher.CipherPool.GlobalPool;
    }

    public DatabaseConfig Config { get; }
    public string SourceKey => Config.Path;
    public string Name => Config.Name;
    public bool IsUnlocked { get { lock (_gate) return _db != null; } }
    public string? LastError { get; private set; }
    public IReadOnlyList<VaultEntry> Entries { get; private set; } = [];

    public event EventHandler? Changed;

    /// <summary>Opens the database. Throws InvalidCompositeKeyException for a wrong password/key.</summary>
    public void Unlock(string? password)
    {
        var key = BuildKey(password);
        var db = OpenWith(key);
        lock (_gate)
        {
            CloseNoLock();
            _db = db;
            _key = key;
            LastError = null;
            Entries = BuildEntries(db);
        }
        Changed?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>Tries to unlock; returns false (and sets LastError) instead of throwing.</summary>
    public bool TryUnlock(string? password)
    {
        try { Unlock(password); return true; }
        catch (InvalidCompositeKeyException) { LastError = "Wrong master password or key file"; }
        catch (FileNotFoundException) { LastError = "File not found"; }
        catch (Exception ex) { LastError = ex.Message; }
        return false;
    }

    /// <summary>Re-reads the file after an outside change, keeping the same key.</summary>
    public bool Reload()
    {
        CompositeKey? key;
        lock (_gate) key = _key;
        if (key == null) return false;
        try
        {
            var db = OpenWith(key);
            lock (_gate)
            {
                if (_key != key) { db.Close(); return false; } // Locked meanwhile.
                _db?.Close();
                _db = db;
                Entries = BuildEntries(db);
                LastError = null;
            }
            Changed?.Invoke(this, EventArgs.Empty);
            return true;
        }
        catch (InvalidCompositeKeyException)
        {
            // The master key was changed elsewhere.
            Lock();
            LastError = "The master key changed. Unlock again.";
            return false;
        }
        catch (IOException) { return false; } // Probably still being written; the next change event retries.
    }

    public void Lock()
    {
        lock (_gate) CloseNoLock();
        Changed?.Invoke(this, EventArgs.Empty);
    }

    public string? ReadField(PwUuid uuid, string field)
    {
        lock (_gate)
        {
            var e = _db?.RootGroup.FindEntry(uuid, true);
            if (e == null) return null;
            string value = e.Strings.ReadSafe(field);
            return FieldReferences.Resolve(value, _db!);
        }
    }

    private CompositeKey BuildKey(string? password)
    {
        var key = new CompositeKey();
        if (Config.UsePassword) key.AddUserKey(new KcpPassword(password ?? ""));
        if (!string.IsNullOrWhiteSpace(Config.KeyFilePath)) key.AddUserKey(new KcpKeyFile(Config.KeyFilePath));
        if (Config.UseWindowsAccount) key.AddUserKey(new KcpUserAccount());
        return key;
    }

    private PwDatabase OpenWith(CompositeKey key)
    {
        if (!File.Exists(Config.Path)) throw new FileNotFoundException("Database not found", Config.Path);
        var db = new PwDatabase();
        db.Open(IOConnectionInfo.FromPath(Config.Path), key, new NullStatusLogger());
        return db;
    }

    private IReadOnlyList<VaultEntry> BuildEntries(PwDatabase db)
    {
        var list = new List<VaultEntry>();
        var groupOrder = new Dictionary<PwUuid, int> { [db.RootGroup.Uuid] = 0 };
        int gi = 1;
        foreach (var g in db.RootGroup.GetGroups(true)) groupOrder[g.Uuid] = gi++;
        foreach (var e in db.RootGroup.GetEntries(true))
        {
            if (e.ParentGroup != null && IsInRecycleBin(db, e.ParentGroup)) continue;
            string title = e.Strings.ReadSafe(PwDefs.TitleField);
            string user = FieldReferences.Resolve(e.Strings.ReadSafe(PwDefs.UserNameField), db);
            bool hasPassword = !e.Strings.GetSafe(PwDefs.PasswordField).IsEmpty;
            var otp = KeePassOtpFields.Read(e); // Codes already in KeePass are shown; AuthTool never writes codes to KeePass.
            if (!hasPassword && otp == null) continue; // Nothing to copy.

            list.Add(new VaultEntry
            {
                Source = this,
                Uuid = e.Uuid,
                Title = title.Length > 0 ? title : "(untitled)",
                UserName = user,
                Url = e.Strings.ReadSafe(PwDefs.UrlField),
                GroupPath = e.ParentGroup == null || e.ParentGroup == db.RootGroup
                    ? "" : e.ParentGroup.GetFullPath(" / ", false),
                GroupNames = GroupChain(db, e.ParentGroup),
                HasPassword = hasPassword,
                GroupOrder = e.ParentGroup != null && groupOrder.TryGetValue(e.ParentGroup.Uuid, out int order) ? order : 0,
                Otp = otp is null ? null : otp with
                {
                    Issuer = otp.Issuer.Length > 0 ? otp.Issuer : title,
                    Account = otp.Account.Length > 0 ? otp.Account : user,
                },
            });
        }
        return list;
    }

    private static List<string> GroupChain(PwDatabase db, PwGroup? g)
    {
        var names = new List<string>();
        for (var cur = g; cur != null && cur != db.RootGroup; cur = cur.ParentGroup) names.Add(cur.Name);
        names.Reverse();
        return names;
    }

    private static bool IsRecycleBin(PwDatabase db, PwGroup g) =>
        db.RecycleBinEnabled && g.Uuid.Equals(db.RecycleBinUuid);

    private static bool IsInRecycleBin(PwDatabase db, PwGroup g)
    {
        for (var cur = g; cur != null; cur = cur.ParentGroup)
            if (IsRecycleBin(db, cur)) return true;
        return false;
    }

    private void CloseNoLock()
    {
        _db?.Close();
        _db = null;
        _key = null;
        Entries = [];
    }

    public void Dispose() => Lock();
}

