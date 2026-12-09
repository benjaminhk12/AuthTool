using AuthTool.Core.Otp;
using KeePassLib;
using KeePassLib.Interfaces;
using KeePassLib.Keys;
using KeePassLib.Security;
using KeePassLib.Serialization;

namespace AuthTool.Core.Vault;

/// <summary>One KeePass database: locked, or open in memory with its key.</summary>
public sealed class VaultDatabase : IDisposable
{
    private readonly object _gate = new();
    private PwDatabase? _db;
    private CompositeKey? _key;

    public VaultDatabase(DatabaseConfig config) => Config = config;

    public DatabaseConfig Config { get; }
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

    public IReadOnlyList<(PwUuid Uuid, string Path)> GetGroups()
    {
        lock (_gate)
        {
            if (_db == null) return [];
            var list = new List<(PwUuid, string)> { (_db.RootGroup.Uuid, _db.RootGroup.Name) };
            foreach (var g in _db.RootGroup.GetGroups(true))
            {
                if (IsRecycleBin(_db, g)) continue;
                list.Add((g.Uuid, g.GetFullPath(" / ", true)));
            }
            return list;
        }
    }

    /// <summary>
    /// Adds imported 2FA accounts, then saves the file. Each item either targets an existing
    /// entry (its TOTP fields are set) or creates a new entry in the given group.
    /// </summary>
    public void SaveOtpImport(IEnumerable<OtpImportItem> items, PwUuid groupForNew)
    {
        lock (_gate)
        {
            if (_db == null) throw new InvalidOperationException("The database is locked.");
            var group = _db.RootGroup.Uuid.Equals(groupForNew)
                ? _db.RootGroup
                : _db.RootGroup.FindGroup(groupForNew, true) ?? _db.RootGroup;

            foreach (var item in items)
            {
                if (item.ExistingEntry != null)
                {
                    var e = _db.RootGroup.FindEntry(item.ExistingEntry, true)
                        ?? throw new InvalidOperationException($"Entry for {item.Settings.DisplayName} no longer exists.");
                    e.CreateBackup(_db);
                    KeePassOtpFields.Write(e, item.Settings);
                    e.Touch(true, false);
                }
                else
                {
                    var e = new PwEntry(true, true);
                    string title = item.Title is { Length: > 0 } t ? t
                        : item.Settings.Issuer.Length > 0 ? item.Settings.Issuer : item.Settings.Account;
                    e.Strings.Set(PwDefs.TitleField, new ProtectedString(_db.MemoryProtection.ProtectTitle, title));
                    e.Strings.Set(PwDefs.UserNameField, new ProtectedString(_db.MemoryProtection.ProtectUserName, item.Settings.Account));
                    KeePassOtpFields.Write(e, item.Settings);
                    group.AddEntry(e, true);
                }
            }

            _db.Modified = true;
            _db.Save(new NullStatusLogger());
            Entries = BuildEntries(_db);
        }
        Changed?.Invoke(this, EventArgs.Empty);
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
            var otp = KeePassOtpFields.Read(e);
            if (!hasPassword && otp == null) continue; // Nothing to copy.

            list.Add(new VaultEntry
            {
                Database = this,
                Uuid = e.Uuid,
                Title = title.Length > 0 ? title : "(untitled)",
                UserName = user,
                Url = e.Strings.ReadSafe(PwDefs.UrlField),
                GroupPath = e.ParentGroup == null || e.ParentGroup == db.RootGroup
                    ? "" : e.ParentGroup.GetFullPath(" / ", false),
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

public sealed record OtpImportItem(OtpSettings Settings, PwUuid? ExistingEntry, string? Title = null);
