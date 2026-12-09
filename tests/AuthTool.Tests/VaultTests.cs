using System.Text;
using AuthTool.Core.Otp;
using AuthTool.Core.Vault;
using KeePassLib;
using KeePassLib.Cryptography.KeyDerivation;
using KeePassLib.Interfaces;
using KeePassLib.Keys;
using KeePassLib.Security;
using KeePassLib.Serialization;

namespace AuthTool.Tests;

public sealed class VaultTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("authtool-tests").FullName;
    private const string Password = "correct horse battery staple";
    private static readonly byte[] RfcSecret = Encoding.ASCII.GetBytes("12345678901234567890");

    public void Dispose() => Directory.Delete(_dir, true);

    private string CreateDatabase(string name, Action<PwDatabase>? populate = null, bool argon2 = false)
    {
        string path = Path.Combine(_dir, name + ".kdbx");
        var key = new CompositeKey();
        key.AddUserKey(new KcpPassword(Password));
        var db = new PwDatabase();
        db.New(IOConnectionInfo.FromPath(path), key);
        db.Name = name;
        if (argon2)
        {
            var p = new Argon2Kdf(Argon2Type.ID).GetDefaultParameters();
            p.SetUInt64(Argon2Kdf.ParamIterations, 2);
            p.SetUInt64(Argon2Kdf.ParamMemory, 1024 * 1024);
            db.KdfParameters = p;
        }
        else
        {
            var p = new AesKdf().GetDefaultParameters();
            p.SetUInt64(AesKdf.ParamRounds, 1000);
            db.KdfParameters = p;
        }
        populate?.Invoke(db);
        db.Save(new NullStatusLogger());
        db.Close();
        return path;
    }

    private static PwEntry AddEntry(PwDatabase db, PwGroup g, string title, string user, string password, params (string K, string V)[] extra)
    {
        var e = new PwEntry(true, true);
        e.Strings.Set(PwDefs.TitleField, new ProtectedString(false, title));
        e.Strings.Set(PwDefs.UserNameField, new ProtectedString(false, user));
        if (password.Length > 0) e.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, password));
        foreach (var (k, v) in extra) e.Strings.Set(k, new ProtectedString(true, v));
        g.AddEntry(e, true);
        return e;
    }

    private string CreateSampleDatabase(bool argon2 = false) => CreateDatabase("Personal", db =>
    {
        var email = new PwGroup(true, true, "Email", PwIcon.EMail);
        db.RootGroup.AddGroup(email, true);
        var gmail = AddEntry(db, email, "Gmail", "ben@example.com", "gmail-pass");
        AddEntry(db, db.RootGroup, "GitHub", "ben", "gh-pass", (KeePassOtpFields.SecretBase32, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"));
        AddEntry(db, db.RootGroup, "AWS", "root", "aws-pass", (KeePassOtpFields.KeePassXcOtp, "otpauth://totp/AWS:root?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8"));
        AddEntry(db, db.RootGroup, "Old plugin", "x", "", (KeePassOtpFields.TrayTotpSeed, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), (KeePassOtpFields.TrayTotpSettings, "30;8"));
        AddEntry(db, db.RootGroup, "Gmail alias", "{REF:U@I:" + gmail.Uuid.ToHexString() + "}", "{REF:P@I:" + gmail.Uuid.ToHexString() + "}");
        AddEntry(db, db.RootGroup, "Note only", "", "");
        AddEntry(db, db.RootGroup, "SHA256 code", "", "", (KeePassOtpFields.SecretHex, "3132333435363738393031323334353637383930313233343536373839303132"),
            (KeePassOtpFields.Algorithm, "HMAC-SHA-256"), (KeePassOtpFields.Length, "8"));

        db.RecycleBinEnabled = true;
        var bin = new PwGroup(true, true, "Recycle Bin", PwIcon.TrashBin);
        db.RootGroup.AddGroup(bin, true);
        db.RecycleBinUuid = bin.Uuid;
        AddEntry(db, bin, "Deleted thing", "x", "deleted-pass");
    }, argon2);

    [Fact]
    public void WrongPasswordDoesNotUnlock()
    {
        var vdb = new VaultDatabase(new DatabaseConfig { Path = CreateSampleDatabase() });
        Assert.False(vdb.TryUnlock("nope"));
        Assert.False(vdb.IsUnlocked);
        Assert.Contains("Wrong", vdb.LastError);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ListsEntriesWithPasswordsAndCodes(bool argon2)
    {
        using var vdb = new VaultDatabase(new DatabaseConfig { Path = CreateSampleDatabase(argon2) });
        Assert.True(vdb.TryUnlock(Password), vdb.LastError);

        var byTitle = vdb.Entries.ToDictionary(e => e.Title);
        Assert.DoesNotContain("Note only", byTitle.Keys);       // Nothing to copy.
        Assert.DoesNotContain("Deleted thing", byTitle.Keys);   // In the recycle bin.

        Assert.Equal("Email", byTitle["Gmail"].GroupPath);
        Assert.Equal("gmail-pass", byTitle["Gmail"].GetPassword());
        Assert.False(byTitle["Gmail"].HasOtp);

        var t59 = DateTimeOffset.FromUnixTimeSeconds(59);
        Assert.Equal("287082", byTitle["GitHub"].Otp!.Generate(t59));        // KeePass 2 native fields.
        Assert.Equal("94287082", byTitle["AWS"].Otp!.Generate(t59));         // KeePassXC otp field.
        Assert.Equal("94287082", byTitle["Old plugin"].Otp!.Generate(t59));  // KeeTrayTOTP fields.
        Assert.Equal("46119246", byTitle["SHA256 code"].Otp!.Generate(t59)); // Hex secret, SHA-256.
        Assert.False(byTitle["Old plugin"].HasPassword);

        Assert.Equal("ben@example.com", byTitle["Gmail alias"].UserName);    // Field reference.
        Assert.Equal("gmail-pass", byTitle["Gmail alias"].GetPassword());

        vdb.Lock();
        Assert.Empty(vdb.Entries);
        Assert.Null(byTitle["Gmail"].GetPassword());
    }

    [Fact]
    public void SearchRanksTitleMatchesFirst()
    {
        using var vdb = new VaultDatabase(new DatabaseConfig { Path = CreateSampleDatabase() });
        vdb.Unlock(Password);
        var results = EntrySearch.Filter(vdb.Entries, "gmail");
        Assert.Equal("Gmail", results[0].Title);
        Assert.Equal("Gmail alias", results[1].Title);

        Assert.Equal(["GitHub"], EntrySearch.Filter(vdb.Entries, "git ben").Select(e => e.Title));
        Assert.All(EntrySearch.Filter(vdb.Entries, "", EntrySearch.Kind.OtpOnly), e => Assert.True(e.HasOtp));
        Assert.Contains(EntrySearch.Filter(vdb.Entries, "email"), e => e.Title == "Gmail"); // Group name.
    }

    [Fact]
    public void ImportWritesKeePassNativeFieldsAndSaves()
    {
        string path = CreateSampleDatabase();
        using (var vdb = new VaultDatabase(new DatabaseConfig { Path = path }))
        {
            vdb.Unlock(Password);
            var gmail = vdb.Entries.Single(e => e.Title == "Gmail");
            var groups = vdb.GetGroups();
            Assert.Contains(groups, g => g.Path.EndsWith("Email"));
            Assert.DoesNotContain(groups, g => g.Path.Contains("Recycle"));

            vdb.SaveOtpImport(
            [
                new OtpImportItem(new OtpSettings { Secret = RfcSecret, Issuer = "Google", Account = "ben@example.com" }, gmail.Uuid),
                new OtpImportItem(new OtpSettings { Secret = RfcSecret, Issuer = "Discord", Account = "ben#1", Digits = 8, Period = 60, Algorithm = OtpAlgorithm.Sha512 }, null),
            ], groups.Single(g => g.Path.EndsWith("Email")).Uuid);

            Assert.True(vdb.Entries.Single(e => e.Title == "Gmail").HasOtp);
        }

        // Re-open with KeePassLib directly and check what KeePass 2 will see.
        var key = new CompositeKey();
        key.AddUserKey(new KcpPassword(Password));
        var db = new PwDatabase();
        db.Open(IOConnectionInfo.FromPath(path), key, new NullStatusLogger());
        var all = db.RootGroup.GetEntries(true).ToList();
        var g = all.Single(e => e.Strings.ReadSafe(PwDefs.TitleField) == "Gmail");
        Assert.Equal("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", g.Strings.ReadSafe(KeePassOtpFields.SecretBase32));
        Assert.Equal("gmail-pass", g.Strings.ReadSafe(PwDefs.PasswordField)); // Untouched.
        Assert.Single(g.History);                                             // Backup kept.

        var d = all.Single(e => e.Strings.ReadSafe(PwDefs.TitleField) == "Discord");
        Assert.Equal("Email", d.ParentGroup.Name);
        Assert.Equal("ben#1", d.Strings.ReadSafe(PwDefs.UserNameField));
        Assert.Equal("8", d.Strings.ReadSafe(KeePassOtpFields.Length));
        Assert.Equal("60", d.Strings.ReadSafe(KeePassOtpFields.Period));
        Assert.Equal("HMAC-SHA-512", d.Strings.ReadSafe(KeePassOtpFields.Algorithm));
        Assert.True(d.Strings.Get(KeePassOtpFields.SecretBase32).IsProtected);
        db.Close();
    }

    [Fact]
    public void ReloadPicksUpOutsideChanges()
    {
        string path = CreateSampleDatabase();
        using var vdb = new VaultDatabase(new DatabaseConfig { Path = path });
        vdb.Unlock(Password);
        int before = vdb.Entries.Count;

        var key = new CompositeKey();
        key.AddUserKey(new KcpPassword(Password));
        var db = new PwDatabase();
        db.Open(IOConnectionInfo.FromPath(path), key, new NullStatusLogger());
        AddEntry(db, db.RootGroup, "Added in KeePass", "u", "p");
        db.Save(new NullStatusLogger());
        db.Close();

        Assert.True(vdb.Reload());
        Assert.Equal(before + 1, vdb.Entries.Count);
    }

    [Fact]
    public void ServiceTriesOnePasswordOnAllDatabasesAndSupportsKeyFiles()
    {
        string a = CreateSampleDatabase();
        string b = CreateDatabase("Work", db => AddEntry(db, db.RootGroup, "VPN", "ben", "vpn-pass"));
        string keyFile = Path.Combine(_dir, "work.keyx");
        KcpKeyFile.Create(keyFile, null);
        string c = Path.Combine(_dir, "WithKeyFile.kdbx");
        {
            var key = new CompositeKey();
            key.AddUserKey(new KcpPassword("different"));
            key.AddUserKey(new KcpKeyFile(keyFile));
            var db = new PwDatabase();
            db.New(IOConnectionInfo.FromPath(c), key);
            AddEntry(db, db.RootGroup, "Server", "admin", "srv-pass");
            db.Save(new NullStatusLogger());
            db.Close();
        }

        using var svc = new VaultService();
        svc.Configure([new DatabaseConfig { Path = a }, new DatabaseConfig { Path = b }, new DatabaseConfig { Path = c, KeyFilePath = keyFile }]);
        var opened = svc.UnlockLocked(Password);
        Assert.Equal(2, opened.Count);
        Assert.Single(svc.Locked);
        Assert.Contains(svc.AllEntries, e => e.Title == "VPN" && e.DatabaseName == "Work");

        Assert.Single(svc.UnlockLocked("different"));
        Assert.True(svc.AllUnlocked);
        Assert.Equal("srv-pass", svc.AllEntries.Single(e => e.Title == "Server").GetPassword());

        svc.LockAll();
        Assert.False(svc.AnyUnlocked);
    }
}
