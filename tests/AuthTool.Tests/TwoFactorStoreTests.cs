using System.Text;
using AuthTool.Core.Otp;
using AuthTool.Core.Vault;
using KeePassLib;

namespace AuthTool.Tests;

public sealed class TwoFactorStoreTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("authtool-2fa").FullName;
    private static readonly byte[] RfcSecret = Encoding.ASCII.GetBytes("12345678901234567890");
    private static readonly DateTimeOffset T59 = DateTimeOffset.FromUnixTimeSeconds(59);

    public void Dispose() => Directory.Delete(_dir, true);

    /// <summary>Stands in for DPAPI: XORs with a key, and fails for the "wrong Windows account".</summary>
    private sealed class FakeProtector(byte key = 0x5A) : ISecretProtector
    {
        public byte[] Protect(byte[] plain) => [key, .. plain.Select(b => (byte)(b ^ key))];
        public byte[] Unprotect(byte[] enc) =>
            enc.Length > 0 && enc[0] == key ? enc[1..].Select(b => (byte)(b ^ key)).ToArray()
            : throw new System.Security.Cryptography.CryptographicException("Key not valid for use in specified state.");
    }

    private string FilePath => Path.Combine(_dir, "2fa.dat");
    private TwoFactorStore NewStore(byte key = 0x5A) => new(FilePath, new FakeProtector(key));

    [Fact]
    public void StartsEmptyAndOpensWithoutAFile()
    {
        var store = NewStore();
        Assert.False(store.IsUnlocked);
        Assert.True(store.TryUnlock());
        Assert.Empty(store.Entries);
        Assert.False(File.Exists(FilePath)); // Nothing written until a code is added.
    }

    [Fact]
    public void ExportedLinksImportBackToTheSameCodes()
    {
        var store = NewStore();
        store.TryUnlock();
        store.Add(
        [
            new OtpSettings { Secret = RfcSecret, Issuer = "Example Co", Account = "user@example.com" },
            new OtpSettings { Secret = Encoding.ASCII.GetBytes("abcdefghijabcdefghij"), Account = "solo", Digits = 8, Period = 60 },
        ]);

        var links = store.ExportLinks();
        Assert.Equal(2, links.Count);
        Assert.All(links, l => Assert.StartsWith("otpauth://totp/", l));
        var first = OtpAuthUri.Parse(links.Single(l => l.Contains("Example")));
        Assert.Equal("Example Co", first.Issuer);
        Assert.Equal("user@example.com", first.Account);
        Assert.Equal("287082", first.Generate(T59));
        var second = OtpAuthUri.Parse(links.Single(l => l.Contains("solo")));
        Assert.Equal(8, second.Digits);
        Assert.Equal(60, second.Period);
    }

    [Fact]
    public void AddedCodesSurviveARestartAndAreEncrypted()
    {
        var store = NewStore();
        store.TryUnlock();
        int added = store.Add(
        [
            new OtpSettings { Secret = RfcSecret, Issuer = "GitHub", Account = "ben" },
            new OtpSettings { Secret = Encoding.ASCII.GetBytes("abcdefghijabcdefghij"), Issuer = "", Account = "only-account", Digits = 8 },
        ]);
        Assert.Equal(2, added);
        Assert.DoesNotContain("GitHub", File.ReadAllText(FilePath)); // Not stored in the clear.

        var again = NewStore();
        Assert.True(again.TryUnlock());
        var github = again.Entries.Single(e => e.Title == "GitHub");
        Assert.Equal("287082", github.Otp!.Generate(T59));
        Assert.Equal("ben", github.UserName);
        Assert.Equal("ben", github.GetUserName());
        Assert.False(github.HasPassword);
        Assert.Null(github.GetPassword());
        Assert.Equal("2FA", github.DatabaseName);
        Assert.Equal(TwoFactorStore.Key, github.Source.SourceKey);
        Assert.Contains(again.Entries, e => e.Title == "only-account" && e.Otp!.Digits == 8);
    }

    [Fact]
    public void SkipsCodesItAlreadyHas()
    {
        var store = NewStore();
        store.TryUnlock();
        store.Add([new OtpSettings { Secret = RfcSecret, Issuer = "GitHub" }]);
        Assert.True(store.Contains(RfcSecret));
        Assert.Equal(0, store.Add([new OtpSettings { Secret = RfcSecret, Issuer = "GitHub again" }]));
        Assert.Single(store.Entries);
    }

    [Fact]
    public void LockHidesCodesAndUnlockBringsThemBack()
    {
        var store = NewStore();
        store.TryUnlock();
        store.Add([new OtpSettings { Secret = RfcSecret, Issuer = "GitHub" }]);
        store.Lock();
        Assert.False(store.IsUnlocked);
        Assert.Empty(store.Entries);
        Assert.Throws<InvalidOperationException>(() => store.Add([new OtpSettings { Secret = [1, 2, 3], Issuer = "x" }]));
        Assert.True(store.TryUnlock());
        Assert.Single(store.Entries);
    }

    [Fact]
    public void RemoveDeletesOneCode()
    {
        var store = NewStore();
        store.TryUnlock();
        store.Add([new OtpSettings { Secret = RfcSecret, Issuer = "GitHub" }, new OtpSettings { Secret = [9, 9, 9, 9, 9], Issuer = "AWS" }]);
        Assert.True(store.Remove(store.Entries.Single(e => e.Title == "GitHub").Uuid));
        Assert.False(store.Remove(new PwUuid(true)));

        var again = NewStore();
        again.TryUnlock();
        Assert.Equal(["AWS"], again.Entries.Select(e => e.Title));
    }

    [Fact]
    public void AFileItCantDecryptIsLeftAlone()
    {
        var store = NewStore();
        store.TryUnlock();
        store.Add([new OtpSettings { Secret = RfcSecret, Issuer = "GitHub" }]);
        byte[] before = File.ReadAllBytes(FilePath);

        var otherAccount = NewStore(key: 0x11);
        Assert.False(otherAccount.TryUnlock());
        Assert.False(otherAccount.IsUnlocked);
        Assert.Contains("Couldn't open", otherAccount.LastError);
        Assert.Throws<InvalidOperationException>(() => otherAccount.Add([new OtpSettings { Secret = [1], Issuer = "x" }]));
        Assert.Equal(before, File.ReadAllBytes(FilePath));
    }

    [Fact]
    public void CodesCanBeRenamedAndMovedIntoFolders()
    {
        var store = NewStore();
        store.TryUnlock();
        store.Add([new OtpSettings { Secret = RfcSecret, Issuer = "GitHub", Account = "ben" }], folder: "Work");
        var id = store.Entries.Single().Uuid;
        Assert.Equal(["Work"], store.Entries.Single().GroupNames);

        Assert.True(store.Update(id, " GitHub (work) ", "ben@hawk", "Work/ Clients "));
        Assert.True(store.Move(id, @"Work\Clients\Hawk"));

        var again = NewStore();
        again.TryUnlock();
        var e = again.Entries.Single();
        Assert.Equal("GitHub (work)", e.Title);
        Assert.Equal("ben@hawk", e.UserName);
        Assert.Equal(["Work", "Clients", "Hawk"], e.GroupNames);
        Assert.Equal("Work / Clients / Hawk", again.FolderOf(id));
        Assert.Equal(["Work / Clients / Hawk"], again.Folders);
        Assert.Equal("287082", e.Otp!.Generate(T59)); // The secret is untouched.

        Assert.True(again.Move(id, ""));
        Assert.Empty(again.Entries.Single().GroupNames);
    }

    [Fact]
    public void BackupRestoresOnAnotherPcWithItsPassword()
    {
        var store = NewStore();
        store.TryUnlock();
        store.Add([new OtpSettings { Secret = RfcSecret, Issuer = "GitHub", Account = "ben" }], "Work");
        store.Add([new OtpSettings { Secret = [7, 7, 7, 7, 7], Issuer = "AWS", Digits = 8, Period = 60, Algorithm = OtpAlgorithm.Sha512 }]);
        Assert.True(store.NeedsBackup);

        byte[] file = store.ExportBackup("correct horse");
        store.MarkBackedUp();
        Assert.False(store.NeedsBackup);
        Assert.True(TwoFactorBackup.IsBackup(file));
        Assert.DoesNotContain("GitHub", Encoding.UTF8.GetString(file)); // Encrypted.

        // "Another PC": a different Windows account (protector) and an empty store.
        var other = new TwoFactorStore(Path.Combine(_dir, "other.dat"), new FakeProtector(0x33));
        other.TryUnlock();
        Assert.Throws<InvalidDataException>(() => other.ImportBackup(file, "wrong password"));
        Assert.Empty(other.Entries);

        var (added, skipped) = other.ImportBackup(file, "correct horse");
        Assert.Equal((2, 0), (added, skipped));
        var github = other.Entries.Single(x => x.Title == "GitHub");
        Assert.Equal("287082", github.Otp!.Generate(T59));
        Assert.Equal(["Work"], github.GroupNames);
        var aws = other.Entries.Single(x => x.Title == "AWS");
        Assert.Equal((8, 60, OtpAlgorithm.Sha512), (aws.Otp!.Digits, aws.Otp.Period, aws.Otp.Algorithm));

        Assert.Equal((0, 2), other.ImportBackup(file, "correct horse")); // Restoring twice adds nothing.
    }

    [Fact]
    public void BackupNeedsAReasonablePasswordAndRejectsOtherFiles()
    {
        var store = NewStore();
        store.TryUnlock();
        store.Add([new OtpSettings { Secret = RfcSecret, Issuer = "GitHub" }]);
        Assert.Throws<ArgumentException>(() => store.ExportBackup("short"));
        Assert.False(TwoFactorBackup.IsBackup(Encoding.UTF8.GetBytes("otpauth://totp/x?secret=GEZDGNBV")));
        Assert.Throws<InvalidDataException>(() => TwoFactorBackup.Read(Encoding.UTF8.GetBytes("{\"format\":\"nope\"}"), "whatever1"));
    }

    [Fact]
    public void ChangesAfterABackupAskForANewOne()
    {
        var store = NewStore();
        store.TryUnlock();
        Assert.False(store.NeedsBackup); // Nothing to back up.
        store.Add([new OtpSettings { Secret = RfcSecret, Issuer = "GitHub" }]);
        store.ExportBackup("correct horse");
        store.MarkBackedUp();
        Assert.False(store.NeedsBackup);
        Thread.Sleep(5);
        store.Move(store.Entries.Single().Uuid, "Work");
        Assert.True(store.NeedsBackup);
    }

    [Fact]
    public void ServiceListsTheStoreAfterTheDatabasesAndLocksItWithThem()
    {
        using var svc = new VaultService();
        var store = NewStore();
        svc.SetTwoFactor(store);
        store.TryUnlock();
        Assert.False(svc.AnyUnlocked); // An empty 2FA store alone doesn't count as something to show.
        store.Add([new OtpSettings { Secret = RfcSecret, Issuer = "GitHub" }]);
        Assert.True(svc.AnyUnlocked);
        Assert.Contains(svc.AllEntries, e => e.Title == "GitHub" && e.HasOtp);
        Assert.Equal(0, svc.SourceOrder(store)); // No databases configured.

        svc.LockAll();
        Assert.False(store.IsUnlocked);
        Assert.Empty(svc.AllEntries);
    }
}
