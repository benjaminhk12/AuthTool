// Creates a demo AuthTool data folder with made-up databases and 2FA codes, for screenshots:
//   dotnet run --project tools/DemoData -- <folder>
// then run AuthTool with AUTHTOOL_DATA_DIR=<folder>. Nothing here is real.
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AuthTool.Core.Otp;
using AuthTool.Core.Vault;
using KeePassLib;
using KeePassLib.Interfaces;
using KeePassLib.Keys;
using KeePassLib.Security;
using KeePassLib.Serialization;

string dir = Path.GetFullPath(args.Length > 0 ? args[0] : "demo-data");
if (Directory.Exists(dir)) Directory.Delete(dir, true);
Directory.CreateDirectory(dir);
string keyFile = Path.Combine(dir, "demo.keyx");
KcpKeyFile.Create(keyFile, null);

string work = Database("Work", new()
{
    ["Servers"] = [("GitLab", "deploy", "https://gitlab.example.com"), ("Grafana", "admin", "https://grafana.example.com"),
                   ("Build server", "ci", "")],
    ["Network"] = [("Core switch", "admin", ""), ("Firewall", "admin", ""), ("Office Wi-Fi", "", "")],
    ["Clients / Northwind"] = [("Northwind portal", "alex@example.com", "https://portal.example.com"), ("Northwind VPN", "alex", "")],
    ["Clients / Contoso"] = [("Contoso CRM", "alex@example.com", "")],
    ["Cloud"] = [("AWS console", "alex", "https://aws.amazon.com"), ("Microsoft 365 admin", "alex@example.com", "https://admin.microsoft.com")],
});
string personal = Database("Personal", new()
{
    ["Email"] = [("Gmail", "alex.demo@gmail.com", "https://mail.google.com"), ("Outlook", "alex.demo@outlook.com", "")],
    ["Shopping"] = [("Amazon", "alex.demo@gmail.com", ""), ("Trade Me", "alexdemo", "")],
    ["Home"] = [("Router", "admin", ""), ("Streaming", "alex.demo@gmail.com", "")],
});

// AuthTool's own 2FA codes, encrypted to this Windows account like the real store.
var store = new TwoFactorStore(Path.Combine(dir, "2fa.dat"), new Dpapi());
store.TryUnlock();
OtpSettings Code(string issuer, string account) => new() { Secret = RandomNumberGenerator.GetBytes(20), Issuer = issuer, Account = account };
store.Add([Code("GitHub", "alex-demo"), Code("Microsoft", "alex@example.com"), Code("AWS", "alex")], "Work");
store.Add([Code("Google", "alex.demo@gmail.com"), Code("Dropbox", "alex.demo@gmail.com"), Code("Discord", "alexdemo")], "Personal");
store.Add([Code("Slack", "alex@example.com")]);

// Settings: both databases (key file only, so no password prompt), a few folders open, dark theme.
var settings = new
{
    Databases = new[]
    {
        new { Path = work, KeyFilePath = keyFile, UseWindowsAccount = false, UsePassword = false, DisplayName = (string?)null },
        new { Path = personal, KeyFilePath = keyFile, UseWindowsAccount = false, UsePassword = false, DisplayName = (string?)null },
    },
    Hotkey = "Ctrl+Alt+K",
    StartWithWindows = false,
    CheckForUpdates = false,
    Theme = args.Length > 1 ? args[1] : "Dark",
    ExpandedFolders = new[] { work + "|", work + "|Servers", TwoFactorStore.Key + "|" },
};
File.WriteAllText(Path.Combine(dir, "settings.json"), JsonSerializer.Serialize(settings, new JsonSerializerOptions { WriteIndented = true }));
Console.WriteLine($"Demo data in {dir}");

string Database(string name, Dictionary<string, (string Title, string User, string Url)[]> folders)
{
    string path = Path.Combine(dir, name + ".kdbx");
    var key = new CompositeKey();
    key.AddUserKey(new KcpKeyFile(keyFile));
    var db = new PwDatabase();
    db.New(IOConnectionInfo.FromPath(path), key);
    db.Name = name;
    foreach (var (folderPath, entries) in folders)
    {
        var group = db.RootGroup;
        foreach (var part in folderPath.Split(" / "))
        {
            var next = group.Groups.FirstOrDefault(g => g.Name == part);
            if (next == null) { next = new PwGroup(true, true, part, PwIcon.Folder); group.AddGroup(next, true); }
            group = next;
        }
        foreach (var (title, user, url) in entries)
        {
            var e = new PwEntry(true, true);
            e.Strings.Set(PwDefs.TitleField, new ProtectedString(false, title));
            e.Strings.Set(PwDefs.UserNameField, new ProtectedString(false, user));
            e.Strings.Set(PwDefs.UrlField, new ProtectedString(false, url));
            e.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, Convert.ToBase64String(RandomNumberGenerator.GetBytes(12))));
            group.AddEntry(e, true);
        }
    }
    db.Save(new NullStatusLogger());
    db.Close();
    return path;
}

sealed class Dpapi : ISecretProtector
{
    // Must match AuthTool's DpapiProtector.
    private static readonly byte[] Entropy = SHA256.HashData(Encoding.UTF8.GetBytes("AuthTool/v1/2fa-store"));
    public byte[] Protect(byte[] plain) => ProtectedData.Protect(plain, Entropy, DataProtectionScope.CurrentUser);
    public byte[] Unprotect(byte[] encrypted) => ProtectedData.Unprotect(encrypted, Entropy, DataProtectionScope.CurrentUser);
}
