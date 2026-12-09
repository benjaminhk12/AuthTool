using System.IO;
using System.Xml.Linq;
using AuthTool.Core.Vault;

namespace AuthTool.Services;

/// <summary>
/// Finds the databases KeePass 2 has open recently, and the key file / Windows account
/// it remembers for each, from KeePass.config.xml. Read-only.
/// </summary>
internal static class KeePassConfigReader
{
    public static List<DatabaseConfig> FindDatabases()
    {
        var result = new List<DatabaseConfig>();
        foreach (var configPath in CandidateConfigFiles())
        {
            try { Read(configPath, result); }
            catch (Exception) { /* Unreadable config; skip it. */ }
        }
        return result;
    }

    private static IEnumerable<string> CandidateConfigFiles()
    {
        string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        string roaming = Path.Combine(appData, "KeePass", "KeePass.config.xml");
        if (File.Exists(roaming)) yield return roaming;

        foreach (var pf in new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 })
        {
            string p = Path.Combine(Environment.GetFolderPath(pf), "KeePass Password Safe 2", "KeePass.config.xml");
            if (File.Exists(p)) yield return p; // Portable-style config next to the exe.
        }
    }

    private static void Read(string configPath, List<DatabaseConfig> result)
    {
        var doc = XDocument.Load(configPath);
        var app = doc.Root?.Element("Application");
        var paths = new List<string>();
        if (app?.Element("LastUsedFile")?.Element("Path")?.Value is { Length: > 0 } last) paths.Add(last);
        foreach (var ci in app?.Element("MostRecentlyUsed")?.Element("Items")?.Elements("ConnectionInfo") ?? [])
            if (ci.Element("Path")?.Value is { Length: > 0 } p) paths.Add(p);

        var associations = doc.Root?.Element("Defaults")?.Element("KeySources")?.Elements("Association")
            .Select(a => new
            {
                Db = a.Element("DatabasePath")?.Value ?? "",
                KeyFile = a.Element("KeyFilePath")?.Value,
                UserAccount = string.Equals(a.Element("UserAccount")?.Value, "true", StringComparison.OrdinalIgnoreCase),
                Password = !string.Equals(a.Element("Password")?.Value, "false", StringComparison.OrdinalIgnoreCase),
            }).ToList() ?? [];

        foreach (var raw in paths)
        {
            string path = Environment.ExpandEnvironmentVariables(raw);
            if (!path.EndsWith(".kdbx", StringComparison.OrdinalIgnoreCase) || !File.Exists(path)) continue;
            if (result.Any(r => string.Equals(Path.GetFullPath(r.Path), Path.GetFullPath(path), StringComparison.OrdinalIgnoreCase))) continue;

            var assoc = associations.FirstOrDefault(a => string.Equals(a.Db, raw, StringComparison.OrdinalIgnoreCase));
            result.Add(new DatabaseConfig
            {
                Path = path,
                KeyFilePath = assoc?.KeyFile is { Length: > 0 } kf && File.Exists(kf) ? kf : null,
                UseWindowsAccount = assoc?.UserAccount ?? false,
                UsePassword = assoc?.Password ?? true,
            });
        }
    }
}
