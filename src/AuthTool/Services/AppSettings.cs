using System.IO;
using System.Text.Json;
using AuthTool.Core.Vault;

namespace AuthTool.Services;

/// <summary>App settings, saved to %AppData%\AuthTool\settings.json. Never contains secrets.</summary>
public sealed class AppSettings
{
    public List<DatabaseConfig> Databases { get; set; } = [];
    public string Hotkey { get; set; } = "Ctrl+Alt+K";
    public bool ClearClipboard { get; set; } = true;
    public int ClipboardClearSeconds { get; set; } = 20;
    public bool LockWhenIdle { get; set; } = false;
    public int LockAfterIdleMinutes { get; set; } = 15;
    public bool LockOnWindowsLock { get; set; } = false;
    public bool RememberPasswords { get; set; } = true;
    public bool StartWithWindows { get; set; } = true;

    /// <summary>Check GitHub for a newer AuthTool once a day.</summary>
    public bool CheckForUpdates { get; set; } = true;

    /// <summary>A newer version the user chose to skip.</summary>
    public string? SkippedVersion { get; set; }

    /// <summary>
    /// Folders the user opened in the picker, as "source|folder path" ("source|" for a whole database or
    /// the 2FA codes). Everything else starts collapsed.
    /// </summary>
    public List<string> ExpandedFolders { get; set; } = [];

    /// <summary>System, Light or Dark.</summary>
    public string Theme { get; set; } = "System";

    /// <summary>
    /// %AppData%\AuthTool, or the folder in AUTHTOOL_DATA_DIR (used for demos and screenshots, so they never
    /// touch real data).
    /// </summary>
    public static string Folder => Environment.GetEnvironmentVariable("AUTHTOOL_DATA_DIR") is { Length: > 0 } dir
        ? dir
        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "AuthTool");

    /// <summary>True when running on a separate data folder (a demo), which also runs beside the real AuthTool.</summary>
    public static bool IsDemo => Environment.GetEnvironmentVariable("AUTHTOOL_DATA_DIR") is { Length: > 0 };
    public static string FilePath => Path.Combine(Folder, "settings.json");

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    public static AppSettings Load()
    {
        try
        {
            if (File.Exists(FilePath))
                return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(FilePath), Json) ?? new AppSettings();
        }
        catch (Exception)
        {
            // A broken settings file shouldn't stop the app; keep a copy and start fresh.
            try { File.Copy(FilePath, FilePath + ".bad", true); } catch (Exception) { }
        }
        return new AppSettings();
    }

    public void Save()
    {
        Directory.CreateDirectory(Folder);
        string tmp = FilePath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(this, Json));
        File.Move(tmp, FilePath, true);
    }

    public AppSettings Clone() => JsonSerializer.Deserialize<AppSettings>(JsonSerializer.Serialize(this, Json), Json)!;
}
