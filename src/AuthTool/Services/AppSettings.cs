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

    /// <summary>Folders collapsed in the picker, as "database path|group path".</summary>
    public List<string> CollapsedFolders { get; set; } = [];

    /// <summary>System, Light or Dark.</summary>
    public string Theme { get; set; } = "System";

    public static string Folder => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "AuthTool");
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
