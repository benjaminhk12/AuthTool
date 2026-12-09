using System.Diagnostics;
using System.IO;
using System.Reflection;
using Microsoft.Win32;

namespace AuthTool.Services;

/// <summary>
/// AuthTool installs itself: for the current Windows user only (no admin), into
/// %LocalAppData%\Programs\AuthTool, with a Start-menu shortcut, start at sign-in and an entry in
/// Settings > Apps that runs "AuthTool.exe --uninstall". Updates use the same path ("--install").
/// </summary>
internal static class Installer
{
    public const string InstallArg = "--install", UninstallArg = "--uninstall", PortableArg = "--portable", SetupArg = "--setup";
    private const string UninstallKey = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\AuthTool";

    public static string InstallDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "AuthTool");
    public static string InstalledExe => Path.Combine(InstallDir, "AuthTool.exe");
    private static string ShortcutPath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), "AuthTool.lnk");

    public static Version CurrentVersion => Assembly.GetExecutingAssembly().GetName().Version ?? new Version(0, 0);
    public static string CurrentVersionText => $"{CurrentVersion.Major}.{CurrentVersion.Minor}.{CurrentVersion.Build}";

    public static bool IsRunningInstalled =>
        string.Equals(Environment.ProcessPath, InstalledExe, StringComparison.OrdinalIgnoreCase);

    public static bool IsInstalled => File.Exists(InstalledExe);

    /// <summary>True when Install() put AuthTool here for the first time (so Settings opens for setting it up).</summary>
    public static bool IsFirstInstallLaunch { get; private set; }

    /// <summary>
    /// A published single-file exe (no AuthTool.dll beside it). Development builds aren't offered an install.
    /// </summary>
    public static bool IsReleaseBuild =>
        Environment.ProcessPath is { } exe && !File.Exists(Path.Combine(Path.GetDirectoryName(exe)!, "AuthTool.dll"));

    /// <summary>
    /// Copies this exe into the install folder (replacing an older copy, even one that's still running)
    /// and registers the shortcut, uninstall entry and, if wanted, start at sign-in.
    /// </summary>
    public static void Install(bool startWithWindows)
    {
        string source = Environment.ProcessPath ?? throw new InvalidOperationException("Can't find AuthTool.exe.");
        IsFirstInstallLaunch = !File.Exists(InstalledExe);
        Directory.CreateDirectory(InstallDir);
        if (!IsRunningInstalled)
        {
            string old = InstalledExe + ".old";
            TryDelete(old);
            // A running exe can't be overwritten, but it can be renamed out of the way.
            if (File.Exists(InstalledExe)) File.Move(InstalledExe, old, true);
            File.Copy(source, InstalledExe, true);
        }
        Register(startWithWindows);
    }

    public static void Register(bool startWithWindows)
    {
        CreateShortcut();
        using (var key = Registry.CurrentUser.CreateSubKey(UninstallKey))
        {
            key.SetValue("DisplayName", "AuthTool");
            key.SetValue("DisplayVersion", CurrentVersionText);
            key.SetValue("Publisher", "AuthTool");
            key.SetValue("DisplayIcon", InstalledExe);
            key.SetValue("InstallLocation", InstallDir);
            key.SetValue("UninstallString", $"\"{InstalledExe}\" {UninstallArg}");
            key.SetValue("URLInfoAbout", "https://github.com/benjaminhk12/AuthTool");
            key.SetValue("NoModify", 1, RegistryValueKind.DWord);
            key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
            key.SetValue("EstimatedSize", (int)(new FileInfo(InstalledExe).Length / 1024), RegistryValueKind.DWord);
        }
        StartupRegistration.Apply(startWithWindows, InstalledExe);
    }

    /// <summary>Removes the shortcut, uninstall entry, start-at-sign-in and the program folder (after this process exits).</summary>
    public static void Uninstall(bool deleteData)
    {
        StartupRegistration.Apply(false);
        TryDelete(ShortcutPath);
        try { Registry.CurrentUser.DeleteSubKeyTree(UninstallKey, false); } catch (Exception) { }
        if (deleteData)
        {
            try { Directory.Delete(AppSettings.Folder, true); } catch (Exception) { }
        }
        // The running exe can't delete itself: a hidden command does it a moment after we exit.
        Process.Start(new ProcessStartInfo("cmd.exe", $"/c ping -n 3 127.0.0.1 >nul & rmdir /s /q \"{InstallDir}\"")
        {
            CreateNoWindow = true,
            WindowStyle = ProcessWindowStyle.Hidden,
            UseShellExecute = false,
        });
    }

    public static void LaunchInstalled(string args = "") =>
        Process.Start(new ProcessStartInfo(InstalledExe, args) { UseShellExecute = true, WorkingDirectory = InstallDir });

    private static void CreateShortcut()
    {
        try
        {
            var shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType == null) return;
            dynamic shell = Activator.CreateInstance(shellType)!;
            dynamic link = shell.CreateShortcut(ShortcutPath);
            link.TargetPath = InstalledExe;
            link.WorkingDirectory = InstallDir;
            link.Description = "Passwords and 2FA codes, one shortcut away";
            link.IconLocation = InstalledExe + ",0";
            link.Save();
        }
        catch (Exception) { /* The app still works from the tray and at sign-in. */ }
    }

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch (Exception) { }
    }
}
