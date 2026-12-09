using Microsoft.Win32;

namespace AuthTool.Services;

/// <summary>Adds or removes the app from HKCU\...\Run so it starts at sign-in.</summary>
internal static class StartupRegistration
{
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string Name = "AuthTool";

    /// <summary>
    /// Once AuthTool is installed, sign-in always starts the installed copy, whichever copy calls this
    /// (a portable or test exe must not take over start-up).
    /// </summary>
    public static void Apply(bool enabled, string? exePath = null)
    {
        if (AppSettings.IsDemo) return;
        exePath ??= Installer.IsInstalled ? Installer.InstalledExe : Environment.ProcessPath;
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKey, writable: true) ?? Registry.CurrentUser.CreateSubKey(RunKey);
            if (enabled && exePath is { } exe)
                key.SetValue(Name, $"\"{exe}\" --background");
            else
                key.DeleteValue(Name, throwOnMissingValue: false);
        }
        catch (Exception) { /* Not critical. */ }
    }
}
