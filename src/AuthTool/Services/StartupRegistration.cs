using Microsoft.Win32;

namespace AuthTool.Services;

/// <summary>Adds or removes the app from HKCU\...\Run so it starts at sign-in.</summary>
internal static class StartupRegistration
{
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string Name = "AuthTool";

    public static void Apply(bool enabled, string? exePath = null)
    {
        if (AppSettings.IsDemo) return;
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKey, writable: true) ?? Registry.CurrentUser.CreateSubKey(RunKey);
            if (enabled && (exePath ?? Environment.ProcessPath) is { } exe)
                key.SetValue(Name, $"\"{exe}\" --background");
            else
                key.DeleteValue(Name, throwOnMissingValue: false);
        }
        catch (Exception) { /* Not critical. */ }
    }
}
