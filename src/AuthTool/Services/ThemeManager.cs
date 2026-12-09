using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using Microsoft.Win32;

namespace AuthTool.Services;

/// <summary>Switches between the light and dark resource dictionaries, following Windows when set to System.</summary>
internal static class ThemeManager
{
    public static bool IsDark { get; private set; }
    public static event Action? Changed;
    private static string _mode = "System";

    public static void Initialize(string mode)
    {
        SystemEvents.UserPreferenceChanged += (_, e) =>
        {
            if (e.Category == UserPreferenceCategory.General && _mode == "System")
                Application.Current.Dispatcher.BeginInvoke(() => Apply(_mode));
        };
        Apply(mode);
    }

    public static void Apply(string mode)
    {
        _mode = mode;
        bool dark = mode switch { "Dark" => true, "Light" => false, _ => WindowsUsesDarkApps() };
        var dicts = Application.Current.Resources.MergedDictionaries;
        var theme = new ResourceDictionary { Source = new Uri(dark ? "Views/Theme.Dark.xaml" : "Views/Theme.Light.xaml", UriKind.Relative) };
        if (dicts.Count > 0 && dicts[0].Source?.OriginalString.Contains("Theme.") == true) dicts[0] = theme;
        else dicts.Insert(0, theme);
        IsDark = dark;
        foreach (Window w in Application.Current.Windows) ApplyTitleBar(w);
        Changed?.Invoke();
    }

    private static bool WindowsUsesDarkApps()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
            return key?.GetValue("AppsUseLightTheme") is int v && v == 0;
        }
        catch (Exception) { return false; }
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);

    /// <summary>Gives standard windows a dark or light title bar to match.</summary>
    public static void ApplyTitleBar(Window w)
    {
        var hwnd = new WindowInteropHelper(w).Handle;
        if (hwnd == IntPtr.Zero) { w.SourceInitialized += (_, _) => ApplyTitleBar(w); return; }
        int on = IsDark ? 1 : 0;
        DwmSetWindowAttribute(hwnd, 20, ref on, sizeof(int)); // DWMWA_USE_IMMERSIVE_DARK_MODE
    }
}
