using System.Windows.Input;
using System.Windows.Interop;

namespace AuthTool.Native;

/// <summary>Registers one system-wide hotkey (e.g. Ctrl+Alt+K) using a message-only window.</summary>
internal sealed class HotkeyManager : IDisposable
{
    private const int Id = 0xA17;
    private readonly HwndSource _source;
    private bool _registered;

    public event EventHandler? Pressed;

    public HotkeyManager()
    {
        var p = new HwndSourceParameters("AuthToolHotkeyWindow") { ParentWindow = new IntPtr(-3) }; // HWND_MESSAGE
        _source = new HwndSource(p);
        _source.AddHook(WndProc);
    }

    /// <summary>Registers the hotkey; returns an error message, or null on success.</summary>
    public string? Register(string gesture)
    {
        Unregister();
        if (!TryParse(gesture, out uint mods, out uint vk, out string? error)) return error;
        if (!Win32.RegisterHotKey(_source.Handle, Id, mods | Win32.MOD_NOREPEAT, vk))
            return $"{gesture} is already used by another app. Pick a different shortcut in Settings.";
        _registered = true;
        return null;
    }

    public void Unregister()
    {
        if (_registered) Win32.UnregisterHotKey(_source.Handle, Id);
        _registered = false;
    }

    public static bool TryParse(string gesture, out uint mods, out uint vk, out string? error)
    {
        mods = 0; vk = 0; error = null;
        var parts = gesture.Split('+', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (parts.Length == 0) { error = "No shortcut set."; return false; }
        foreach (var part in parts[..^1])
        {
            switch (part.ToLowerInvariant())
            {
                case "ctrl": case "control": mods |= Win32.MOD_CONTROL; break;
                case "alt": mods |= Win32.MOD_ALT; break;
                case "shift": mods |= Win32.MOD_SHIFT; break;
                case "win": case "windows": mods |= Win32.MOD_WIN; break;
                default: error = $"Unknown modifier '{part}'."; return false;
            }
        }
        try
        {
            var key = (Key)new KeyConverter().ConvertFromInvariantString(parts[^1])!;
            vk = (uint)KeyInterop.VirtualKeyFromKey(key);
        }
        catch (Exception) { error = $"Unknown key '{parts[^1]}'."; return false; }
        if (vk == 0) { error = $"Unknown key '{parts[^1]}'."; return false; }
        return true;
    }

    /// <summary>Builds "Ctrl+Alt+K" from a key press; null for modifier-only presses.</summary>
    public static string? Describe(ModifierKeys mods, Key key)
    {
        if (key is Key.LeftCtrl or Key.RightCtrl or Key.LeftAlt or Key.RightAlt or Key.LeftShift
            or Key.RightShift or Key.LWin or Key.RWin or Key.System or Key.None) return null;
        var parts = new List<string>();
        if (mods.HasFlag(ModifierKeys.Control)) parts.Add("Ctrl");
        if (mods.HasFlag(ModifierKeys.Alt)) parts.Add("Alt");
        if (mods.HasFlag(ModifierKeys.Shift)) parts.Add("Shift");
        if (mods.HasFlag(ModifierKeys.Windows)) parts.Add("Win");
        parts.Add(new KeyConverter().ConvertToInvariantString(key) ?? key.ToString());
        return string.Join("+", parts);
    }

    private IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (msg == Win32.WM_HOTKEY && wParam.ToInt32() == Id)
        {
            handled = true;
            Pressed?.Invoke(this, EventArgs.Empty);
        }
        return IntPtr.Zero;
    }

    public void Dispose()
    {
        Unregister();
        _source.RemoveHook(WndProc);
        _source.Dispose();
    }
}
