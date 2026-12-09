using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows.Media;
using AuthTool.Core.Otp;
using AuthTool.Core.Vault;
using AuthTool.Services;

namespace AuthTool.Views;

/// <summary>One row in the picker, with a live 2FA code and countdown ring.</summary>
public sealed class EntryRow : INotifyPropertyChanged
{
    // Ring: 16px ellipse, 2.4px stroke; dash lengths are in stroke-thickness units.
    private const double RingLength = Math.PI * (16 - 2.4) / 2.4;
    private string _code = "";
    private int _remaining;

    public EntryRow(VaultEntry entry, int depth = 0)
    {
        Entry = entry;
        Indent = new System.Windows.Thickness(depth * FolderRow.IndentStep, 0, 0, 0);
        int hue = 0;
        foreach (char c in entry.Title) hue = (hue * 31 + c) % 360;
        AvatarBackground = new SolidColorBrush(ThemeManager.IsDark ? Hsl(hue, 0.38, 0.24) : Hsl(hue, 0.80, 0.93));
        AvatarForeground = new SolidColorBrush(ThemeManager.IsDark ? Hsl(hue, 0.85, 0.80) : Hsl(hue, 0.60, 0.32));
    }

    public VaultEntry Entry { get; }

    /// <summary>Indentation under its folder heading.</summary>
    public System.Windows.Thickness Indent { get; }
    public string Title => Entry.Title;
    public string Subtitle => Entry.Subtitle;
    public bool HasPassword => Entry.HasPassword;
    public bool HasOtp => Entry.HasOtp;
    public bool HasUserName => Entry.UserName.Length > 0;
    public string Initial => Title.Length > 0 ? char.ToUpperInvariant(Title[0]).ToString() : "?";
    public Brush AvatarBackground { get; }
    public Brush AvatarForeground { get; }

    private string? _revealed;
    public bool Revealed => _revealed != null;
    public string PasswordDisplay => _revealed ?? "••••••";
    public string RevealGlyph => Revealed ? "\uED1A" : "\uE7B3";

    /// <summary>Shows or hides the password in the row. Returns false if it couldn't be read.</summary>
    public bool ToggleReveal()
    {
        if (_revealed != null) _revealed = null;
        else
        {
            _revealed = Entry.GetPassword();
            if (_revealed == null) return false;
        }
        OnChanged(nameof(Revealed)); OnChanged(nameof(PasswordDisplay)); OnChanged(nameof(RevealGlyph));
        return true;
    }

    public void Conceal() { if (_revealed != null) ToggleReveal(); }

    public string Code { get => _code; private set => Set(ref _code, value); }
    public int Remaining
    {
        get => _remaining;
        private set { if (Set(ref _remaining, value)) { OnChanged(nameof(RingDash)); OnChanged(nameof(ExpiringSoon)); } }
    }
    public bool ExpiringSoon => Remaining <= 5;
    public DoubleCollection RingDash
    {
        get
        {
            double frac = Entry.Otp is { } o ? (double)Remaining / o.Period : 0;
            return [RingLength * frac, RingLength * 2];
        }
    }

    public void Tick(DateTimeOffset now)
    {
        if (Entry.Otp is not { } otp) return;
        try
        {
            Code = Totp.Format(otp.Generate(now));
            Remaining = otp.SecondsRemaining(now);
        }
        catch (Exception) { Code = "error"; }
    }

    private static Color Hsl(double h, double s, double l)
    {
        double c = (1 - Math.Abs(2 * l - 1)) * s, x = c * (1 - Math.Abs(h / 60 % 2 - 1)), m = l - c / 2;
        var (r, g, b) = h switch
        {
            < 60 => (c, x, 0d), < 120 => (x, c, 0d), < 180 => (0d, c, x),
            < 240 => (0d, x, c), < 300 => (x, 0d, c), _ => (c, 0d, x),
        };
        return Color.FromRgb((byte)((r + m) * 255), (byte)((g + m) * 255), (byte)((b + m) * 255));
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    private bool Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return false;
        field = value;
        OnChanged(name!);
        return true;
    }

    private void OnChanged(string name) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

/// <summary>A source (database, 2FA codes) or KeePass folder heading. Click or Enter to open or close it.</summary>
public sealed class FolderRow(string key, string label, int count, bool expanded, int depth, string icon)
{
    public const double IndentStep = 18;

    public string Key { get; } = key;
    public string Label { get; } = label;
    public string CountText { get; } = count.ToString();
    public bool Expanded { get; } = expanded;
    public string Chevron => Expanded ? "" : "";
    public string Icon { get; } = icon;
    public System.Windows.Thickness Indent { get; } = new(depth * IndentStep, 0, 0, 0);
}
