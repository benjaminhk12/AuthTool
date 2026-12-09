using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;

namespace AuthTool.Views;

/// <summary>Things that can be added. New kinds of source go here and show up in every Add menu.</summary>
internal enum AddKind { KeePassFile, KeePassRecent, TwoFactorCodes }

/// <summary>The one Add menu, shared by Settings, the picker and the tray icon.</summary>
internal static class AddMenu
{
    public sealed record Option(AddKind Kind, string Label, string Detail, string Glyph);

    public static readonly IReadOnlyList<Option> Options =
    [
        new(AddKind.KeePassFile, "KeePass database…", "Add a .kdbx file", ""),
        new(AddKind.KeePassRecent, "Recent KeePass databases", "The ones KeePass opened recently", ""),
        new(AddKind.TwoFactorCodes, "2FA codes…", "From Google or Microsoft Authenticator, a QR code or a secret", ""),
    ];

    /// <summary>Opens the Add menu next to a button.</summary>
    public static void ShowUnder(FrameworkElement anchor, Action<AddKind> pick, PlacementMode placement = PlacementMode.Bottom) =>
        Menu.Show(anchor, Options.Select(o => new Menu.Item(o.Label, o.Glyph, () => pick(o.Kind), o.Detail)), placement);
}

/// <summary>A themed pop-up menu.</summary>
internal static class Menu
{
    public sealed record Item(string Label, string Glyph, Action Run, string? Detail = null);

    public static void Show(FrameworkElement anchor, IEnumerable<Item> items, PlacementMode placement = PlacementMode.Bottom)
    {
        var menu = new ContextMenu
        {
            PlacementTarget = anchor,
            Placement = placement,
            Style = (Style)Application.Current.FindResource("MenuStyle"),
        };
        foreach (var i in items)
        {
            var item = new MenuItem
            {
                Header = i.Label,
                ToolTip = i.Detail,
                Icon = i.Glyph,
                Style = (Style)Application.Current.FindResource("MenuItemStyle"),
            };
            item.Click += (_, _) => i.Run();
            menu.Items.Add(item);
        }
        menu.IsOpen = true;
    }
}
