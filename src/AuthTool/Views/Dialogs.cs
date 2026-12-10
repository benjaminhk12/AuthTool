using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using AuthTool.Services;

namespace AuthTool.Views;

/// <summary>Small themed dialogs: edit a 2FA code, and ask for a backup password.</summary>
internal static class Dialogs
{
    /// <summary>Edits a 2FA code's service, account and folder. Returns null if cancelled.</summary>
    public static (string Issuer, string Account, string Folder)? EditCode(Window? owner, string issuer, string account,
        string folder, IReadOnlyList<string> folders)
    {
        var w = NewWindow(owner, "Edit 2FA code");
        var panel = Body(w, "Edit 2FA code", "Change how this code is named and where it's filed. The secret stays the same.");
        var issuerBox = AddText(panel, "Service", issuer);
        var accountBox = AddText(panel, "Account (optional)", account);
        var folderBox = AddText(panel, "Folder (optional; use / for subfolders, e.g. Work / Clients)", folder);
        if (folders.Count > 0)
        {
            var chips = new WrapPanel { Margin = new Thickness(0, -4, 0, 10) };
            foreach (var f in folders.Prepend("(none)"))
            {
                var b = new Button { Content = f, Style = Style("SoftButton"), Padding = new Thickness(10, 4, 10, 4), Margin = new Thickness(0, 0, 6, 6) };
                b.Click += (_, _) => folderBox.Text = f == "(none)" ? "" : f;
                chips.Children.Add(b);
            }
            panel.Children.Add(chips);
        }
        var error = AddError(panel);
        bool ok = false;
        AddButtons(panel, w, "Save", () =>
        {
            if (issuerBox.Text.Trim().Length == 0 && accountBox.Text.Trim().Length == 0)
            { error.Text = "Enter a service or an account name."; return false; }
            ok = true;
            return true;
        });
        w.Loaded += (_, _) => { issuerBox.Focus(); issuerBox.SelectAll(); };
        w.ShowDialog();
        return ok ? (issuerBox.Text.Trim(), accountBox.Text.Trim(), folderBox.Text.Trim()) : null;
    }

    /// <summary>Asks for a password (twice when choosing a new one). Returns null if cancelled.</summary>
    public static string? Password(Window? owner, string title, string message, bool confirm, int minLength)
    {
        var w = NewWindow(owner, title);
        var panel = Body(w, title, message);
        var first = AddPassword(panel, "Password");
        var second = confirm ? AddPassword(panel, "Type it again") : null;
        var error = AddError(panel);
        string? result = null;
        AddButtons(panel, w, confirm ? "Save backup" : "Restore", () =>
        {
            if (first.Password.Length < minLength) { error.Text = $"Use at least {minLength} characters."; return false; }
            if (second != null && second.Password != first.Password) { error.Text = "The two passwords don't match."; return false; }
            result = first.Password;
            return true;
        });
        w.Loaded += (_, _) => first.Focus();
        w.ShowDialog();
        return result;
    }

    /// <summary>
    /// A message with the AuthTool icon and up to three buttons; returns the index of the button pressed,
    /// or -1 if the window was closed. The first button is the main (default) one.
    /// </summary>
    public static int Ask(Window? owner, string heading, string message, params string[] buttons)
    {
        var w = NewWindow(owner, "AuthTool");
        w.Width = 480;
        var panel = new StackPanel { Margin = new Thickness(28, 24, 28, 20) };
        var top = new DockPanel { LastChildFill = true };
        var icon = new System.Windows.Controls.Image
        {
            Source = new System.Windows.Media.Imaging.BitmapImage(new Uri("pack://application:,,,/Assets/app.ico")),
            Width = 40, Height = 40, Margin = new Thickness(0, 2, 16, 0), VerticalAlignment = VerticalAlignment.Top,
        };
        DockPanel.SetDock(icon, Dock.Left);
        top.Children.Add(icon);
        var text = new StackPanel();
        text.Children.Add(new TextBlock { Text = heading, Style = Style("H1"), FontSize = 19, TextWrapping = TextWrapping.Wrap });
        text.Children.Add(new TextBlock { Text = message, Style = Style("Muted"), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 6, 0, 0) });
        top.Children.Add(text);
        panel.Children.Add(top);

        int result = -1;
        var row = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 22, 0, 0) };
        for (int i = buttons.Length - 1; i >= 0; i--)
        {
            int index = i;
            var b = new Button
            {
                Content = buttons[i],
                Style = Style(i == 0 ? "PrimaryButton" : "GhostButton"),
                Margin = new Thickness(i == buttons.Length - 1 ? 0 : 0, 0, i == 0 ? 0 : 8, 0),
                IsDefault = i == 0,
            };
            b.Click += (_, _) => { result = index; w.Close(); };
            row.Children.Add(b);
        }
        panel.Children.Add(row);
        w.Content = panel;
        w.ShowDialog();
        return result;
    }

    /// <summary>
    /// Shows a 2FA code as a QR code to scan with another authenticator app. With <paramref name="confirm"/>,
    /// the QR code stays hidden until it returns true (the Windows Hello check); false closes the window.
    /// </summary>
    public static void QrCode(Window? owner, string name, string account, string link, Func<Window, Task<bool>>? confirm)
    {
        var w = NewWindow(owner, "2FA QR code");
        w.Width = 400;
        var panel = Body(w, name, account.Length > 0 ? account : "Scan this with your authenticator app to add the code there.");
        if (account.Length > 0)
            panel.Children.Add(new TextBlock { Text = "Scan this with your authenticator app to add the code there.", Style = Style("Muted"), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, -8, 0, 16) });

        // QR codes need a light background to scan, in dark mode too.
        var image = new System.Windows.Controls.Image { Source = QrBitmap(link), Width = 240, Height = 240 };
        System.Windows.Media.RenderOptions.SetBitmapScalingMode(image, System.Windows.Media.BitmapScalingMode.NearestNeighbor);
        var frame = new Border
        {
            Background = System.Windows.Media.Brushes.White, CornerRadius = new CornerRadius(12), Padding = new Thickness(12),
            HorizontalAlignment = HorizontalAlignment.Center, Child = image,
        };
        var waiting = new TextBlock { Text = "Waiting for Windows Hello…", Style = Style("Muted"), HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center };
        var holder = new Grid { Height = 264 };
        holder.Children.Add(frame);
        holder.Children.Add(waiting);
        panel.Children.Add(holder);
        panel.Children.Add(new TextBlock
        {
            Text = "Anyone who sees this QR code can make your codes. Close it when you're done.",
            Style = Style("Muted"), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 14, 0, 0),
        });
        var row = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 16, 0, 0) };
        var done = new Button { Content = "Done", Style = Style("PrimaryButton"), IsDefault = true };
        done.Click += (_, _) => w.Close();
        row.Children.Add(done);
        panel.Children.Add(row);

        frame.Visibility = confirm == null ? Visibility.Visible : Visibility.Hidden;
        waiting.Visibility = confirm == null ? Visibility.Collapsed : Visibility.Visible;
        if (confirm != null)
            w.ContentRendered += async (_, _) =>
            {
                if (!await confirm(w)) { w.Close(); return; }
                frame.Visibility = Visibility.Visible;
                waiting.Visibility = Visibility.Collapsed;
                w.Activate();
            };
        w.ShowDialog();
    }

    /// <summary>A QR code as a bitmap with one pixel per module (scaled up without smoothing).</summary>
    private static System.Windows.Media.Imaging.BitmapSource QrBitmap(string text)
    {
        var hints = new Dictionary<ZXing.EncodeHintType, object>
        {
            [ZXing.EncodeHintType.MARGIN] = 0,
            [ZXing.EncodeHintType.ERROR_CORRECTION] = ZXing.QrCode.Internal.ErrorCorrectionLevel.M,
            [ZXing.EncodeHintType.CHARACTER_SET] = "UTF-8",
        };
        var m = new ZXing.QrCode.QRCodeWriter().encode(text, ZXing.BarcodeFormat.QR_CODE, 0, 0, hints);
        byte[] pixels = new byte[m.Width * m.Height];
        for (int y = 0; y < m.Height; y++)
            for (int x = 0; x < m.Width; x++)
                pixels[y * m.Width + x] = m[x, y] ? (byte)0 : (byte)255;
        var bmp = System.Windows.Media.Imaging.BitmapSource.Create(m.Width, m.Height, 96, 96,
            System.Windows.Media.PixelFormats.Gray8, null, pixels, m.Width);
        bmp.Freeze();
        return bmp;
    }

    /// <summary>A small "working on it" window with the AuthTool icon, a heading, the current step and a moving bar.</summary>
    public sealed class ProgressWindow
    {
        private readonly Window _window;
        private readonly TextBlock _step;

        internal ProgressWindow(string heading)
        {
            _window = NewWindow(null, "AuthTool");
            _window.Width = 420;
            _window.WindowStartupLocation = WindowStartupLocation.CenterScreen;
            var panel = new StackPanel { Margin = new Thickness(28, 24, 28, 26) };
            var top = new DockPanel();
            var icon = new System.Windows.Controls.Image
            {
                Source = new System.Windows.Media.Imaging.BitmapImage(new Uri("pack://application:,,,/Assets/app.ico")),
                Width = 36, Height = 36, Margin = new Thickness(0, 0, 14, 0), VerticalAlignment = VerticalAlignment.Center,
            };
            DockPanel.SetDock(icon, Dock.Left);
            top.Children.Add(icon);
            var text = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            text.Children.Add(new TextBlock { Text = heading, Style = Style("H1"), FontSize = 18 });
            _step = new TextBlock { Style = Style("Muted"), Margin = new Thickness(0, 2, 0, 0) };
            text.Children.Add(_step);
            top.Children.Add(text);
            panel.Children.Add(top);
            panel.Children.Add(new ProgressBar
            {
                IsIndeterminate = true,
                Height = 4,
                Margin = new Thickness(0, 18, 0, 0),
                BorderThickness = new Thickness(0),
                Foreground = (System.Windows.Media.Brush)Application.Current.FindResource("Accent"),
                Background = (System.Windows.Media.Brush)Application.Current.FindResource("Soft"),
            });
            _window.Content = panel;
            _window.Show();
        }

        public void Step(string text) => _step.Text = text;
        public void Close() => _window.Close();
    }

    public static ProgressWindow Progress(string heading) => new(heading);

    private static Window NewWindow(Window? owner, string title)
    {
        var w = new Window
        {
            Title = title,
            Width = 460,
            SizeToContent = SizeToContent.Height,
            ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = owner != null ? WindowStartupLocation.CenterOwner : WindowStartupLocation.CenterScreen,
            Owner = owner,
            ShowInTaskbar = owner == null,
            Style = Style("AppWindow"),
            Icon = new System.Windows.Media.Imaging.BitmapImage(new Uri("pack://application:,,,/Assets/app.ico")),
        };
        ThemeManager.ApplyTitleBar(w);
        w.PreviewKeyDown += (_, e) => { if (e.Key == Key.Escape) { e.Handled = true; w.Close(); } };
        return w;
    }

    private static StackPanel Body(Window w, string heading, string message)
    {
        var panel = new StackPanel { Margin = new Thickness(28, 22, 28, 20) };
        panel.Children.Add(new TextBlock { Text = heading, Style = Style("H1"), FontSize = 20 });
        panel.Children.Add(new TextBlock { Text = message, Style = Style("Muted"), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 4, 0, 16) });
        w.Content = panel;
        return panel;
    }

    private static TextBox AddText(StackPanel panel, string label, string value)
    {
        panel.Children.Add(Label(label));
        var box = new TextBox { Text = value, Style = Style("Field"), Margin = new Thickness(0, 0, 0, 12) };
        panel.Children.Add(box);
        return box;
    }

    private static PasswordBox AddPassword(StackPanel panel, string label)
    {
        panel.Children.Add(Label(label));
        var box = new PasswordBox { Style = Style("PasswordField"), Margin = new Thickness(0, 0, 0, 12) };
        panel.Children.Add(box);
        return box;
    }

    private static TextBlock AddError(StackPanel panel)
    {
        var t = new TextBlock { Foreground = (System.Windows.Media.Brush)Application.Current.FindResource("Danger"), TextWrapping = TextWrapping.Wrap };
        panel.Children.Add(t);
        return t;
    }

    /// <summary>Cancel and a primary button; Enter presses the primary one, which closes the window if accept returns true.</summary>
    private static void AddButtons(StackPanel panel, Window w, string primary, Func<bool> accept)
    {
        var row = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 14, 0, 0) };
        var cancel = new Button { Content = "Cancel", Style = Style("GhostButton"), Margin = new Thickness(0, 0, 8, 0) };
        cancel.Click += (_, _) => w.Close();
        var ok = new Button { Content = primary, Style = Style("PrimaryButton"), IsDefault = true };
        ok.Click += (_, _) => { if (accept()) w.Close(); };
        row.Children.Add(cancel);
        row.Children.Add(ok);
        panel.Children.Add(row);
    }

    private static TextBlock Label(string text) =>
        new() { Text = text, Style = Style("Muted"), FontSize = 12, Margin = new Thickness(0, 0, 0, 4) };

    private static Style Style(string key) => (Style)Application.Current.FindResource(key);
}
