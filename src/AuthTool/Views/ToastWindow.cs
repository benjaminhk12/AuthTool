using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;

namespace AuthTool.Views;

/// <summary>A small "Copied" note near the bottom of the screen that fades out by itself.</summary>
internal sealed class ToastWindow : Window
{
    private static ToastWindow? _current;

    private ToastWindow(string message)
    {
        WindowStyle = WindowStyle.None;
        AllowsTransparency = true;
        Background = Brushes.Transparent;
        ShowInTaskbar = false;
        Topmost = true;
        ShowActivated = false;
        Focusable = false;
        SizeToContent = SizeToContent.WidthAndHeight;
        ResizeMode = ResizeMode.NoResize;
        IsHitTestVisible = false;

        Content = new Border
        {
            Background = new SolidColorBrush(Color.FromArgb(0xEE, 0x1F, 0x23, 0x2B)),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(16, 10, 16, 10),
            Margin = new Thickness(10),
            Child = new TextBlock
            {
                Text = message,
                Foreground = Brushes.White,
                FontFamily = new FontFamily("Segoe UI"),
                FontSize = 13,
            },
            Effect = new System.Windows.Media.Effects.DropShadowEffect { BlurRadius = 12, ShadowDepth = 2, Opacity = 0.3 },
        };
    }

    public static void ShowMessage(string message)
    {
        _current?.Close();
        var t = new ToastWindow(message);
        _current = t;
        t.Loaded += (_, _) =>
        {
            var wa = SystemParameters.WorkArea;
            t.Left = wa.Left + (wa.Width - t.ActualWidth) / 2;
            t.Top = wa.Bottom - t.ActualHeight - 40;
        };
        t.Show();

        var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1.8) };
        timer.Tick += (_, _) =>
        {
            timer.Stop();
            var fade = new DoubleAnimation(0, TimeSpan.FromMilliseconds(250));
            fade.Completed += (_, _) => { t.Close(); if (_current == t) _current = null; };
            t.BeginAnimation(OpacityProperty, fade);
        };
        timer.Start();
    }
}
