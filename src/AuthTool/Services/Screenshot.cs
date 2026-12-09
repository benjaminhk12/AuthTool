using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace AuthTool.Services;

/// <summary>Renders a window to a PNG (with transparency), for the website's screenshots.</summary>
internal static class Screenshot
{
    public static void Save(Window window, string path)
    {
        window.UpdateLayout();
        var dpi = VisualTreeHelper.GetDpi(window);
        var size = new Size(window.ActualWidth, window.ActualHeight);
        var rtb = new RenderTargetBitmap((int)Math.Ceiling(size.Width * dpi.DpiScaleX), (int)Math.Ceiling(size.Height * dpi.DpiScaleY),
            dpi.PixelsPerInchX, dpi.PixelsPerInchY, PixelFormats.Pbgra32);

        // A normal window's background first, so it isn't see-through; the popup stays transparent around its shadow.
        if (window.Background is { } bg && !(bg is SolidColorBrush s && s.Color.A == 0))
        {
            var back = new DrawingVisual();
            using (var dc = back.RenderOpen()) dc.DrawRectangle(bg, null, new Rect(size));
            rtb.Render(back);
        }
        rtb.Render(window);
        var png = new PngBitmapEncoder();
        png.Frames.Add(BitmapFrame.Create(rtb));
        using var f = File.Create(path);
        png.Save(f);
    }
}
