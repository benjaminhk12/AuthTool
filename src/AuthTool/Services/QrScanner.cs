using System.Drawing;
using System.Drawing.Imaging;
using System.Windows.Media.Imaging;
using ZXing;
using ZXing.Common;

namespace AuthTool.Services;

/// <summary>Finds QR codes in images, the clipboard, or on screen.</summary>
internal static class QrScanner
{
    public static List<string> FromFile(string path)
    {
        using var bmp = new Bitmap(path);
        return FromBitmap(bmp);
    }

    public static List<string> FromBitmapSource(BitmapSource source)
    {
        var converted = new FormatConvertedBitmap(source, System.Windows.Media.PixelFormats.Bgra32, null, 0);
        int w = converted.PixelWidth, h = converted.PixelHeight, stride = w * 4;
        var pixels = new byte[stride * h];
        converted.CopyPixels(pixels, stride, 0);
        return Decode(pixels, w, h);
    }

    /// <summary>Captures every monitor and decodes all QR codes visible.</summary>
    public static List<string> FromScreen()
    {
        var area = System.Windows.Forms.SystemInformation.VirtualScreen;
        using var bmp = new Bitmap(area.Width, area.Height, PixelFormat.Format32bppArgb);
        using (var g = Graphics.FromImage(bmp))
            g.CopyFromScreen(area.Left, area.Top, 0, 0, area.Size);
        return FromBitmap(bmp);
    }

    private static List<string> FromBitmap(Bitmap bmp)
    {
        using var copy = bmp.PixelFormat == PixelFormat.Format32bppArgb ? null : new Bitmap(bmp.Width, bmp.Height, PixelFormat.Format32bppArgb);
        var src = bmp;
        if (copy != null)
        {
            using (var g = Graphics.FromImage(copy)) g.DrawImage(bmp, 0, 0, bmp.Width, bmp.Height);
            src = copy;
        }

        var rect = new Rectangle(0, 0, src.Width, src.Height);
        var data = src.LockBits(rect, ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
        try
        {
            var pixels = new byte[data.Stride * data.Height];
            System.Runtime.InteropServices.Marshal.Copy(data.Scan0, pixels, 0, pixels.Length);
            // Format32bppArgb is BGRA in memory. Normalise the stride to width*4.
            if (data.Stride != src.Width * 4)
            {
                var tight = new byte[src.Width * 4 * src.Height];
                for (int y = 0; y < src.Height; y++)
                    Buffer.BlockCopy(pixels, y * data.Stride, tight, y * src.Width * 4, src.Width * 4);
                pixels = tight;
            }
            return Decode(pixels, src.Width, src.Height);
        }
        finally { src.UnlockBits(data); }
    }

    private static List<string> Decode(byte[] bgra, int width, int height)
    {
        var reader = new BarcodeReaderGeneric
        {
            AutoRotate = true,
            Options = new DecodingOptions
            {
                TryHarder = true,
                TryInverted = true,
                PossibleFormats = [BarcodeFormat.QR_CODE],
            },
        };
        var source = new RGBLuminanceSource(bgra, width, height, RGBLuminanceSource.BitmapFormat.BGRA32);
        var results = reader.DecodeMultiple(source);
        if (results == null || results.Length == 0)
        {
            var single = reader.Decode(source);
            return single == null ? [] : [single.Text];
        }
        return results.Select(r => r.Text).Distinct().ToList();
    }
}
