using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Threading;
using AuthTool.Native;

namespace AuthTool.Services;

/// <summary>
/// Copies secrets to the clipboard, keeps them out of Windows clipboard history and
/// cloud sync, and clears them after a delay if they are still there.
/// </summary>
internal sealed class ClipboardService
{
    private readonly DispatcherTimer _timer = new();
    private uint _ourSequence;
    private bool _holdingSecret;

    public ClipboardService()
    {
        _timer.Tick += (_, _) => { _timer.Stop(); ClearIfOurs(); };
    }

    public int ClearAfterSeconds { get; set; } = 20;

    public bool Copy(string text)
    {
        var data = new DataObject();
        data.SetText(text, TextDataFormat.UnicodeText);
        // https://learn.microsoft.com/windows/win32/dataxchg/clipboard-formats#cloud-clipboard-and-clipboard-history-formats
        data.SetData("ExcludeClipboardContentFromMonitorProcessing", new MemoryStream(new byte[4]));
        data.SetData("CanIncludeInClipboardHistory", new MemoryStream(BitConverter.GetBytes(0)));
        data.SetData("CanUploadToCloudClipboard", new MemoryStream(BitConverter.GetBytes(0)));

        if (!Retry(() => Clipboard.SetDataObject(data, copy: true))) return false;

        _ourSequence = Win32.GetClipboardSequenceNumber();
        _holdingSecret = true;
        _timer.Stop();
        if (ClearAfterSeconds > 0)
        {
            _timer.Interval = TimeSpan.FromSeconds(ClearAfterSeconds);
            _timer.Start();
        }
        return true;
    }

    /// <summary>Clears the clipboard only if it still holds what we put there.</summary>
    public void ClearIfOurs()
    {
        if (!_holdingSecret) return;
        _holdingSecret = false;
        if (Win32.GetClipboardSequenceNumber() == _ourSequence)
            Retry(Clipboard.Clear);
    }

    private static bool Retry(Action action)
    {
        for (int i = 0; i < 10; i++)
        {
            try { action(); return true; }
            catch (COMException) { Thread.Sleep(30); } // Another app has the clipboard open.
            catch (ExternalException) { Thread.Sleep(30); }
        }
        return false;
    }
}
