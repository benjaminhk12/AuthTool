using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Threading;
using AuthTool.Core.Import;
using AuthTool.Core.Otp;
using AuthTool.Core.Vault;
using AuthTool.Services;
using Microsoft.Win32;

namespace AuthTool.Views;

public partial class ImportWindow : Window
{
    private readonly TwoFactorStore _store;
    private readonly ObservableCollection<ImportRow> _rows = [];
    private readonly DispatcherTimer _tick = new() { Interval = TimeSpan.FromSeconds(1) };

    /// <summary>Codes are saved to AuthTool's own 2FA store, never to a KeePass database.</summary>
    internal ImportWindow(TwoFactorStore store)
    {
        InitializeComponent();
        ThemeManager.ApplyTitleBar(this);
        _store = store;
        Grid.ItemsSource = _rows;
        _tick.Tick += (_, _) => { foreach (var r in _rows) r.Tick(); };
        _tick.Start();
        Closed += (_, _) => _tick.Stop();
        UpdateSaveButton();
    }

    // ----- Sources -----

    private async void OnScanScreenClick(object sender, RoutedEventArgs e)
    {
        WindowState = WindowState.Minimized;
        await Task.Delay(400);
        List<string> found;
        try { found = await Task.Run(QrScanner.FromScreen); }
        finally { WindowState = WindowState.Normal; Activate(); }
        AddQrResults(found, "on screen");
    }

    private void OnOpenFileClick(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Filter = "QR images and backups|*.png;*.jpg;*.jpeg;*.bmp;*.gif;*.txt;*.json|All files (*.*)|*.*",
            Multiselect = true,
        };
        if (dlg.ShowDialog(this) != true) return;
        foreach (var f in dlg.FileNames)
        {
            string ext = Path.GetExtension(f).ToLowerInvariant();
            try
            {
                if (ext is ".png" or ".jpg" or ".jpeg" or ".bmp" or ".gif")
                    AddQrResults(QrScanner.FromFile(f), "in " + Path.GetFileName(f));
                else
                    AddParsed(OtpImportParser.Parse(File.ReadAllText(f)));
            }
            catch (Exception ex) { ShowMessage($"{Path.GetFileName(f)}: {ex.Message}"); }
        }
    }

    private void OnPasteClick(object sender, RoutedEventArgs e)
    {
        try
        {
            if (Clipboard.ContainsImage() && Clipboard.GetImage() is { } img)
                AddQrResults(QrScanner.FromBitmapSource(img), "in the copied image");
            else if (Clipboard.ContainsText())
                AddParsed(OtpImportParser.Parse(Clipboard.GetText()));
            else
                ShowMessage("The clipboard has no image or text.");
        }
        catch (Exception ex) { ShowMessage(ex.Message); }
    }

    private void OnManualAddClick(object sender, RoutedEventArgs e)
    {
        string secret = ManualSecret.Text.Trim();
        if (secret.Length == 0) { ShowMessage("Paste the secret key first."); return; }
        if (secret.StartsWith("otpauth", StringComparison.OrdinalIgnoreCase))
        {
            AddParsed(OtpImportParser.Parse(secret));
        }
        else
        {
            if (!Base32.TryDecode(secret, out var bytes)) { ShowMessage("That secret isn't valid. It should be letters A–Z and digits 2–7."); return; }
            if (ManualIssuer.Text.Trim().Length == 0) { ShowMessage("Enter the service name."); return; }
            AddAccounts([new OtpSettings { Secret = bytes, Issuer = ManualIssuer.Text.Trim(), Account = ManualAccount.Text.Trim() }]);
        }
        ManualSecret.Clear(); ManualIssuer.Clear(); ManualAccount.Clear();
    }

    private void AddQrResults(List<string> texts, string where)
    {
        if (texts.Count == 0) { ShowMessage($"No QR codes found {where}."); return; }
        var result = new OtpImportParser.Result();
        foreach (var t in texts)
        {
            if (t.StartsWith("otpauth", StringComparison.OrdinalIgnoreCase)) OtpImportParser.AddLink(t, result);
            else result.Problems.Add("Found a QR code that isn't a 2FA code.");
        }
        AddParsed(result);
    }

    private void AddParsed(OtpImportParser.Result r)
    {
        AddAccounts(r.Accounts);
        var lines = r.Notes.Concat(r.Problems).ToList();
        ShowMessage(lines.Count > 0 ? string.Join("\n", lines) : $"Found {r.Accounts.Count} account(s).");
    }

    private void AddAccounts(IEnumerable<OtpSettings> accounts)
    {
        foreach (var a in accounts)
        {
            if (_rows.Any(r => r.Settings.Secret.AsSpan().SequenceEqual(a.Secret))) continue;
            var row = new ImportRow(a);
            if (_store.Contains(a.Secret)) { row.Include = false; row.MarkAlreadyAdded(); }
            row.PropertyChanged += (_, _) => UpdateSaveButton();
            _rows.Add(row);
        }
        UpdateSaveButton();
    }

    private void OnCloseClick(object sender, RoutedEventArgs e) => Close();

    // ----- Save -----

    private void UpdateSaveButton()
    {
        int n = _rows.Count(r => r.Include);
        SaveButton.IsEnabled = n > 0;
        SaveButton.Content = n == 0 ? "Save" : $"Save {n} code{(n == 1 ? "" : "s")}";
    }

    private void OnSaveClick(object sender, RoutedEventArgs e)
    {
        var chosen = _rows.Where(r => r.Include).ToList();
        if (chosen.Count == 0) return;
        try
        {
            int added = _store.Add(chosen.Select(r => r.ToSettings()));
            foreach (var r in chosen) _rows.Remove(r);
            int skipped = chosen.Count - added;
            ShowMessage($"Saved {added} code{(added == 1 ? "" : "s")} to AuthTool's 2FA codes." +
                (skipped > 0 ? $" {skipped} {(skipped == 1 ? "was" : "were")} already there." : ""));
            UpdateSaveButton();
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, "Couldn't save: " + ex.Message, "AuthTool", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void ShowMessage(string text)
    {
        Messages.Text = text;
        MessagesBox.Visibility = string.IsNullOrEmpty(text) ? Visibility.Collapsed : Visibility.Visible;
    }

    public sealed class ImportRow : INotifyPropertyChanged
    {
        private bool _include = true;
        private string _issuer, _account, _code = "", _note = "";

        public ImportRow(OtpSettings s)
        {
            Settings = s;
            _issuer = s.Issuer;
            _account = s.Account;
            Tick();
        }

        public OtpSettings Settings { get; }
        public bool Include { get => _include; set => Set(ref _include, value); }
        public string Issuer { get => _issuer; set => Set(ref _issuer, value); }
        public string Account { get => _account; set => Set(ref _account, value); }
        public string Code { get => _code; private set => Set(ref _code, value); }
        public string Note { get => _note; private set => Set(ref _note, value); }

        public void Tick()
        {
            try { Code = Totp.Format(Settings.Generate()); }
            catch (Exception) { Code = "invalid"; }
        }

        public void MarkAlreadyAdded() => Note = "Already in AuthTool";

        public OtpSettings ToSettings() => Settings with { Issuer = Issuer.Trim(), Account = Account.Trim() };

        public event PropertyChangedEventHandler? PropertyChanged;

        private bool Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
        {
            if (EqualityComparer<T>.Default.Equals(field, value)) return false;
            field = value;
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
            return true;
        }
    }
}
