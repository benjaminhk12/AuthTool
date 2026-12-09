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
using KeePassLib;
using Microsoft.Win32;

namespace AuthTool.Views;

public partial class ImportWindow : Window
{
    private readonly VaultService _vault;
    private readonly ObservableCollection<ImportRow> _rows = [];
    private readonly DispatcherTimer _tick = new() { Interval = TimeSpan.FromSeconds(1) };

    internal ImportWindow(VaultService vault)
    {
        InitializeComponent();
        ThemeManager.ApplyTitleBar(this);
        _vault = vault;
        Grid.ItemsSource = _rows;
        DbPicker.ItemsSource = vault.Databases.Where(d => d.IsUnlocked).ToList();
        DbPicker.SelectedIndex = 0;
        _tick.Tick += (_, _) => { foreach (var r in _rows) r.Tick(); };
        _tick.Start();
        Closed += (_, _) => _tick.Stop();
        UpdateSaveButton();
    }

    private VaultDatabase? TargetDb => DbPicker.SelectedItem as VaultDatabase;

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
            row.PropertyChanged += (_, _) => UpdateSaveButton();
            _rows.Add(row);
            if (TargetDb != null) row.SetTargets(TargetDb);
        }
        UpdateSaveButton();
    }

    // ----- Target -----

    private void OnDbChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
    {
        GroupPicker.ItemsSource = null;
        if (TargetDb is not { } db) return;
        var groups = db.GetGroups().Select(g => new GroupItem(g.Uuid, g.Path)).ToList();
        GroupPicker.ItemsSource = groups;
        GroupPicker.SelectedItem = groups.FirstOrDefault(g => g.Path.EndsWith("2FA", StringComparison.OrdinalIgnoreCase)) ?? groups.FirstOrDefault();
        foreach (var r in _rows) r.SetTargets(db);
        UpdateSaveButton();
    }

    private void UpdateSaveButton()
    {
        int n = _rows.Count(r => r.Include);
        SaveButton.IsEnabled = n > 0 && TargetDb != null;
        SaveButton.Content = n == 0 ? "Save to KeePass" : $"Save {n} to {TargetDb?.Config.Name}";
        if (TargetDb == null) ShowMessage("Unlock a database first (open the picker with your shortcut), then reopen this window.");
    }

    private void OnSaveClick(object sender, RoutedEventArgs e)
    {
        if (TargetDb is not { } db || GroupPicker.SelectedItem is not GroupItem group) return;
        var items = _rows.Where(r => r.Include).Select(r => r.ToImportItem()).ToList();
        if (items.Count == 0) return;

        var overwrite = _rows.Where(r => r.Include && r.Target?.Existing is { HasOtp: true }).ToList();
        if (overwrite.Count > 0 && MessageBox.Show(this,
                $"{overwrite.Count} entr{(overwrite.Count == 1 ? "y already has" : "ies already have")} a 2FA code. Replace {(overwrite.Count == 1 ? "it" : "them")}? KeePass keeps the old version in the entry's history.",
                "Replace 2FA codes?", MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK) return;

        try
        {
            db.SaveOtpImport(items, group.Uuid);
            foreach (var r in _rows.Where(r => r.Include).ToList()) _rows.Remove(r);
            ShowMessage($"Saved {items.Count} to {db.Config.Name}. If KeePass has this file open, it will offer to synchronize when you next save there; choose Synchronize.");
            foreach (var r in _rows) r.SetTargets(db);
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

    private sealed record GroupItem(PwUuid Uuid, string Path);

    public sealed record SaveTarget(string Label, VaultEntry? Existing);

    public sealed class ImportRow : INotifyPropertyChanged
    {
        private bool _include = true;
        private string _issuer, _account, _code = "", _note = "";
        private SaveTarget? _target;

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
        public ObservableCollection<SaveTarget> Targets { get; } = [];
        public SaveTarget? Target { get => _target; set { if (Set(ref _target, value)) UpdateNote(); } }

        public void Tick()
        {
            try { Code = Totp.Format(Settings.Generate()); }
            catch (Exception) { Code = "invalid"; }
        }

        public void SetTargets(VaultDatabase db)
        {
            Targets.Clear();
            var newEntry = new SaveTarget("New entry", null);
            Targets.Add(newEntry);

            var entries = db.Entries.OrderBy(e => e.Title, StringComparer.CurrentCultureIgnoreCase).ToList();
            foreach (var e in entries)
                Targets.Add(new SaveTarget($"{e.Title}{(e.UserName.Length > 0 ? $" ({e.UserName})" : "")}{(e.GroupPath.Length > 0 ? $" · {e.GroupPath}" : "")}", e));

            var already = entries.FirstOrDefault(e => e.Otp != null && e.Otp.Secret.AsSpan().SequenceEqual(Settings.Secret));
            if (already != null)
            {
                Target = Targets.First(t => t.Existing == already);
                Include = false;
                Note = "Already in KeePass";
                return;
            }
            Target = Targets.Skip(1).Where(t => t.Existing is { } e && Matches(e)).OrderByDescending(t => Score(t.Existing!)).FirstOrDefault() ?? newEntry;
        }

        private bool Matches(VaultEntry e) => Score(e) > 0;

        private int Score(VaultEntry e)
        {
            string issuer = Issuer.Trim();
            if (issuer.Length < 2) return 0;
            int s = 0;
            if (e.Title.Equals(issuer, StringComparison.OrdinalIgnoreCase)) s += 10;
            else if (e.Title.Contains(issuer, StringComparison.OrdinalIgnoreCase) ||
                     (e.Title.Length >= 3 && issuer.Contains(e.Title, StringComparison.OrdinalIgnoreCase))) s += 6;
            else if (e.Url.Contains(issuer.Replace(" ", ""), StringComparison.OrdinalIgnoreCase)) s += 5;
            else return 0;
            if (Account.Length > 0 && e.UserName.Equals(Account, StringComparison.OrdinalIgnoreCase)) s += 5;
            return s;
        }

        private void UpdateNote()
        {
            if (Note == "Already in KeePass") return;
            Note = Target?.Existing is { HasOtp: true } ? "Replaces its 2FA code"
                 : Target?.Existing != null ? "Adds 2FA to this entry"
                 : "";
        }

        public OtpImportItem ToImportItem()
        {
            var s = Settings with { Issuer = Issuer.Trim(), Account = Account.Trim() };
            return new OtpImportItem(s, Target?.Existing?.Uuid);
        }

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
