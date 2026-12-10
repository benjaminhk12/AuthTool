using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using AuthTool.Core.Vault;
using AuthTool.Native;
using AuthTool.Services;
using Microsoft.Win32;

namespace AuthTool.Views;

public partial class SettingsWindow : Window
{
    private readonly AppSettings _settings;
    private readonly ObservableCollection<DbRow> _rows = [];
    private readonly Action _forgetPasswords;
    private readonly Func<DatabaseConfig, string, Task<string?>> _testPassword;
    private readonly Func<string, bool> _hasSavedPassword;
    private readonly Action<Window> _addTwoFactorCodes;
    private readonly VaultService _vault;
    private readonly Action<bool> _capturingHotkey;
    private readonly Func<Task> _checkForUpdates;

    private readonly string _originalTheme;
    private bool _loaded;

    /// <summary>The edited settings, set when the user saves.</summary>
    public AppSettings? Result { get; private set; }

    internal SettingsWindow(AppSettings current, bool firstRun, Action forgetPasswords,
        Func<DatabaseConfig, string, Task<string?>> testPassword, Func<string, bool> hasSavedPassword,
        Action<Window> addTwoFactorCodes, VaultService vault, Action<bool> capturingHotkey, Func<Task> checkForUpdates,
        AddKind? startWith = null)
    {
        InitializeComponent();
        ThemeManager.ApplyTitleBar(this);
        _settings = current.Clone();
        _forgetPasswords = forgetPasswords;
        _testPassword = testPassword;
        _hasSavedPassword = hasSavedPassword;
        _addTwoFactorCodes = addTwoFactorCodes;
        _vault = vault;
        _capturingHotkey = capturingHotkey;
        _checkForUpdates = checkForUpdates;
        CheckForUpdates.IsChecked = _settings.CheckForUpdates;
        VersionText.Text = $"Version {Installer.CurrentVersionText}" + (Installer.IsRunningInstalled || AppSettings.IsDemo ? "" : Installer.IsReleaseBuild ? " (not installed)" : " (development build)");
        _originalTheme = current.Theme;
        foreach (var d in _settings.Databases) _rows.Add(NewRow(d));
        DbList.ItemsSource = _rows;

        HotkeyBox.Text = _settings.Hotkey;
        RememberPasswords.IsChecked = _settings.RememberPasswords;
        ClearClipboard.IsChecked = _settings.ClearClipboard;
        ClearSeconds.Text = _settings.ClipboardClearSeconds.ToString();
        LockWhenIdle.IsChecked = _settings.LockWhenIdle;
        LockMinutes.Text = _settings.LockAfterIdleMinutes.ToString();
        LockOnWindowsLock.IsChecked = _settings.LockOnWindowsLock;
        StartWithWindows.IsChecked = _settings.StartWithWindows;
        (_settings.Theme switch { "Light" => ThemeLight, "Dark" => ThemeDark, _ => ThemeSystem }).IsChecked = true;

        if (firstRun && _rows.Count == 0)
        {
            foreach (var d in KeePassConfigReader.FindDatabases()) _rows.Add(NewRow(d));
            FirstRunNote.Text = _rows.Count > 0
                ? $"Found {_rows.Count} database(s) from KeePass. Remove any you don't want, then Save."
                : "Add the .kdbx files you want in the picker, then Save.";
        }
        UpdateSwitchPanels();
        Closed += (_, _) => { if (Result == null) ThemeManager.Apply(_originalTheme); };
        _loaded = true;
        if (startWith is { } kind) ContentRendered += (_, _) => Add(kind); // Opened from another Add menu.
        UpdateTwoFactorRow();
        _vault.Changed += OnVaultChanged;
        Closed += (_, _) => { _vault.Changed -= OnVaultChanged; _capturingHotkey(false); };
        // Not a dialog any more, so Esc (Cancel) is handled here.
        PreviewKeyDown += (_, e) => { if (e.Key == Key.Escape && !HotkeyBox.IsKeyboardFocused) { e.Handled = true; Close(); } };
    }

    private void OnVaultChanged(object? sender, EventArgs e) => Dispatcher.BeginInvoke(() =>
    {
        UpdateTwoFactorRow();
        foreach (var r in _rows) r.Summary = SummaryFor(r.Config.Path);
    });

    /// <summary>The 2FA codes row: shown once AuthTool holds any codes, with how many.</summary>
    private void UpdateTwoFactorRow()
    {
        var store = _vault.TwoFactor;
        TwoFactorRow.Visibility = store != null ? Visibility.Visible : Visibility.Collapsed;
        if (store == null) return;
        int n = store.Entries.Count;
        TwoFactorSummary.Text = !store.IsUnlocked ? "  ·  Locked" : n == 0 ? "  ·  None yet" : $"  ·  {n} code{(n == 1 ? "" : "s")}";
        TwoFactorPath.Text = store.FilePath;
        bool warn = store.NeedsBackup;
        TwoFactorBackupStatus.Text = !store.IsUnlocked ? "Locked"
            : n == 0 ? "No codes yet. Restore a backup or add codes."
            : warn && store.LastBackup == null ? "Not backed up yet"
            : warn ? $"Changed since the last backup ({store.LastBackup!.Value.LocalDateTime:d MMM yyyy})"
            : $"Backed up {store.LastBackup!.Value.LocalDateTime:d MMM yyyy}";
        TwoFactorBackupStatus.ToolTip = warn ? "Only this Windows account on this PC can read the codes. A backup can be restored anywhere." : null;
        var brush = (System.Windows.Media.Brush)FindResource(warn ? "Danger" : n > 0 ? "Success" : "TextMuted");
        TwoFactorBackupStatus.Foreground = TwoFactorBackupIcon.Foreground = brush;
        TwoFactorBackupIcon.Text = warn ? "\uE7BA" : n > 0 ? "\uE73E" : "\uE946";
    }

    /// <summary>"  ·  118 passwords, 4 2FA codes" for an open database, "  ·  Locked" otherwise.</summary>
    private string SummaryFor(string path)
    {
        var db = _vault.Databases.FirstOrDefault(d => string.Equals(d.Config.Path, path, StringComparison.OrdinalIgnoreCase));
        if (db == null) return "";
        if (!db.IsUnlocked) return "  ·  Locked";
        int pw = db.Entries.Count(e => e.HasPassword), codes = db.Entries.Count(e => e.HasOtp);
        var parts = new List<string>();
        if (pw > 0) parts.Add($"{pw} password{(pw == 1 ? "" : "s")}");
        if (codes > 0) parts.Add($"{codes} 2FA code{(codes == 1 ? "" : "s")}");
        return "  ·  " + (parts.Count > 0 ? string.Join(", ", parts) : "Empty");
    }

    private void OnAddCodesClick(object sender, RoutedEventArgs e) => _addTwoFactorCodes(this);

    private async void OnCheckNowClick(object sender, RoutedEventArgs e)
    {
        var b = (Button)sender;
        b.IsEnabled = false;
        try { await _checkForUpdates(); }
        finally { b.IsEnabled = true; }
    }

    /// <summary>Saves a password-protected backup of AuthTool's 2FA codes that any PC can restore.</summary>
    private void OnBackupClick(object sender, RoutedEventArgs e)
    {
        if (_vault.TwoFactor is not { IsUnlocked: true } store) { ErrorText.Text = "Unlock AuthTool first."; return; }
        if (store.Entries.Count == 0) { ErrorText.Text = "There are no 2FA codes to back up yet."; return; }
        string? password = Dialogs.Password(this, "Back up 2FA codes",
            "Choose a password for the backup. You'll need it to restore the codes, on this PC or another one. " +
            "Keep the file somewhere safe, like OneDrive or a USB stick.", confirm: true, TwoFactorBackup.MinPasswordLength);
        if (password == null) return;

        var dlg = new SaveFileDialog
        {
            FileName = $"AuthTool 2FA backup {DateTime.Now:yyyy-MM-dd}{TwoFactorBackup.FileExtension}",
            Filter = $"AuthTool 2FA backup (*{TwoFactorBackup.FileExtension})|*{TwoFactorBackup.FileExtension}",
        };
        if (dlg.ShowDialog(this) != true) return;
        try
        {
            File.WriteAllBytes(dlg.FileName, store.ExportBackup(password));
            store.MarkBackedUp();
            ErrorText.Text = "";
            MessageBox.Show(this, $"Backed up {store.Entries.Count} codes to {Path.GetFileName(dlg.FileName)}.", "AuthTool",
                MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex) { ErrorText.Text = "Couldn't save the backup: " + ex.Message; }
    }

    /// <summary>
    /// Saves every code as an otpauth:// link, one per line, for other authenticator apps (Bitwarden, KeePassXC,
    /// Aegis, 2FAS and others import these). Unlike a backup the file isn't encrypted, so it warns first.
    /// </summary>
    private async void OnExportLinksClick(object sender, RoutedEventArgs e)
    {
        if (_vault.TwoFactor is not { IsUnlocked: true } store) { ErrorText.Text = "Unlock AuthTool first."; return; }
        if (store.Entries.Count == 0) { ErrorText.Text = "There are no 2FA codes to export yet."; return; }
        if (Dialogs.Ask(this, "Export 2FA codes as plain links?",
                "This saves your 2FA secrets unencrypted, as otpauth:// links that other authenticator apps import. " +
                "Anyone who opens the file can make your codes.\n\nImport it into the other app, then delete it. " +
                "To keep a copy, use Back up instead: that one is protected with a password.", "Export", "Cancel") != 0) return;
        if ((_settings.LockWhenIdle || _settings.LockOnWindowsLock) && !await PickerWindow.HelloCheck(this)) return;

        var dlg = new SaveFileDialog
        {
            FileName = $"AuthTool 2FA links {DateTime.Now:yyyy-MM-dd}.txt",
            Filter = "Text file (*.txt)|*.txt",
        };
        if (dlg.ShowDialog(this) != true) return;
        try
        {
            var links = store.ExportLinks();
            File.WriteAllLines(dlg.FileName, links, new System.Text.UTF8Encoding(false));
            ErrorText.Text = "";
            Dialogs.Ask(this, $"Exported {links.Count} codes",
                $"Saved to {Path.GetFileName(dlg.FileName)}. Import it into the other app, then delete the file.", "OK");
        }
        catch (Exception ex) { ErrorText.Text = "Couldn't save the file: " + ex.Message; }
    }

    /// <summary>Restores codes from a backup file, skipping ones already here.</summary>
    private void OnRestoreClick(object sender, RoutedEventArgs e)
    {
        if (_vault.TwoFactor is not { IsUnlocked: true } store) { ErrorText.Text = "Unlock AuthTool first."; return; }
        var dlg = new OpenFileDialog { Filter = $"AuthTool 2FA backup (*{TwoFactorBackup.FileExtension})|*{TwoFactorBackup.FileExtension}|All files (*.*)|*.*" };
        if (dlg.ShowDialog(this) != true) return;
        byte[] file;
        try { file = File.ReadAllBytes(dlg.FileName); }
        catch (Exception ex) { ErrorText.Text = ex.Message; return; }
        if (!TwoFactorBackup.IsBackup(file)) { ErrorText.Text = "That file isn't an AuthTool 2FA backup."; return; }

        string message = "Enter the password the backup was saved with.";
        while (Dialogs.Password(this, "Restore 2FA codes", message, confirm: false, 1) is { } password)
        {
            try
            {
                var (added, skipped) = store.ImportBackup(file, password);
                ErrorText.Text = "";
                MessageBox.Show(this, $"Restored {added} code{(added == 1 ? "" : "s")}." + (skipped > 0 ? $" {skipped} {(skipped == 1 ? "was" : "were")} already here." : ""),
                    "AuthTool", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }
            catch (InvalidDataException ex) { message = ex.Message + " Try again."; }
        }
    }

    private void OnHotkeyFocus(object sender, KeyboardFocusChangedEventArgs e) =>
        _capturingHotkey(HotkeyBox.IsKeyboardFocused); // The shortcut only pauses while you're setting it.

    private void OnCancelClick(object sender, RoutedEventArgs e) => Close();

    private void OnAddMenuClick(object sender, RoutedEventArgs e) => AddMenu.ShowUnder((FrameworkElement)sender, Add);

    /// <summary>Runs an Add menu choice here (also used when Settings is already open).</summary>
    internal void Add(AddKind kind)
    {
        switch (kind)
        {
            case AddKind.KeePassFile: AddKeePassFile(); break;
            case AddKind.KeePassRecent: AddRecentKeePass(); break;
            case AddKind.TwoFactorCodes: _addTwoFactorCodes(this); break;
        }
    }

    private void AddKeePassFile()
    {
        var dlg = new OpenFileDialog { Filter = "KeePass database (*.kdbx)|*.kdbx|All files (*.*)|*.*", Multiselect = true };
        if (dlg.ShowDialog(this) != true) return;
        foreach (var f in dlg.FileNames) AddIfNew(new DatabaseConfig { Path = f });
    }

    private void AddRecentKeePass()
    {
        var found = KeePassConfigReader.FindDatabases();
        int added = found.Count(AddIfNew);
        ErrorText.Text = found.Count == 0 ? "No recent KeePass databases found."
            : added == 0 ? "All of KeePass's recent databases are already listed." : "";
    }

    private bool AddIfNew(DatabaseConfig c)
    {
        if (_rows.Any(r => string.Equals(Path.GetFullPath(r.Config.Path), Path.GetFullPath(c.Path), StringComparison.OrdinalIgnoreCase)))
            return false;
        _rows.Add(NewRow(c));
        return true;
    }

    private DbRow NewRow(DatabaseConfig c) => new(c) { Saved = c.UsePassword && _hasSavedPassword(c.Path), Summary = SummaryFor(c.Path) };

    private async void OnTestPasswordClick(object sender, RoutedEventArgs e)
    {
        if (RowOf(sender) is not { } r) return;
        var box = FindPasswordBox((DependencyObject)sender);
        if (box != null) await TestPassword(r, box);
    }

    private async void OnDbPasswordKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter || sender is not PasswordBox box || box.Tag is not DbRow r) return;
        e.Handled = true;
        await TestPassword(r, box);
    }

    private async Task TestPassword(DbRow r, PasswordBox box)
    {
        if (box.Password.Length == 0 && r.Config.UsePassword) { r.SetStatus("Type the master password first.", false); return; }
        string pw = box.Password;
        r.Testing = true;
        r.SetStatus("Checking…", null);
        string? error = await _testPassword(r.Config, pw);
        r.Testing = false;
        if (error == null)
        {
            box.Clear();
            r.Saved = true;
            r.SetStatus(null, true);
        }
        else
        {
            r.SetStatus(error, false);
            box.SelectAll();
            box.Focus();
        }
    }

    private void OnChangePasswordClick(object sender, RoutedEventArgs e)
    {
        if (RowOf(sender) is { } r) { r.Saved = false; r.SetStatus(null, null); }
    }

    private static PasswordBox? FindPasswordBox(DependencyObject from)
    {
        if (System.Windows.Media.VisualTreeHelper.GetParent(from) is not Panel panel) return null;
        return panel.Children.OfType<PasswordBox>().FirstOrDefault();
    }

    private static DbRow? RowOf(object sender) => (sender as FrameworkElement)?.DataContext as DbRow;

    private void OnEditDbClick(object sender, RoutedEventArgs e)
    {
        if (RowOf(sender) is { } r) r.Editing = !r.Editing;
    }

    private void OnRemoveDbClick(object sender, RoutedEventArgs e)
    {
        if (RowOf(sender) is { } r) _rows.Remove(r);
    }

    private void OnKeyFileClick(object sender, RoutedEventArgs e)
    {
        if (RowOf(sender) is not { } r) return;
        var dlg = new OpenFileDialog { Filter = "Key files (*.keyx;*.key)|*.keyx;*.key|All files (*.*)|*.*" };
        if (dlg.ShowDialog(this) == true) r.KeyFilePath = dlg.FileName;
    }

    private void OnClearKeyFileClick(object sender, RoutedEventArgs e)
    {
        if (RowOf(sender) is { } r) r.KeyFilePath = null;
    }

    private void OnForgetClick(object sender, RoutedEventArgs e)
    {
        if (MessageBox.Show(this, "Forget all saved master passwords? You'll type each one again the next time AuthTool unlocks.",
                "Forget saved passwords", MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK) return;
        _forgetPasswords();
        ErrorText.Text = "";
    }

    private void OnSwitchClick(object sender, RoutedEventArgs e) => UpdateSwitchPanels();

    private void UpdateSwitchPanels()
    {
        ClearSecondsPanel.Visibility = ClearClipboard.IsChecked == true ? Visibility.Visible : Visibility.Hidden;
        LockMinutesPanel.Visibility = LockWhenIdle.IsChecked == true ? Visibility.Visible : Visibility.Hidden;
    }

    private void OnThemeChecked(object sender, RoutedEventArgs e)
    {
        if (!_loaded) return;
        ThemeManager.Apply(SelectedTheme); // Live preview; reverted on Cancel.
    }

    private string SelectedTheme => ThemeDark.IsChecked == true ? "Dark" : ThemeLight.IsChecked == true ? "Light" : "System";

    private void OnHotkeyKeyDown(object sender, KeyEventArgs e)
    {
        e.Handled = true;
        var key = e.Key == Key.System ? e.SystemKey : e.Key;
        if (key is Key.Tab && Keyboard.Modifiers == ModifierKeys.None) { e.Handled = false; return; }
        if (HotkeyManager.Describe(Keyboard.Modifiers, key) is { } g)
        {
            if (Keyboard.Modifiers == ModifierKeys.None && key is not (>= Key.F1 and <= Key.F24))
            {
                ErrorText.Text = "Use at least one of Ctrl, Alt, Shift or Win (or an F-key).";
                return;
            }
            ErrorText.Text = "";
            HotkeyBox.Text = g;
        }
    }

    private void OnSaveClick(object sender, RoutedEventArgs e)
    {
        int clear = _settings.ClipboardClearSeconds, lockMin = _settings.LockAfterIdleMinutes;
        if (ClearClipboard.IsChecked == true && (!int.TryParse(ClearSeconds.Text, out clear) || clear < 1 || clear > 3600))
        { ErrorText.Text = "Clipboard delay must be 1 to 3600 seconds."; return; }
        if (LockWhenIdle.IsChecked == true && (!int.TryParse(LockMinutes.Text, out lockMin) || lockMin < 1 || lockMin > 1440))
        { ErrorText.Text = "Lock delay must be 1 to 1440 minutes."; return; }
        if (!HotkeyManager.TryParse(HotkeyBox.Text, out _, out _, out var err))
        { ErrorText.Text = err ?? "Invalid shortcut."; return; }
        foreach (var r in _rows)
        {
            if (!r.Config.UsePassword && !r.Config.UseWindowsAccount && string.IsNullOrWhiteSpace(r.Config.KeyFilePath))
            { ErrorText.Text = $"{r.Name}: choose at least one way to unlock it."; r.Editing = true; return; }
        }

        _settings.Databases = _rows.Select(r => r.Config).ToList();
        _settings.Hotkey = HotkeyBox.Text;
        _settings.RememberPasswords = RememberPasswords.IsChecked == true;
        _settings.ClearClipboard = ClearClipboard.IsChecked == true;
        _settings.ClipboardClearSeconds = clear;
        _settings.LockWhenIdle = LockWhenIdle.IsChecked == true;
        _settings.LockAfterIdleMinutes = lockMin;
        _settings.LockOnWindowsLock = LockOnWindowsLock.IsChecked == true;
        _settings.StartWithWindows = StartWithWindows.IsChecked == true;
        _settings.CheckForUpdates = CheckForUpdates.IsChecked == true;
        _settings.Theme = SelectedTheme;
        Result = _settings;
        Close();
    }

    private sealed class DbRow(DatabaseConfig config) : INotifyPropertyChanged
    {
        private bool _editing;
        public DatabaseConfig Config { get; } = config;
        public string Name => Config.Name;
        public string Path => Config.Path;

        private string _summary = "";
        public string Summary { get => _summary; set { _summary = value; Changed(); } }

        public bool Editing { get => _editing; set { _editing = value; Changed(); } }

        private bool _saved, _testing;
        private string? _status;
        private bool? _statusOk;
        public bool Saved { get => _saved; set { _saved = value; Changed(); } }
        public bool Testing { get => _testing; set { _testing = value; Changed(); } }
        public bool NotTesting => !_testing;
        public string TestLabel => _testing ? "Checking…" : "Test and save";
        public Visibility PasswordEntryVisibility => Config.UsePassword && !_saved ? Visibility.Visible : Visibility.Collapsed;
        public Visibility ChangeLinkVisibility => Config.UsePassword && _saved ? Visibility.Visible : Visibility.Collapsed;

        public void SetStatus(string? text, bool? ok) { _status = text; _statusOk = ok; Changed(); }

        public string PasswordStatus => _status ?? (!Config.UsePassword
            ? "No master password needed."
            : _saved ? "Master password saved. Opens without asking." : "Enter the master password to open it without asking later.");
        public string PasswordStatusIcon => (_statusOk ?? (_saved || !Config.UsePassword ? true : (bool?)null)) switch
        {
            true => "\uE73E", false => "\uE783", _ => "\uE946",
        };
        public object PasswordStatusBrush => Application.Current.FindResource(
            (_statusOk ?? (_saved || !Config.UsePassword ? true : (bool?)null)) switch { true => "Success", false => "Danger", _ => "TextMuted" });
        public Visibility EditorVisibility => _editing ? Visibility.Visible : Visibility.Collapsed;
        public string EditLabel => _editing ? "Done" : "Edit";

        public string DisplayName
        {
            get => Config.DisplayName ?? "";
            set { Config.DisplayName = string.IsNullOrWhiteSpace(value) ? null : value.Trim(); Changed(); }
        }
        public bool UsePassword { get => Config.UsePassword; set { Config.UsePassword = value; Changed(); } }
        public bool UseWindowsAccount { get => Config.UseWindowsAccount; set { Config.UseWindowsAccount = value; Changed(); } }
        public string? KeyFilePath { get => Config.KeyFilePath; set { Config.KeyFilePath = value; Changed(); } }
        public string KeyFileName => string.IsNullOrWhiteSpace(Config.KeyFilePath) ? "None" : System.IO.Path.GetFileName(Config.KeyFilePath);

        public string KeyDescription
        {
            get
            {
                var parts = new List<string>();
                if (Config.UsePassword) parts.Add("Password");
                if (!string.IsNullOrWhiteSpace(Config.KeyFilePath)) parts.Add("key file");
                if (Config.UseWindowsAccount) parts.Add("Windows account");
                return parts.Count == 0 ? "Not set" : string.Join(" + ", parts);
            }
        }

        public event PropertyChangedEventHandler? PropertyChanged;
        private void Changed() => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(null));
    }
}
