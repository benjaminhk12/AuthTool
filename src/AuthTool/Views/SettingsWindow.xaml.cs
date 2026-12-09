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
    private readonly string _originalTheme;
    private bool _loaded;

    /// <summary>The edited settings, set when the user saves.</summary>
    public AppSettings? Result { get; private set; }

    internal SettingsWindow(AppSettings current, bool firstRun, Action forgetPasswords)
    {
        InitializeComponent();
        ThemeManager.ApplyTitleBar(this);
        _settings = current.Clone();
        _forgetPasswords = forgetPasswords;
        _originalTheme = current.Theme;
        foreach (var d in _settings.Databases) _rows.Add(new DbRow(d));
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
            foreach (var d in KeePassConfigReader.FindDatabases()) _rows.Add(new DbRow(d));
            FirstRunNote.Text = _rows.Count > 0
                ? $"Found {_rows.Count} database(s) from KeePass. Remove any you don't want, then Save."
                : "Add the .kdbx files you want in the picker, then Save.";
        }
        UpdateSwitchPanels();
        Closed += (_, _) => { if (Result == null) ThemeManager.Apply(_originalTheme); };
        _loaded = true;
    }

    private void OnAddClick(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog { Filter = "KeePass database (*.kdbx)|*.kdbx|All files (*.*)|*.*", Multiselect = true };
        if (dlg.ShowDialog(this) != true) return;
        foreach (var f in dlg.FileNames) AddIfNew(new DatabaseConfig { Path = f });
    }

    private void OnFindClick(object sender, RoutedEventArgs e)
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
        _rows.Add(new DbRow(c));
        return true;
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
        _settings.Theme = SelectedTheme;
        Result = _settings;
        DialogResult = true;
    }

    private sealed class DbRow(DatabaseConfig config) : INotifyPropertyChanged
    {
        private bool _editing;
        public DatabaseConfig Config { get; } = config;
        public string Name => Config.Name;
        public string Path => Config.Path;

        public bool Editing { get => _editing; set { _editing = value; Changed(); } }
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
