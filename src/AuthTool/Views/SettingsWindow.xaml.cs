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
    private bool _loadingDetails;

    /// <summary>The edited settings, set when the user saves.</summary>
    public AppSettings? Result { get; private set; }

    internal SettingsWindow(AppSettings current, bool firstRun)
    {
        InitializeComponent();
        _settings = current.Clone();
        foreach (var d in _settings.Databases) _rows.Add(new DbRow(d));
        DbList.ItemsSource = _rows;

        HotkeyBox.Text = _settings.Hotkey;
        ClearSeconds.Text = _settings.ClipboardClearSeconds.ToString();
        LockMinutes.Text = _settings.LockAfterIdleMinutes.ToString();
        LockOnWindowsLock.IsChecked = _settings.LockOnWindowsLock;
        StartWithWindows.IsChecked = _settings.StartWithWindows;

        if (firstRun && _rows.Count == 0)
        {
            foreach (var d in KeePassConfigReader.FindDatabases()) _rows.Add(new DbRow(d));
            if (_rows.Count > 0)
                FirstRunNote.Text = $"Found {_rows.Count} database(s) from KeePass. Check them, remove any you don't want, then Save.";
        }
        if (_rows.Count > 0) DbList.SelectedIndex = 0;
        UpdateDetails();
    }

    private DbRow? Selected => DbList.SelectedItem as DbRow;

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
        var row = new DbRow(c);
        _rows.Add(row);
        DbList.SelectedItem = row;
        return true;
    }

    private void OnRemoveClick(object sender, RoutedEventArgs e)
    {
        if (Selected is { } r) _rows.Remove(r);
        if (_rows.Count > 0) DbList.SelectedIndex = 0;
    }

    private void OnDbSelectionChanged(object sender, SelectionChangedEventArgs e) => UpdateDetails();

    private void UpdateDetails()
    {
        _loadingDetails = true;
        var r = Selected;
        DbDetails.IsEnabled = RemoveButton.IsEnabled = r != null;
        DbName.Text = r?.Config.DisplayName ?? "";
        DbUsesPassword.IsChecked = r?.Config.UsePassword ?? true;
        DbUsesWindows.IsChecked = r?.Config.UseWindowsAccount ?? false;
        DbKeyFile.Text = r?.Config.KeyFilePath is { Length: > 0 } k ? Path.GetFileName(k) : "None";
        DbKeyFile.ToolTip = r?.Config.KeyFilePath;
        _loadingDetails = false;
    }

    private void OnDbDetailChanged(object sender, RoutedEventArgs e)
    {
        if (_loadingDetails || Selected is not { } r) return;
        r.Config.DisplayName = string.IsNullOrWhiteSpace(DbName.Text) ? null : DbName.Text.Trim();
        r.Config.UsePassword = DbUsesPassword.IsChecked == true;
        r.Config.UseWindowsAccount = DbUsesWindows.IsChecked == true;
        r.Refresh();
    }

    private void OnKeyFileClick(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } r) return;
        var dlg = new OpenFileDialog { Filter = "Key files (*.keyx;*.key)|*.keyx;*.key|All files (*.*)|*.*" };
        if (dlg.ShowDialog(this) != true) return;
        r.Config.KeyFilePath = dlg.FileName;
        r.Refresh();
        UpdateDetails();
    }

    private void OnClearKeyFileClick(object sender, RoutedEventArgs e)
    {
        if (Selected is not { } r) return;
        r.Config.KeyFilePath = null;
        r.Refresh();
        UpdateDetails();
    }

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
        if (!int.TryParse(ClearSeconds.Text, out int clear) || clear < 0 || clear > 3600)
        { ErrorText.Text = "Clipboard seconds must be 0 to 3600."; return; }
        if (!int.TryParse(LockMinutes.Text, out int lockMin) || lockMin < 0 || lockMin > 1440)
        { ErrorText.Text = "Lock minutes must be 0 to 1440."; return; }
        if (!HotkeyManager.TryParse(HotkeyBox.Text, out _, out _, out var err))
        { ErrorText.Text = err ?? "Invalid shortcut."; return; }
        foreach (var r in _rows)
        {
            if (!r.Config.UsePassword && !r.Config.UseWindowsAccount && string.IsNullOrWhiteSpace(r.Config.KeyFilePath))
            { ErrorText.Text = $"{r.Name}: choose at least one way to unlock it."; return; }
        }

        _settings.Databases = _rows.Select(r => r.Config).ToList();
        _settings.Hotkey = HotkeyBox.Text;
        _settings.ClipboardClearSeconds = clear;
        _settings.LockAfterIdleMinutes = lockMin;
        _settings.LockOnWindowsLock = LockOnWindowsLock.IsChecked == true;
        _settings.StartWithWindows = StartWithWindows.IsChecked == true;
        Result = _settings;
        DialogResult = true;
    }

    private sealed class DbRow(DatabaseConfig config) : INotifyPropertyChanged
    {
        public DatabaseConfig Config { get; } = config;
        public string Name => Config.Name;
        public string Path => Config.Path;
        public string KeyDescription
        {
            get
            {
                var parts = new List<string>();
                if (Config.UsePassword) parts.Add("password");
                if (!string.IsNullOrWhiteSpace(Config.KeyFilePath)) parts.Add("key file");
                if (Config.UseWindowsAccount) parts.Add("Windows account");
                return parts.Count == 0 ? "(nothing set)" : string.Join(" + ", parts);
            }
        }

        public event PropertyChangedEventHandler? PropertyChanged;
        public void Refresh() => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(null));
    }
}
