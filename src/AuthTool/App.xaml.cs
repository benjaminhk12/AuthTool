using System.Windows;
using System.Windows.Threading;
using AuthTool.Core.Vault;
using AuthTool.Native;
using AuthTool.Services;
using AuthTool.Views;
using KeePassLib.Utility;
using Microsoft.Win32;
using WinForms = System.Windows.Forms;

namespace AuthTool;

public partial class App : Application
{
    private const string InstanceName = "AuthTool-8B1F2C4E-SingleInstance";
    private Mutex? _instanceMutex;
    private EventWaitHandle? _showSignal;

    private AppSettings _settings = new();
    private readonly VaultService _vault = new();
    private readonly ClipboardService _clipboard = new();
    private UnlockService _unlock = null!;
    private readonly DatabaseWatcher _watcher = new();
    private HotkeyManager? _hotkey;
    private PickerWindow? _picker;
    private TrayIcon? _tray;
    private readonly DispatcherTimer _idleTimer = new() { Interval = TimeSpan.FromSeconds(15) };
    private DateTime _lastActivity = DateTime.UtcNow;
    private bool _settingsOpen;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        _instanceMutex = new Mutex(true, @"Local\" + InstanceName, out bool first);
        _showSignal = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\" + InstanceName + "-Show");
        if (!first)
        {
            _showSignal.Set(); // Ask the running copy to open its picker.
            Shutdown();
            return;
        }
        ThreadPool.RegisterWaitForSingleObject(_showSignal, (_, _) => Dispatcher.BeginInvoke(ShowPicker), null, -1, false);

        DispatcherUnhandledException += (_, args) =>
        {
            MessageBox.Show("Something went wrong: " + args.Exception.Message, "AuthTool", MessageBoxButton.OK, MessageBoxImage.Warning);
            args.Handled = true;
        };
        MessageService.MessageShowing += msg => Dispatcher.BeginInvoke(() => ToastWindow.ShowMessage(msg));

        _settings = AppSettings.Load();
        ThemeManager.Initialize(_settings.Theme);
        _unlock = new UnlockService(_vault, new CredentialStore(), () => _settings);
        _hotkey = new HotkeyManager();
        _hotkey.Pressed += (_, _) => ShowPicker();
        _picker = new PickerWindow(_vault, _unlock, _clipboard, MarkActivity, () => OpenSettings(false), ToggleTheme,
            () => _settings, () => _settings.Save());
        _tray = new TrayIcon(
            showPicker: ShowPicker,
            openImport: OpenImport,
            openSettings: () => OpenSettings(false),
            lockAll: LockAll,
            exit: ExitApp);
        _vault.Changed += (_, _) => Dispatcher.BeginInvoke(() => _tray?.SetLocked(!_vault.AnyUnlocked));

        ApplySettings(reconfigureDatabases: true);
        Task.Run(_unlock.UnlockSaved); // Remembered passwords open silently at start-up.

        _idleTimer.Tick += (_, _) => CheckIdle();
        _idleTimer.Start();
        SystemEvents.SessionSwitch += OnSessionSwitch;
        SystemEvents.PowerModeChanged += OnPowerModeChanged;

        bool background = e.Args.Contains("--background", StringComparer.OrdinalIgnoreCase);
        if (_settings.Databases.Count == 0) OpenSettings(firstRun: true);
        else if (!background) _tray.ShowBalloon($"AuthTool is running. Press {_settings.Hotkey} to open it.");
    }

    private void ApplySettings(bool reconfigureDatabases)
    {
        _clipboard.ClearAfterSeconds = _settings.ClearClipboard ? _settings.ClipboardClearSeconds : 0;
        if (!_settings.RememberPasswords) _unlock.Store.Clear();
        if (reconfigureDatabases)
        {
            _vault.Configure(_settings.Databases);
            _watcher.Watch(_vault.Databases);
        }
        StartupRegistration.Apply(_settings.StartWithWindows);
        _tray?.SetHotkeyText(_settings.Hotkey);
        _tray?.SetLocked(!_vault.AnyUnlocked);

        if (_hotkey?.Register(_settings.Hotkey) is { } error)
            _tray?.ShowBalloon(error, warning: true);
    }

    private void ShowPicker()
    {
        if (_settingsOpen) return;
        _picker?.ShowNearCursor();
    }

    private void MarkActivity() => _lastActivity = DateTime.UtcNow;

    private void CheckIdle()
    {
        if (!_settings.LockWhenIdle || _settings.LockAfterIdleMinutes <= 0 || !_vault.AnyUnlocked) return;
        if (_picker?.IsVisible == true) { MarkActivity(); return; }
        if (DateTime.UtcNow - _lastActivity > TimeSpan.FromMinutes(_settings.LockAfterIdleMinutes))
            LockAll();
    }

    private void ToggleTheme()
    {
        _settings.Theme = ThemeManager.IsDark ? "Light" : "Dark";
        ThemeManager.Apply(_settings.Theme);
        _settings.Save();
    }

    private void LockAll()
    {
        _unlock.LockAll();
        _picker?.HidePicker();
    }

    private void OnSessionSwitch(object? sender, SessionSwitchEventArgs e)
    {
        if (_settings.LockOnWindowsLock && e.Reason is SessionSwitchReason.SessionLock or SessionSwitchReason.SessionLogoff)
            Dispatcher.BeginInvoke(LockAll);
    }

    private void OnPowerModeChanged(object? sender, PowerModeChangedEventArgs e)
    {
        if (_settings.LockOnWindowsLock && e.Mode == PowerModes.Suspend)
            Dispatcher.BeginInvoke(LockAll);
    }

    private void OpenSettings(bool firstRun)
    {
        if (_settingsOpen) return;
        _settingsOpen = true;
        _picker?.HidePicker();
        _hotkey?.Unregister(); // So the shortcut box can capture the current shortcut.
        try
        {
            var w = new SettingsWindow(_settings, firstRun, () => _unlock.Store.Clear(), TestAndRememberPassword,
                path => _unlock.Store.Has(path));
            if (w.ShowDialog() == true && w.Result is { } updated)
            {
                bool dbChanged = System.Text.Json.JsonSerializer.Serialize(updated.Databases)
                              != System.Text.Json.JsonSerializer.Serialize(_settings.Databases);
                _settings = updated;
                _settings.Save();
                bool wasHelloRequired = _unlock.HelloRequired;
                ApplySettings(reconfigureDatabases: dbChanged);
                ThemeManager.Apply(_settings.Theme);
                UnlockAfterSettings(silentAll: dbChanged && !wasHelloRequired);
                if (firstRun) _tray?.ShowBalloon($"Ready. Press {_settings.Hotkey} to open the picker.");
                return;
            }
        }
        finally { _settingsOpen = false; }
        _pendingPasswords.Clear();
        ApplySettings(reconfigureDatabases: false); // Re-register the shortcut.
    }

    // Passwords tested in Settings: used once to open the database when Settings is saved, then dropped.
    private readonly Dictionary<string, string> _pendingPasswords = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Checks a master password from Settings against the file; saves it if it works. Returns an error or null.</summary>
    private async Task<string?> TestAndRememberPassword(DatabaseConfig config, string password)
    {
        var probe = new VaultDatabase(config);
        bool ok = await Task.Run(() => probe.TryUnlock(password));
        string? error = ok ? null : probe.LastError;
        probe.Dispose();
        if (!ok) return error ?? "Couldn't open the database.";

        if (_settings.RememberPasswords && config.UsePassword) _unlock.Store.Save(config.Path, password);
        _pendingPasswords[config.Path] = password; // Opens it as soon as Settings is saved.

        // If this database is already configured and locked, open it now.
        var live = _vault.Databases.FirstOrDefault(d => string.Equals(d.Config.Path, config.Path, StringComparison.OrdinalIgnoreCase));
        if (live is { IsUnlocked: false }) _ = Task.Run(() => live.TryUnlock(password));
        return null;
    }

    private void UnlockAfterSettings(bool silentAll)
    {
        var pending = new Dictionary<string, string>(_pendingPasswords, StringComparer.OrdinalIgnoreCase);
        _pendingPasswords.Clear();
        var store = _unlock.Store;
        Task.Run(() =>
        {
            foreach (var d in _vault.Locked.ToList())
            {
                if (pending.TryGetValue(d.Config.Path, out var pw)) d.TryUnlock(pw);
                else if (silentAll && (!d.Config.UsePassword || store.Has(d.Config.Path))) d.TryUnlock(d.Config.UsePassword ? store.Load(d.Config.Path) : null);
            }
        });
    }

    private void OpenImport()
    {
        _picker?.HidePicker();
        if (!_vault.AnyUnlocked)
        {
            MessageBox.Show("Unlock a database first: press your shortcut, enter the master password, then choose Add 2FA codes again.",
                "AuthTool", MessageBoxButton.OK, MessageBoxImage.Information);
            ShowPicker();
            return;
        }
        MarkActivity();
        new ImportWindow(_vault).ShowDialog();
        MarkActivity();
    }

    private void ExitApp()
    {
        _clipboard.ClearIfOurs();
        Shutdown();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        SystemEvents.SessionSwitch -= OnSessionSwitch;
        SystemEvents.PowerModeChanged -= OnPowerModeChanged;
        _watcher.Dispose();
        _hotkey?.Dispose();
        _tray?.Dispose();
        _vault.Dispose();
        _instanceMutex?.Dispose();
        base.OnExit(e);
    }
}

/// <summary>The notification-area icon and its menu.</summary>
internal sealed class TrayIcon : IDisposable
{
    private readonly WinForms.NotifyIcon _icon;
    private readonly WinForms.ToolStripMenuItem _open, _lock;

    public TrayIcon(Action showPicker, Action openImport, Action openSettings, Action lockAll, Action exit)
    {
        var menu = new WinForms.ContextMenuStrip();
        _open = new WinForms.ToolStripMenuItem("Open picker", null, (_, _) => showPicker()) { Font = new System.Drawing.Font(WinForms.Control.DefaultFont, System.Drawing.FontStyle.Bold) };
        _lock = new WinForms.ToolStripMenuItem("Lock all", null, (_, _) => lockAll());
        menu.Items.Add(_open);
        menu.Items.Add(new WinForms.ToolStripMenuItem("Add 2FA codes…", null, (_, _) => openImport()));
        menu.Items.Add(new WinForms.ToolStripSeparator());
        menu.Items.Add(_lock);
        menu.Items.Add(new WinForms.ToolStripMenuItem("Settings…", null, (_, _) => openSettings()));
        menu.Items.Add(new WinForms.ToolStripSeparator());
        menu.Items.Add(new WinForms.ToolStripMenuItem("Exit", null, (_, _) => exit()));

        var stream = Application.GetResourceStream(new Uri("pack://application:,,,/Assets/app.ico"))!.Stream;
        _icon = new WinForms.NotifyIcon
        {
            Icon = new System.Drawing.Icon(stream, WinForms.SystemInformation.SmallIconSize),
            Text = "AuthTool",
            ContextMenuStrip = menu,
            Visible = true,
        };
        _icon.MouseClick += (_, e) => { if (e.Button == WinForms.MouseButtons.Left) showPicker(); };
    }

    public void SetHotkeyText(string hotkey)
    {
        _open.Text = $"Open picker\t{hotkey}";
        _icon.Text = $"AuthTool ({hotkey})";
    }

    public void SetLocked(bool locked)
    {
        _lock.Enabled = !locked;
    }

    public void ShowBalloon(string text, bool warning = false) =>
        _icon.ShowBalloonTip(4000, "AuthTool", text, warning ? WinForms.ToolTipIcon.Warning : WinForms.ToolTipIcon.Info);

    public void Dispose()
    {
        _icon.Visible = false;
        _icon.Dispose();
    }
}
