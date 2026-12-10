using System.Net.Http;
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
    // A demo (AUTHTOOL_DATA_DIR) runs beside the real AuthTool, so it gets its own instance name.
    private static readonly string InstanceName = "AuthTool-8B1F2C4E-SingleInstance" + (AppSettings.IsDemo ? "-Demo" : "");
    private Mutex? _instanceMutex;
    private EventWaitHandle? _showSignal, _exitSignal;
    private readonly DispatcherTimer _updateTimer = new();
    private Updater.Release? _availableUpdate;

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
    private SettingsWindow? _settingsWindow;
    private ImportWindow? _importWindow;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // Install, update and uninstall run before the single-instance check: they deal with the running copy.
        if (e.Args.Contains(Installer.UninstallArg, StringComparer.OrdinalIgnoreCase)) { RunUninstall(); Shutdown(); return; }
        if (e.Args.Contains(Installer.InstallArg, StringComparer.OrdinalIgnoreCase))
        {
            _ = RunInstallAsync(update: e.Args.Contains("--update", StringComparer.OrdinalIgnoreCase)); // Exits when done.
            return;
        }
        if (OfferInstall(e.Args)) return; // Installing (exits when done) or cancelled.

        _instanceMutex = new Mutex(true, @"Local\" + InstanceName, out bool first);
        _showSignal = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\" + InstanceName + "-Show");
        if (!first)
        {
            _showSignal.Set(); // Ask the running copy to open its picker.
            Shutdown();
            return;
        }
        ThreadPool.RegisterWaitForSingleObject(_showSignal, (_, _) => Dispatcher.BeginInvoke(ShowPicker), null, -1, false);
        // An installer or update asks this copy to quit so it can be replaced.
        _exitSignal = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\" + InstanceName + "-Exit");
        ThreadPool.RegisterWaitForSingleObject(_exitSignal, (_, _) => Dispatcher.BeginInvoke(ExitApp), null, -1, true);

        DispatcherUnhandledException += (_, args) =>
        {
            MessageBox.Show("Something went wrong: " + args.Exception.Message, "AuthTool", MessageBoxButton.OK, MessageBoxImage.Warning);
            args.Handled = true;
        };
        MessageService.MessageShowing += msg => Dispatcher.BeginInvoke(() => ToastWindow.ShowMessage(msg));

        _settings = AppSettings.Load();
        ThemeManager.Initialize(_settings.Theme);
        var hello = new HelloLock(System.IO.Path.Combine(AppSettings.Folder, "hello.dat"), new HelloKey());
        _vault.SetTwoFactor(new TwoFactorStore(System.IO.Path.Combine(AppSettings.Folder, "2fa.dat"), new HelloAwareProtector(new DpapiProtector(), hello)));
        _unlock = new UnlockService(_vault, new CredentialStore(hello), hello, () => _settings);
        _hotkey = new HotkeyManager();
        _hotkey.Pressed += (_, _) => ShowPicker();
        _picker = new PickerWindow(_vault, _unlock, _clipboard, MarkActivity, () => OpenSettings(false), ToggleTheme,
            () => _settings, () => _settings.Save(), Add, OnUpdateClicked);
        _tray = new TrayIcon(
            showPicker: ShowPicker,
            update: OnUpdateClicked,
            add: Add,
            openSettings: () => OpenSettings(false),
            lockAll: LockAll,
            exit: ExitApp);
        _vault.Changed += (_, _) => Dispatcher.BeginInvoke(() => _tray?.SetLocked(!_vault.AnyUnlocked));

        ApplySettings(reconfigureDatabases: true);
        Task.Run(() => _unlock.UnlockSaved()); // Remembered passwords open silently at start-up (not with Hello protection).

        _idleTimer.Tick += (_, _) => CheckIdle();
        _idleTimer.Start();
        SystemEvents.SessionSwitch += OnSessionSwitch;
        SystemEvents.PowerModeChanged += OnPowerModeChanged;

        bool background = e.Args.Contains("--background", StringComparer.OrdinalIgnoreCase);
        if (e.Args.Contains("--updated", StringComparer.OrdinalIgnoreCase))
            Dispatcher.BeginInvoke(() => Dialogs.Ask(null, $"AuthTool updated to {Installer.CurrentVersionText}",
                "You're on the latest version. Everything is where you left it.", "OK"));
        else if (e.Args.Contains(Installer.SetupArg, StringComparer.OrdinalIgnoreCase)) OpenSettings(firstRun: true);
        else if (_settings.Databases.Count == 0 && _vault.TwoFactor?.FilePath is { } p && !System.IO.File.Exists(p)) OpenSettings(firstRun: true);
        else if (!background) _tray.ShowBalloon($"AuthTool is running. Press {_settings.Hotkey} to open it.");

        // Look for updates a minute after start-up, then twice a day.
        _updateTimer.Interval = TimeSpan.FromMinutes(1);
        _updateTimer.Tick += async (_, _) => { _updateTimer.Interval = TimeSpan.FromHours(12); await CheckForUpdates(userAsked: false); };
        if (_settings.CheckForUpdates && Installer.IsReleaseBuild && !AppSettings.IsDemo) _updateTimer.Start();

        if (AppSettings.IsDemo && Environment.GetEnvironmentVariable("AUTHTOOL_SCREENSHOTS") is { Length: > 0 } shots)
            _ = TakeScreenshots(shots);
    }

    /// <summary>
    /// Demo only (AUTHTOOL_DATA_DIR and AUTHTOOL_SCREENSHOTS set): renders the windows to PNG files for the
    /// website, then exits. Windows draw themselves, so nothing behind them on screen is captured.
    /// </summary>
    private async Task TakeScreenshots(string folder)
    {
        System.IO.Directory.CreateDirectory(folder);
        for (int i = 0; i < 50 && !_vault.AllUnlocked; i++) await Task.Delay(200);
        string theme = ThemeManager.IsDark ? "dark" : "light";

        _picker!.ShowNearCursor();
        await Task.Delay(1500);
        Screenshot.Save(_picker, System.IO.Path.Combine(folder, $"picker-{theme}.png"));
        _picker.SearchForScreenshot("git");
        await Task.Delay(800);
        Screenshot.Save(_picker, System.IO.Path.Combine(folder, $"search-{theme}.png"));
        _picker.HidePicker();

        _picker.SetUpdateAvailable("1.0.0");
        OpenSettings(false);
        await Task.Delay(1500);
        if (_settingsWindow is { } s)
        {
            s.Height = 1420;
            await Task.Delay(800);
            Screenshot.Save(s, System.IO.Path.Combine(folder, $"settings-{theme}.png"));
            s.Close();
        }
        OpenImport(null);
        await Task.Delay(1500);
        if (_importWindow is { } w)
        {
            Screenshot.Save(w, System.IO.Path.Combine(folder, $"add-codes-{theme}.png"));
            w.Close();
        }
        ExitApp();
    }

    // ----- Install, update, uninstall -----

    /// <summary>
    /// Run from a downloaded AuthTool.exe: offer to install it for this Windows user (or replace the installed
    /// copy). Returns true when this copy is installing or was cancelled, so it won't start as the tray app.
    /// </summary>
    private bool OfferInstall(string[] args)
    {
        if (AppSettings.IsDemo || !Installer.IsReleaseBuild || Installer.IsRunningInstalled
            || args.Contains(Installer.PortableArg, StringComparer.OrdinalIgnoreCase)) return false;
        ThemeManager.Apply(AppSettings.Load().Theme);
        int answer = Installer.IsInstalled
            ? Dialogs.Ask(null, "AuthTool is already installed",
                $"Replace the installed copy with this one (version {Installer.CurrentVersionText})? Your settings and 2FA codes stay as they are.",
                "Replace", "Cancel")
            : Dialogs.Ask(null, "Install AuthTool?",
                "It installs for your Windows account only (no administrator rights), adds a Start-menu shortcut and " +
                "starts when you sign in. Uninstall it any time from Settings > Apps.",
                "Install", "Cancel");
        if (answer == 0) _ = RunInstallAsync(update: false);
        else Shutdown();
        return true;
    }

    /// <summary>
    /// Installs this exe (closing a running AuthTool first), showing progress, then starts the installed copy
    /// and exits. A fresh install opens Settings; an update says so once.
    /// </summary>
    private async Task RunInstallAsync(bool update)
    {
        ThemeManager.Apply(AppSettings.Load().Theme);
        var progress = Dialogs.Progress(update ? "Updating AuthTool" : "Installing AuthTool");
        try
        {
            progress.Step("Closing AuthTool if it's running…");
            AskRunningCopyToExit();
            progress.Step("Copying AuthTool and adding the Start-menu shortcut…");
            var settings = AppSettings.Load();
            await Task.Run(() => Installer.Install(settings.StartWithWindows));
            progress.Step("Finishing…");
            await Task.Run(WaitForRunningCopyToExit);
            progress.Step("Starting AuthTool…");
            Installer.LaunchInstalled(update ? "--updated" : Installer.IsFirstInstallLaunch ? Installer.SetupArg : "");
            await Task.Delay(1200); // Leave the window up until the new copy appears.
        }
        catch (Exception ex)
        {
            progress.Close();
            Dialogs.Ask(null, update ? "AuthTool couldn't be updated" : "AuthTool couldn't be installed", ex.Message, "OK");
        }
        finally
        {
            progress.Close();
            Shutdown();
        }
    }

    private static void RunUninstall()
    {
        ThemeManager.Apply(AppSettings.Load().Theme);
        if (Dialogs.Ask(null, "Uninstall AuthTool?", "Your KeePass databases aren't touched.", "Uninstall", "Cancel") != 0) return;
        int keep = Dialogs.Ask(null, "Keep your settings and 2FA codes?",
            "Keep them for a reinstall, or delete them. Deleted 2FA codes you haven't backed up are gone for good.",
            "Keep them", "Delete them");
        if (keep < 0) return;
        AskRunningCopyToExit();
        WaitForRunningCopyToExit();
        Installer.Uninstall(deleteData: keep == 1);
        Dialogs.Ask(null, "AuthTool has been uninstalled", "Thanks for using it.", "OK");
    }

    private static void AskRunningCopyToExit()
    {
        if (EventWaitHandle.TryOpenExisting(@"Local\" + InstanceName + "-Exit", out var exit)) using (exit) exit.Set();
    }

    private static void WaitForRunningCopyToExit()
    {
        for (int i = 0; i < 50 && Mutex.TryOpenExisting(@"Local\" + InstanceName, out var m); i++)
        {
            m.Dispose();
            Thread.Sleep(200);
        }
    }

    /// <summary>
    /// Looks for a newer release. Automatic checks never interrupt: they only put a small orange dot on the
    /// popup and the tray icon. "Check now" in Settings reports either way.
    /// </summary>
    private async Task CheckForUpdates(bool userAsked)
    {
        Updater.Release? release;
        try { release = await Updater.CheckAsync(); }
        catch (Exception ex)
        {
            // Automatic checks fail quietly and try again later; only "Check now" says so.
            if (userAsked) Dialogs.Ask(_settingsWindow, "Couldn't check for updates",
                ex is HttpRequestException ? ex.Message + " (Is this PC online?)" : ex.Message, "OK");
            return;
        }
        if (release == null)
        {
            if (userAsked) Dialogs.Ask(_settingsWindow, "You're up to date", $"AuthTool {Installer.CurrentVersionText} is the latest version.", "OK");
            return;
        }
        if (!userAsked && _settings.SkippedVersion == release.VersionText) return;
        ShowUpdateAvailable(release);
        if (userAsked) await OfferUpdate(release);
    }

    private void ShowUpdateAvailable(Updater.Release? release)
    {
        _availableUpdate = release;
        _picker?.SetUpdateAvailable(release?.VersionText);
        _tray?.SetUpdateAvailable(release?.VersionText);
    }

    private void OnUpdateClicked()
    {
        if (_availableUpdate is { } r) _ = OfferUpdate(r);
    }

    private async Task OfferUpdate(Updater.Release release)
    {
        string notes = release.Notes.Length > 600 ? release.Notes[..600] + "…" : release.Notes;
        int answer = Dialogs.Ask(null, $"Update to AuthTool {release.VersionText}?",
            $"You have {Installer.CurrentVersionText}." + (notes.Length > 0 ? "\n\nWhat's new:\n" + notes : ""),
            "Update", "Skip this version", "Not now");
        if (answer == 1)
        {
            _settings.SkippedVersion = release.VersionText;
            _settings.Save();
            ShowUpdateAvailable(null);
            return;
        }
        if (answer != 0) return;
        try
        {
            ToastWindow.ShowMessage($"Downloading AuthTool {release.VersionText}…");
            string exe = await Updater.DownloadAsync(release);
            Updater.Apply(exe); // The new copy waits for this one to exit, installs itself and starts.
            ExitApp();
        }
        catch (Exception ex)
        {
            Dialogs.Ask(null, "The update didn't install", ex.Message + $"\n\nYou can download it from {Updater.ReleasesPage}.", "OK");
        }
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

    private void ShowPicker() => _picker?.ShowNearCursor();

    /// <summary>Brings a window in front of others (Windows only allows it right after our own input).</summary>
    private static void BringToFront(Window w)
    {
        if (w.WindowState == WindowState.Minimized) w.WindowState = WindowState.Normal;
        w.Activate();
        Win32.SetForegroundWindow(new System.Windows.Interop.WindowInteropHelper(w).Handle);
    }

    /// <summary>While the shortcut box in Settings has focus the shortcut is released, so it can be typed there.</summary>
    private void CapturingHotkey(bool capturing)
    {
        if (capturing) _hotkey?.Unregister();
        else if (_hotkey?.Register(_settings.Hotkey) is { } error) _tray?.ShowBalloon(error, warning: true);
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

    /// <summary>The Add menu's choices, from the picker or the tray. KeePass databases are added in Settings.</summary>
    private void Add(AddKind kind)
    {
        if (kind == AddKind.TwoFactorCodes) OpenImport(null);
        else OpenSettings(false, kind);
    }

    /// <summary>Opens Settings in front (or brings the open one forward). It doesn't block the picker.</summary>
    private void OpenSettings(bool firstRun, AddKind? startWith = null)
    {
        _picker?.HidePicker();
        if (_settingsWindow is { } open)
        {
            BringToFront(open);
            if (startWith is { } kind) open.Add(kind);
            return;
        }

        var w = new SettingsWindow(_settings, firstRun, () => _unlock.Store.Clear(), TestAndRememberPassword,
            path => _unlock.Store.Has(path), OpenImport, _vault, CapturingHotkey, () => CheckForUpdates(userAsked: true), startWith);
        _settingsWindow = w;
        w.Closed += (_, _) =>
        {
            _settingsWindow = null;
            if (w.Result is { } updated)
            {
                bool dbChanged = System.Text.Json.JsonSerializer.Serialize(updated.Databases)
                              != System.Text.Json.JsonSerializer.Serialize(_settings.Databases);
                _settings = updated;
                _settings.Save();
                bool wasHelloRequired = _unlock.HelloRequired;
                ApplySettings(reconfigureDatabases: dbChanged);
                ThemeManager.Apply(_settings.Theme);
                if (_settings.CheckForUpdates && Installer.IsReleaseBuild && !AppSettings.IsDemo) _updateTimer.Start();
                else _updateTimer.Stop();
                UnlockAfterSettings(silentAll: dbChanged && !wasHelloRequired);
                _ = SyncHelloProtectionAsync();
                if (firstRun) _tray?.ShowBalloon($"Ready. Press {_settings.Hotkey} to open the picker.");
            }
            else
            {
                _pendingPasswords.Clear();
                ApplySettings(reconfigureDatabases: false); // Re-register the shortcut.
            }
        };
        w.ContentRendered += (_, _) => BringToFront(w);
        w.Show();
        BringToFront(w);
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
                else if (silentAll && (!d.Config.UsePassword || store.Has(d.Config.Path)))
                {
                    try { d.TryUnlock(d.Config.UsePassword ? store.Load(d.Config.Path) : null); }
                    catch (InvalidOperationException) { } // Locked with Windows Hello meanwhile.
                }
            }
        });
    }

    /// <summary>
    /// Locking on means the saved secrets need Windows Hello; off means they don't. Applied after Settings is
    /// saved (with a Windows Hello prompt when it's turned on).
    /// </summary>
    private async Task SyncHelloProtectionAsync()
    {
        if (_unlock.WantsHelloProtection && !_unlock.HelloProtected && !await WindowsHello.IsAvailableAsync()) return;
        string? error;
        try { error = await _unlock.SyncHelloProtectionAsync(); }
        catch (Exception ex) { error = ex.Message; }
        if (error != null) _tray?.ShowBalloon(error);
        else if (_unlock.HelloProtected) _tray?.ShowBalloon("Saved passwords and 2FA codes now need Windows Hello to open.");
    }

    /// <summary>
    /// The Windows Hello key is gone (Hello was reset): asks, then forgets the saved passwords and sets the
    /// unreadable 2FA file aside. True if it reset.
    /// </summary>
    internal async Task<bool> OfferHelloResetAsync(Window owner)
    {
        int choice = Dialogs.Ask(owner, "Your Windows Hello key is gone",
            "Windows Hello was probably reset, so AuthTool's saved master passwords and 2FA codes can't be read any more.\n\n" +
            "Reset forgets the saved master passwords (you type each one again) and sets the unreadable 2FA file aside. " +
            "Restore your 2FA codes from a backup afterwards.", "Reset", "Not now");
        if (choice != 0) return false;
        await _unlock.ResetLostHelloProtectionAsync();
        _vault.TwoFactor?.TryUnlock(); // A fresh, empty store.
        return true;
    }

    /// <summary>Opens the Add 2FA codes window (over Settings when opened from there). Codes go to AuthTool's own store.</summary>
    private void OpenImport(Window? owner)
    {
        _picker?.HidePicker();
        var store = _vault.TwoFactor!;
        if (!store.IsUnlocked && !_unlock.HelloRequired) store.TryUnlock(); // Normally already open.
        if (!store.IsUnlocked)
        {
            string text = store.LastError
                ?? "AuthTool is locked. Open the picker with your shortcut, unlock it, then add the 2FA codes.";
            if (owner != null) MessageBox.Show(owner, text, "AuthTool", MessageBoxButton.OK, MessageBoxImage.Information);
            else
            {
                MessageBox.Show(text, "AuthTool", MessageBoxButton.OK, MessageBoxImage.Information);
                ShowPicker();
            }
            return;
        }
        MarkActivity();
        if (_importWindow is { } open) { BringToFront(open); return; }
        var w = new ImportWindow(store) { Owner = owner };
        _importWindow = w;
        w.Closed += (_, _) => { _importWindow = null; MarkActivity(); };
        w.ContentRendered += (_, _) => BringToFront(w);
        w.Show(); // Not modal, so the picker keeps working while it's open.
        BringToFront(w);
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
        _updateTimer.Stop();
        _instanceMutex?.Dispose();
        base.OnExit(e);
    }
}

/// <summary>The notification-area icon and its menu.</summary>
internal sealed class TrayIcon : IDisposable
{
    private readonly WinForms.NotifyIcon _icon;
    private readonly WinForms.ToolStripMenuItem _open, _lock;

    private readonly WinForms.ToolStripMenuItem _update;
    private readonly WinForms.ToolStripSeparator _updateSeparator = new() { Visible = false };
    private readonly System.Drawing.Icon _plainIcon;
    private System.Drawing.Icon? _dotIcon;

    public TrayIcon(Action showPicker, Action update, Action<AddKind> add, Action openSettings, Action lockAll, Action exit)
    {
        var menu = new WinForms.ContextMenuStrip();
        _update = new WinForms.ToolStripMenuItem("Update available", null, (_, _) => update())
        {
            Visible = false,
            ForeColor = System.Drawing.Color.FromArgb(0xD9, 0x77, 0x06),
        };
        menu.Items.Add(_update);
        menu.Items.Add(_updateSeparator);
        _open = new WinForms.ToolStripMenuItem("Open picker", null, (_, _) => showPicker()) { Font = new System.Drawing.Font(WinForms.Control.DefaultFont, System.Drawing.FontStyle.Bold) };
        _lock = new WinForms.ToolStripMenuItem("Lock all", null, (_, _) => lockAll());
        menu.Items.Add(_open);
        var addMenu = new WinForms.ToolStripMenuItem("Add");
        foreach (var o in AddMenu.Options)
            addMenu.DropDownItems.Add(new WinForms.ToolStripMenuItem(o.Label, null, (_, _) => add(o.Kind)) { ToolTipText = o.Detail });
        menu.Items.Add(addMenu);
        menu.Items.Add(new WinForms.ToolStripSeparator());
        menu.Items.Add(_lock);
        menu.Items.Add(new WinForms.ToolStripMenuItem("Settings…", null, (_, _) => openSettings()));
        menu.Items.Add(new WinForms.ToolStripSeparator());
        menu.Items.Add(new WinForms.ToolStripMenuItem("Exit", null, (_, _) => exit()));

        var stream = Application.GetResourceStream(new Uri("pack://application:,,,/Assets/app.ico"))!.Stream;
        _plainIcon = new System.Drawing.Icon(stream, WinForms.SystemInformation.SmallIconSize);
        _icon = new WinForms.NotifyIcon
        {
            Icon = _plainIcon,
            Text = "AuthTool",
            ContextMenuStrip = menu,
            Visible = true,
        };
        _icon.MouseClick += (_, e) => { if (e.Button == WinForms.MouseButtons.Left) showPicker(); };
        _icon.BalloonTipClicked += (_, _) => { var a = _balloonClick; _balloonClick = null; a?.Invoke(); };
        _icon.BalloonTipClosed += (_, _) => _balloonClick = null;
    }

    private Action? _balloonClick;

    public void SetHotkeyText(string hotkey)
    {
        _open.Text = $"Open picker\t{hotkey}";
        _icon.Text = $"AuthTool ({hotkey})";
    }

    /// <summary>Shows or hides the quiet "update available" signs: an orange dot on the icon and a menu item.</summary>
    public void SetUpdateAvailable(string? version)
    {
        _update.Visible = _updateSeparator.Visible = version != null;
        _update.Text = $"Update to AuthTool {version}";
        _icon.Icon = version != null ? _dotIcon ??= WithDot(_plainIcon) : _plainIcon;
        _icon.Text = version != null ? $"AuthTool: update {version} available" : "AuthTool";
    }

    /// <summary>The tray icon with a small orange dot in the bottom-right corner.</summary>
    private static System.Drawing.Icon WithDot(System.Drawing.Icon icon)
    {
        using var bmp = icon.ToBitmap();
        using (var g = System.Drawing.Graphics.FromImage(bmp))
        {
            g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
            float d = bmp.Width * 0.5f, x = bmp.Width - d, y = bmp.Height - d;
            using var ring = new System.Drawing.SolidBrush(System.Drawing.Color.White);
            using var dot = new System.Drawing.SolidBrush(System.Drawing.Color.FromArgb(0xF5, 0x9E, 0x0B));
            g.FillEllipse(ring, x - 1, y - 1, d + 1, d + 1);
            g.FillEllipse(dot, x, y, d - 1, d - 1);
        }
        IntPtr h = bmp.GetHicon();
        using var temp = System.Drawing.Icon.FromHandle(h);
        var result = (System.Drawing.Icon)temp.Clone();
        DestroyIcon(h);
        return result;
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool DestroyIcon(IntPtr handle);

    public void SetLocked(bool locked)
    {
        _lock.Enabled = !locked;
    }

    public void ShowBalloon(string text, bool warning = false, Action? onClick = null)
    {
        _balloonClick = onClick;
        _icon.ShowBalloonTip(onClick != null ? 15000 : 4000, "AuthTool", text, warning ? WinForms.ToolTipIcon.Warning : WinForms.ToolTipIcon.Info);
    }

    public void Dispose()
    {
        _icon.Visible = false;
        _icon.Dispose();
    }
}
