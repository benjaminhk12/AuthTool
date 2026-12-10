using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using AuthTool.Core.Otp;
using System.Windows.Threading;
using AuthTool.Core.Vault;
using AuthTool.Native;
using AuthTool.Services;

namespace AuthTool.Views;

public partial class PickerWindow : Window
{
    private readonly VaultService _vault;
    private readonly UnlockService _unlock;
    private readonly ClipboardService _clipboard;
    private readonly Action _onActivity;
    private readonly Action _openSettings;
    private readonly Action _toggleTheme;
    private readonly ObservableCollection<object> _rows = [];
    private readonly Func<AppSettings> _settings;
    private readonly Action _saveSettings;
    private readonly Action<AddKind> _add;
    private readonly Action _update;
    private readonly DispatcherTimer _tick = new() { Interval = TimeSpan.FromSeconds(1) };
    private bool _unlockRequested;
    private bool _forcePassword;
    private bool _helloAvailable;
    private bool _busy;

    internal PickerWindow(VaultService vault, UnlockService unlock, ClipboardService clipboard,
        Action onActivity, Action openSettings, Action toggleTheme, Func<AppSettings> settings, Action saveSettings,
        Action<AddKind> add, Action update)
    {
        InitializeComponent();
        _vault = vault;
        _unlock = unlock;
        _clipboard = clipboard;
        _onActivity = onActivity;
        _openSettings = openSettings;
        _toggleTheme = toggleTheme;
        _settings = settings;
        _saveSettings = saveSettings;
        _add = add;
        _update = update;
        Results.ItemsSource = _rows;
        _tick.Tick += (_, _) => TickRows();
        _vault.Changed += (_, _) => Dispatcher.BeginInvoke(() => { if (IsVisible && !_busy) Refresh(); });
        ThemeManager.Changed += () => { if (IsVisible) ApplyFilter(); }; // Avatar colours depend on the theme.
    }

    // Counts shows and hides, so a delayed hide or reveal from an earlier one can't undo a newer one.
    private int _visit;

    /// <summary>Shows the picker next to the mouse pointer, ready to type.</summary>
    public async void ShowNearCursor()
    {
        int visit = ++_visit;
        _unlockRequested = false;
        _forcePassword = false;
        SearchBox.Text = "";
        MasterPassword.Clear();
        UnlockError.Visibility = Visibility.Collapsed;
        _helloAvailable = await WindowsHello.IsAvailableAsync();
        Refresh(); // The up-to-date list (folders closed after a copy), built before anything is visible.

        // Position before showing, so it never appears in the wrong place first.
        PositionNearCursor();
        bool wasHidden = !IsVisible;
        if (wasHidden)
        {
            Opacity = 0;
            Show();
        }
        Activate();
        Win32.SetForegroundWindow(new WindowInteropHelper(this).Handle);
        FocusInput();
        _tick.Start();
        TickRows();

        if (wasHidden)
        {
            // A see-through window briefly shows the last picture it drew. Let it draw the current list
            // while still invisible, then reveal it, so old content never flashes up.
            await Dispatcher.InvokeAsync(() => { }, System.Windows.Threading.DispatcherPriority.Render);
            await Task.Delay(30);
            if (visit == _visit) Opacity = 1;
        }

        if (!_unlock.HelloRequired && _unlock.AnythingToOpenSilently)
            await RunUnlock(() => _unlock.UnlockSaved()); // Start-up state: remembered passwords open silently.
        else if (InHelloMode && !_vault.AnyUnlocked)
            await UnlockWithHello(); // Ask straight away, so one press of the shortcut is enough.
    }

    public void HidePicker()
    {
        int visit = ++_visit;
        _tick.Stop();
        foreach (var r in _rows.OfType<EntryRow>()) r.Conceal();
        MasterPassword.Clear();
        if (!IsVisible) return;
        // Fade to nothing first, so the picture the window keeps while hidden is blank, then hide.
        Opacity = 0;
        _ = HideWhenBlank(visit);
    }

    private async Task HideWhenBlank(int visit)
    {
        await Task.Delay(40);
        if (visit == _visit) Hide();
    }

    private bool InHelloMode =>
        _helloAvailable && !_forcePassword && _unlock.HelloRequired && _unlock.AnythingToOpenSilently;

    private void Refresh()
    {
        var locked = _vault.Locked.ToList();
        bool anyUnlocked = _vault.AnyUnlocked;
        bool showUnlock = locked.Count > 0 && (!anyUnlocked || _unlockRequested);

        UnlockPanel.Visibility = showUnlock ? Visibility.Visible : Visibility.Collapsed;
        if (showUnlock)
        {
            bool hello = InHelloMode;
            var shown = hello ? _unlock.LockedWithSavedPassword
                      : _forcePassword || !_unlock.HelloRequired ? locked
                      : _unlock.LockedNeedingPassword is { Count: > 0 } need ? need : locked;
            HelloMode.Visibility = hello ? Visibility.Visible : Visibility.Collapsed;
            PasswordMode.Visibility = hello ? Visibility.Collapsed : Visibility.Visible;
            UnlockIcon.Text = hello ? "\uE928" : "\uE72E";
            // AuthTool pulls several sources together, so the lock screen doesn't list them. A source is only
            // named when you need to know which master password to type.
            UnlockTitle.Text = "Unlock";
            string names = shown.Count == 2 ? $"{shown[0].Config.Name} and {shown[1].Config.Name}"
                : string.Join(", ", shown.Select(d => d.Config.Name));
            UnlockDetail.Text = hello
                ? "Sign in to unlock."
                : !_helloAvailable && _unlock.HelloRequired && _unlock.AnythingToOpenSilently
                    ? "Sign in to unlock. Windows Hello isn't set up on this PC, so enter your master password."
                    : $"Sign in to unlock with the master password for {names}. It's remembered on this PC, so you only type it once.";
        }

        UnlockMore.Visibility = !showUnlock && locked.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        UnlockMoreText.Text = "Unlock more";
        LockButton.Visibility = anyUnlocked ? Visibility.Visible : Visibility.Collapsed;

        ApplyFilter();
    }

    private void ApplyFilter()
    {
        var kind = FilterPasswords.IsChecked == true ? EntrySearch.Kind.PasswordsOnly
                 : FilterOtp.IsChecked == true ? EntrySearch.Kind.OtpOnly
                 : EntrySearch.Kind.All;
        var all = EntrySearch.Filter(_vault.AllEntries, SearchBox.Text);
        var matches = kind == EntrySearch.Kind.All ? all : EntrySearch.Filter(all, "", kind);
        CountAll.Text = all.Count.ToString();
        CountPw.Text = all.Count(e => e.HasPassword).ToString();
        CountOtp.Text = all.Count(e => e.HasOtp).ToString();

        _rows.Clear();
        if (SearchBox.Text.Trim().Length == 0) AddTree(matches);
        else foreach (var e in matches.Take(200)) _rows.Add(new EntryRow(e)); // Searching: best matches first, flat.
        TickRows();
        SelectRow(0);

        SearchHint.Visibility = SearchBox.Text.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
        Results.Visibility = _rows.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        int entryCount = _rows.Count(r => r is EntryRow);

        string? empty = null;
        if (_vault.Databases.Count == 0 && _vault.TwoFactor is not { Entries.Count: > 0 })
            empty = "Nothing here yet. Use + to add a KeePass database or 2FA codes.";
        else if (_vault.AnyUnlocked && entryCount == 0 && !_rows.Any(r => r is FolderRow))
            empty = SearchBox.Text.Length > 0 ? $"No matches for \u201C{SearchBox.Text}\u201D" : "Nothing to show.";
        EmptyText.Text = empty ?? "";
        EmptyText.Visibility = empty != null ? Visibility.Visible : Visibility.Collapsed;
    }

    /// <summary>
    /// Lists entries as a tree: each source (KeePass database, 2FA codes) is a folder, with KeePass's own
    /// folders inside. Folders start closed; a level with only one folder is skipped (see FolderTree).
    /// </summary>
    private void AddTree(List<VaultEntry> entries)
    {
        var items = entries.Select(e => new FolderTree.Item<VaultEntry>(
            e, e.Source.SourceKey, e.Source.Name, _vault.SourceOrder(e.Source), e.GroupNames, e.GroupOrder, e.Title));
        var open = new HashSet<string>(_settings().ExpandedFolders, StringComparer.OrdinalIgnoreCase);
        foreach (var row in FolderTree.Build(items, open.Contains))
        {
            _rows.Add(row switch
            {
                FolderTree.FolderRow<VaultEntry> f => new FolderRow(f.Key, f.Label, f.Count, f.Expanded, f.Depth, IconFor(f.Key)),
                FolderTree.LeafRow<VaultEntry> l => new EntryRow(l.Value, l.Depth),
                _ => throw new InvalidOperationException(),
            });
        }
    }

    private static string IconFor(string key) =>
        key.StartsWith(TwoFactorStore.Key + "|", StringComparison.Ordinal) ? "" // Key: AuthTool's 2FA codes.
        : key.EndsWith('|') ? ""                                                // Lock: a KeePass database.
        : "";                                                                   // Folder.

    private void OnFolderClick(object sender, MouseButtonEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not FolderRow f) return;
        e.Handled = true;
        ToggleFolder(f);
    }

    /// <summary>Opens or closes a folder (expand null toggles) and remembers it.</summary>
    private void ToggleFolder(FolderRow f, bool? expand = null)
    {
        if (expand == f.Expanded) return;
        var list = _settings().ExpandedFolders;
        if (f.Expanded) list.RemoveAll(k => string.Equals(k, f.Key, StringComparison.OrdinalIgnoreCase));
        else list.Add(f.Key);
        _saveSettings();
        ApplyFilter();
        if (_rows.OfType<FolderRow>().FirstOrDefault(r => r.Key == f.Key) is { } again)
            Results.SelectedItem = again;
        SearchBox.Focus();
    }

    /// <summary>Selects a row (entry or folder heading, so closed folders can be opened from the keyboard).</summary>
    private void SelectRow(int index)
    {
        if (_rows.Count == 0) return;
        index = Math.Clamp(index, 0, _rows.Count - 1);
        Results.SelectedIndex = index;
        Results.ScrollIntoView(_rows[index]);
    }

    private void TickRows()
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var r in _rows.OfType<EntryRow>()) r.Tick(now);
    }

    private void FocusInput()
    {
        IInputElement target = UnlockPanel.Visibility == Visibility.Visible && PasswordMode.Visibility == Visibility.Visible
            ? MasterPassword : SearchBox;
        target.Focus();
        Keyboard.Focus(target);
    }

    /// <summary>The picker's height (it never changes while open, so it never moves); smaller on short screens.</summary>
    private const double PreferredHeight = 640;

    /// <summary>
    /// Places the picker centred under the pointer, or above it when there's more room there. Called while
    /// the window is still hidden. The picker has a fixed size, so it stays exactly here until it closes,
    /// however many folders are opened or closed.
    /// </summary>
    private void PositionNearCursor()
    {
        var hwnd = new WindowInteropHelper(this).EnsureHandle();
        if (!Win32.GetCursorPos(out var pt)) return;
        var info = new Win32.MONITORINFO { cbSize = System.Runtime.InteropServices.Marshal.SizeOf<Win32.MONITORINFO>() };
        if (!Win32.GetMonitorInfo(Win32.MonitorFromPoint(pt, Win32.MONITOR_DEFAULTTONEAREST), ref info)) return;
        var work = info.rcWork;

        // Move onto the right monitor first so WPF applies that monitor's DPI.
        Win32.SetWindowPos(hwnd, IntPtr.Zero, pt.X, pt.Y, 0, 0, Win32.SWP_NOSIZE | Win32.SWP_NOZORDER | Win32.SWP_NOACTIVATE);
        var dpi = System.Windows.Media.VisualTreeHelper.GetDpi(this);

        // Fit the screen: never taller than the work area (less a small gap).
        double workHeightDip = (work.Bottom - work.Top) / dpi.DpiScaleY;
        Height = Math.Min(PreferredHeight, workHeightDip - 16);
        UpdateLayout();

        int w = (int)Math.Round(Width * dpi.DpiScaleX), h = (int)Math.Round(Height * dpi.DpiScaleY);
        int x = Math.Clamp(pt.X - w / 2, work.Left, Math.Max(work.Left, work.Right - w));
        int roomBelow = work.Bottom - (pt.Y + 8), roomAbove = pt.Y - 8 - work.Top;
        int y = h <= roomBelow || roomBelow >= roomAbove ? pt.Y + 8 : pt.Y - 8 - h;
        y = Math.Clamp(y, work.Top, Math.Max(work.Top, work.Bottom - h));
        Win32.SetWindowPos(hwnd, IntPtr.Zero, x, y, 0, 0, Win32.SWP_NOSIZE | Win32.SWP_NOZORDER | Win32.SWP_NOACTIVATE);
    }

    // ----- Unlock -----

    private async void OnHelloClick(object sender, RoutedEventArgs e) => await UnlockWithHello();

    private async Task UnlockWithHello()
    {
        if (_busy) return;
        _busy = true; // Keeps the picker open while the Windows Hello dialog has focus.
        HelloButton.IsEnabled = false;
        HelloButtonText.Text = "Waiting for Windows Hello…";
        // After Hello: say what's opening (each KeePass database takes a moment to open).
        var progress = new Progress<string>(text =>
        {
            HelloButton.Visibility = UsePasswordLink.Visibility = Visibility.Collapsed;
            UnlockProgress.Visibility = Visibility.Visible;
            UnlockProgressText.Text = text;
        });
        WindowsHello.Result result;
        Topmost = false; // Or the Windows Hello prompt can end up behind the popup.
        try { result = await _unlock.UnlockSavedWithHelloAsync(new WindowInteropHelper(this).Handle, progress); }
        finally
        {
            Topmost = true;
            _busy = false;
            HelloButton.IsEnabled = true;
            HelloButtonText.Text = "Unlock with Windows Hello";
            HelloButton.Visibility = UsePasswordLink.Visibility = Visibility.Visible;
            UnlockProgress.Visibility = Visibility.Collapsed;
        }

        Activate();
        Win32.SetForegroundWindow(new WindowInteropHelper(this).Handle);
        if (result == WindowsHello.Result.Unavailable) _helloAvailable = false;
        if (result == WindowsHello.Result.Verified) { _onActivity(); _unlockRequested = false; }
        Refresh();
        UnlockError.Visibility = Visibility.Collapsed;
        if (_unlock.LastHelloProblem == HelloSignStatus.KeyMissing)
        {
            _busy = true; // Keeps the picker open behind the question.
            bool reset;
            try { reset = await ((App)Application.Current).OfferHelloResetAsync(this); }
            finally { _busy = false; }
            _helloAvailable = await WindowsHello.IsAvailableAsync();
            if (!reset)
            {
                UnlockError.Text = "Saved passwords and 2FA codes can't be read until you reset. You can still type a master password.";
                UnlockError.Visibility = Visibility.Visible;
            }
            Refresh();
            Activate();
        }
        FocusInput();
    }

    private void OnUsePasswordClick(object sender, RoutedEventArgs e)
    {
        _forcePassword = true;
        Refresh();
        FocusInput();
    }

    private async void OnUnlockClick(object sender, RoutedEventArgs e) => await UnlockWithPassword();

    private async void OnPasswordKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter) { e.Handled = true; await UnlockWithPassword(); }
    }

    private async Task UnlockWithPassword()
    {
        if (_busy) return;
        string pw = MasterPassword.Password;
        MasterPassword.Clear();
        bool includeSaved = _forcePassword || !_unlock.HelloRequired;
        var before = includeSaved ? _vault.Locked.ToList() : _unlock.LockedNeedingPassword;
        await RunUnlock(() => _unlock.UnlockWithPassword(pw, includeSaved));

        var stillLocked = before.Where(d => !d.IsUnlocked).ToList();
        if (stillLocked.Count == before.Count && before.Count > 0)
        {
            UnlockError.Text = string.Join("\n", stillLocked.Select(d => $"{d.Config.Name}: {d.LastError}"));
            UnlockError.Visibility = Visibility.Visible;
        }
        else
        {
            _forcePassword = false;
            _unlockRequested = false;
            UnlockError.Visibility = Visibility.Collapsed;
        }
        Refresh();
        FocusInput();
    }

    private async Task RunUnlock(Action work)
    {
        _busy = true;
        UnlockButton.IsEnabled = MasterPassword.IsEnabled = false;
        UnlockButton.Content = "Unlocking…";
        try { await Task.Run(work); }
        finally
        {
            _busy = false;
            UnlockButton.IsEnabled = MasterPassword.IsEnabled = true;
            UnlockButton.Content = "Unlock";
        }
        _onActivity();
        Refresh();
        FocusInput();
    }

    private void OnShowUnlockClick(object sender, RoutedEventArgs e)
    {
        _unlockRequested = true;
        Refresh();
        FocusInput();
    }

    private void OnLockClick(object sender, RoutedEventArgs e)
    {
        _unlock.LockAll();
        _unlockRequested = false;
        _forcePassword = false;
        Refresh();
        FocusInput();
    }

    /// <summary>Types a search, for the website's screenshots (demo mode only).</summary>
    internal void SearchForScreenshot(string text) => SearchBox.Text = text;

    /// <summary>A quiet sign that a new version is ready: an orange dot in the footer. Null hides it.</summary>
    public void SetUpdateAvailable(string? version)
    {
        UpdateButton.Visibility = version != null ? Visibility.Visible : Visibility.Collapsed;
        UpdateButton.ToolTip = $"AuthTool {version} is available. Click to update.";
    }

    private void OnUpdateClick(object sender, RoutedEventArgs e)
    {
        HidePicker();
        _update();
    }

    private void OnAddClick(object sender, RoutedEventArgs e) =>
        AddMenu.ShowUnder((FrameworkElement)sender, kind => { HidePicker(); _add(kind); },
            System.Windows.Controls.Primitives.PlacementMode.Top);

    private void OnSettingsClick(object sender, RoutedEventArgs e)
    {
        HidePicker();
        _openSettings();
    }

    private void OnThemeClick(object sender, RoutedEventArgs e)
    {
        _toggleTheme();
        FocusInput();
    }

    // ----- Search and keyboard -----

    private void OnSearchChanged(object sender, TextChangedEventArgs e) => ApplyFilter();

    private void OnFilterChanged(object sender, RoutedEventArgs e)
    {
        if (IsLoaded) { ApplyFilter(); SearchBox.Focus(); }
    }

    private void OnPreviewKeyDown(object sender, KeyEventArgs e)
    {
        var mods = Keyboard.Modifiers;
        switch (e.Key)
        {
            case Key.Escape:
                HidePicker();
                e.Handled = true;
                break;
            case Key.Down or Key.Up when _rows.Count > 0 && !MasterPassword.IsKeyboardFocusWithin:
                int dir = e.Key == Key.Down ? 1 : -1;
                SelectRow(Results.SelectedIndex + dir);
                e.Handled = true;
                break;
            case Key.PageDown or Key.PageUp when _rows.Count > 0 && !MasterPassword.IsKeyboardFocusWithin:
                int pdir = e.Key == Key.PageDown ? 1 : -1;
                SelectRow(Results.SelectedIndex + 8 * pdir);
                e.Handled = true;
                break;
            case Key.Enter when !MasterPassword.IsKeyboardFocusWithin && Results.SelectedItem is FolderRow folder:
                ToggleFolder(folder);
                e.Handled = true;
                break;
            case Key.Right or Key.Left when SearchBox.Text.Length == 0 && Results.SelectedItem is FolderRow arrowFolder:
                ToggleFolder(arrowFolder, expand: e.Key == Key.Right);
                e.Handled = true;
                break;
            case Key.Enter when !MasterPassword.IsKeyboardFocusWithin && Results.SelectedItem is EntryRow row:
                if (mods.HasFlag(ModifierKeys.Shift)) CopyCode(row);
                else CopyDefault(row);
                e.Handled = true;
                break;
            case Key.B when mods == ModifierKeys.Control && Results.SelectedItem is EntryRow userRow:
                CopyUser(userRow);
                e.Handled = true;
                break;
            case Key.D1 when mods == ModifierKeys.Alt: FilterAll.IsChecked = true; e.Handled = true; break;
            case Key.D2 when mods == ModifierKeys.Alt: FilterPasswords.IsChecked = true; e.Handled = true; break;
            case Key.D3 when mods == ModifierKeys.Alt: FilterOtp.IsChecked = true; e.Handled = true; break;
        }
    }

    private void OnRowClick(object sender, MouseButtonEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is EntryRow row) CopyDefault(row);
    }

    /// <summary>Right-click on one of AuthTool's own 2FA codes: edit or delete it. KeePass entries are edited in KeePass.</summary>
    private void OnRowRightClick(object sender, MouseButtonEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not EntryRow row || row.Entry.Source is not TwoFactorStore store) return;
        e.Handled = true;
        Results.SelectedItem = row;
        Menu.Show((FrameworkElement)sender,
        [
            new("Edit…", "\uE70F", () => EditCode(store, row.Entry), "Rename it or move it to a folder"),
            new("Show QR code…", "\uED14", () => ShowQrCode(row.Entry), "Scan it into another authenticator app"),
            new("Delete…", "\uE74D", () => DeleteCode(store, row.Entry)),
        ], System.Windows.Controls.Primitives.PlacementMode.MousePoint);
    }

    private void EditCode(TwoFactorStore store, VaultEntry entry)
    {
        HidePicker();
        if (Dialogs.EditCode(null, entry.Otp?.Issuer ?? entry.Title, entry.UserName, store.FolderOf(entry.Uuid) ?? "", store.Folders)
            is not var (issuer, account, folder)) return;
        if (!store.Update(entry.Uuid, issuer, account, folder))
            ToastWindow.ShowMessage("That code is no longer there.");
        else
            ToastWindow.ShowMessage($"Saved {(issuer.Length > 0 ? issuer : account)}");
    }

    private void ShowQrCode(VaultEntry entry)
    {
        if (entry.Otp is not { } otp) return;
        HidePicker();
        Func<Window, Task<bool>>? confirm = _unlock.WantsHelloProtection ? HelloCheck : null;
        Dialogs.QrCode(null, entry.Title, entry.UserName, OtpAuthUri.Build(otp), confirm);
    }

    /// <summary>While AuthTool is set to lock, showing a secret asks for Windows Hello first.</summary>
    internal static async Task<bool> HelloCheck(Window w)
    {
        if (!await WindowsHello.IsAvailableAsync()) return true;
        return await WindowsHello.VerifyAsync(new WindowInteropHelper(w).Handle, "Show your 2FA secret") == WindowsHello.Result.Verified;
    }

    private void DeleteCode(TwoFactorStore store, VaultEntry entry)
    {
        HidePicker();
        string note = store.NeedsBackup ? "" : " You can get it back from your latest backup.";
        if (MessageBox.Show($"Delete the 2FA code for {entry.Title}{(entry.UserName.Length > 0 ? $" ({entry.UserName})" : "")}?\n\n" +
                "Make sure you can still sign in to that service another way, or have its QR code." + note,
                "Delete 2FA code", MessageBoxButton.OKCancel, MessageBoxImage.Warning, MessageBoxResult.Cancel) != MessageBoxResult.OK) return;
        if (store.Remove(entry.Uuid)) ToastWindow.ShowMessage($"Deleted the code for {entry.Title}");
    }

    private void OnRevealClick(object sender, RoutedEventArgs e)
    {
        if (RowOf(sender) is not { } r) return;
        foreach (var other in _rows.OfType<EntryRow>()) if (other != r) other.Conceal();
        if (!r.ToggleReveal()) ToastWindow.ShowMessage("That entry is no longer available. Try again.");
        _onActivity();
        SearchBox.Focus();
    }

    private void OnCopyPasswordClick(object sender, RoutedEventArgs e) { if (RowOf(sender) is { } r) CopyPassword(r); }
    private void OnCopyCodeClick(object sender, RoutedEventArgs e) { if (RowOf(sender) is { } r) CopyCode(r); }
    private void OnCopyUserClick(object sender, RoutedEventArgs e) { if (RowOf(sender) is { } r) CopyUser(r); }

    private static EntryRow? RowOf(object sender) => (sender as FrameworkElement)?.DataContext as EntryRow;

    // ----- Copy -----

    private void CopyDefault(EntryRow row)
    {
        if (row.HasPassword) CopyPassword(row);
        else if (row.HasOtp) CopyCode(row);
    }

    private void CopyPassword(EntryRow row) =>
        Finish(row.Entry.GetPassword(), $"Password for {row.Title} copied", true);

    private void CopyUser(EntryRow row) =>
        Finish(row.Entry.GetUserName(), $"User name for {row.Title} copied", false);

    private void CopyCode(EntryRow row)
    {
        if (row.Entry.Otp is not { } otp) return;
        string code = otp.Generate();
        int left = otp.SecondsRemaining();
        Finish(code, $"2FA code for {row.Title} copied · valid {left}s", true);
    }

    private void Finish(string? value, string message, bool secret)
    {
        _onActivity();
        if (value == null)
        {
            ToastWindow.ShowMessage("That entry is no longer available. Try again.");
            Refresh();
            return;
        }
        HidePicker();
        // Done with this visit: the next time the picker opens, every folder starts closed again.
        if (_settings().ExpandedFolders.Count > 0)
        {
            _settings().ExpandedFolders.Clear();
            _saveSettings();
        }
        if (!_clipboard.Copy(value))
        {
            ToastWindow.ShowMessage("Couldn't open the clipboard. Try again.");
            return;
        }
        if (secret && _clipboard.ClearAfterSeconds > 0) message += $" · clears in {_clipboard.ClearAfterSeconds}s";
        ToastWindow.ShowMessage(message);
    }

    private void OnDeactivated(object? sender, EventArgs e)
    {
        if (!_busy) HidePicker();
    }
}
