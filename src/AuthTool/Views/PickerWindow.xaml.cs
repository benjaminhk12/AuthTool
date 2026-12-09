using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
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
    private readonly ObservableCollection<EntryRow> _rows = [];
    private readonly DispatcherTimer _tick = new() { Interval = TimeSpan.FromSeconds(1) };
    private bool _unlockRequested;
    private bool _forcePassword;
    private bool _helloAvailable;
    private bool _busy;

    internal PickerWindow(VaultService vault, UnlockService unlock, ClipboardService clipboard,
        Action onActivity, Action openSettings, Action toggleTheme)
    {
        InitializeComponent();
        _vault = vault;
        _unlock = unlock;
        _clipboard = clipboard;
        _onActivity = onActivity;
        _openSettings = openSettings;
        _toggleTheme = toggleTheme;
        Results.ItemsSource = _rows;
        _tick.Tick += (_, _) => TickRows();
        _vault.Changed += (_, _) => Dispatcher.BeginInvoke(() => { if (IsVisible && !_busy) Refresh(); });
        ThemeManager.Changed += () => { if (IsVisible) ApplyFilter(); }; // Avatar colours depend on the theme.
    }

    /// <summary>Shows the picker next to the mouse pointer, ready to type.</summary>
    public async void ShowNearCursor()
    {
        _unlockRequested = false;
        _forcePassword = false;
        SearchBox.Text = "";
        MasterPassword.Clear();
        UnlockError.Visibility = Visibility.Collapsed;
        _helloAvailable = await WindowsHello.IsAvailableAsync();
        Refresh();

        if (!IsVisible)
        {
            Opacity = 0;
            Show();
        }
        PositionNearCursor();
        Opacity = 1;
        Activate();
        Win32.SetForegroundWindow(new WindowInteropHelper(this).Handle);
        FocusInput();
        _tick.Start();
        TickRows();

        if (!_unlock.HelloRequired && _unlock.LockedWithSavedPassword.Count > 0)
            await RunUnlock(() => _unlock.UnlockSaved()); // Start-up state: remembered passwords open silently.
        else if (InHelloMode && !_vault.AnyUnlocked)
            await UnlockWithHello(); // Ask straight away, so one press of the thumb button is enough.
    }

    public void HidePicker()
    {
        _tick.Stop();
        MasterPassword.Clear();
        Hide();
    }

    private bool InHelloMode =>
        _helloAvailable && !_forcePassword && _unlock.HelloRequired && _unlock.LockedWithSavedPassword.Count > 0;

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
            string names = shown.Count == 2 ? $"{shown[0].Config.Name} and {shown[1].Config.Name}"
                : string.Join(", ", shown.Select(d => d.Config.Name));
            UnlockTitle.Text = $"Unlock {names}";
            UnlockDetail.Text = hello
                ? "Use your fingerprint, face or PIN."
                : shown.Count > 1
                    ? "One password is tried on all of them. It's remembered on this PC, so you only type it once."
                    : "Enter the master password. It's remembered on this PC, so you only type it once.";
            if (!hello && !_helloAvailable && _unlock.HelloRequired && _unlock.LockedWithSavedPassword.Count > 0)
                UnlockDetail.Text = "Windows Hello isn't set up on this PC, so enter the master password.";
        }

        UnlockMore.Visibility = !showUnlock && locked.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        UnlockMoreText.Text = locked.Count == 1 ? $"Unlock {locked[0].Config.Name}" : $"Unlock {locked.Count} more";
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
        foreach (var e in matches.Take(200)) _rows.Add(new EntryRow(e));
        TickRows();
        if (_rows.Count > 0) Results.SelectedIndex = 0;

        SearchHint.Visibility = SearchBox.Text.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
        Results.Visibility = _rows.Count > 0 ? Visibility.Visible : Visibility.Collapsed;

        string? empty = null;
        if (_vault.Databases.Count == 0) empty = "No databases yet. Open Settings to add your .kdbx files.";
        else if (_vault.AnyUnlocked && _rows.Count == 0)
            empty = SearchBox.Text.Length > 0 ? $"No matches for \u201C{SearchBox.Text}\u201D" : "Nothing to show.";
        EmptyText.Text = empty ?? "";
        EmptyText.Visibility = empty != null ? Visibility.Visible : Visibility.Collapsed;
    }

    private void TickRows()
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var r in _rows) r.Tick(now);
    }

    private void FocusInput()
    {
        IInputElement target = UnlockPanel.Visibility == Visibility.Visible && PasswordMode.Visibility == Visibility.Visible
            ? MasterPassword : SearchBox;
        target.Focus();
        Keyboard.Focus(target);
    }

    private void PositionNearCursor()
    {
        var hwnd = new WindowInteropHelper(this).Handle;
        if (!Win32.GetCursorPos(out var pt)) return;
        var info = new Win32.MONITORINFO { cbSize = System.Runtime.InteropServices.Marshal.SizeOf<Win32.MONITORINFO>() };
        if (!Win32.GetMonitorInfo(Win32.MonitorFromPoint(pt, Win32.MONITOR_DEFAULTTONEAREST), ref info)) return;

        // Move onto the right monitor first so WPF applies that monitor's DPI, then measure.
        Win32.SetWindowPos(hwnd, IntPtr.Zero, pt.X, pt.Y, 0, 0, Win32.SWP_NOSIZE | Win32.SWP_NOZORDER | Win32.SWP_NOACTIVATE);
        UpdateLayout();
        Win32.GetWindowRect(hwnd, out var r);
        int w = r.Right - r.Left, h = r.Bottom - r.Top;
        var work = info.rcWork;

        int x = Math.Clamp(pt.X - w / 2, work.Left, Math.Max(work.Left, work.Right - w));
        int y = pt.Y + 8;
        if (y + h > work.Bottom) y = Math.Max(work.Top, pt.Y - h - 8);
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
        WindowsHello.Result result;
        try { result = await _unlock.UnlockSavedWithHelloAsync(new WindowInteropHelper(this).Handle); }
        finally
        {
            _busy = false;
            HelloButton.IsEnabled = true;
            HelloButtonText.Text = "Unlock with Windows Hello";
        }

        Activate();
        Win32.SetForegroundWindow(new WindowInteropHelper(this).Handle);
        if (result == WindowsHello.Result.Unavailable) _helloAvailable = false;
        if (result == WindowsHello.Result.Verified) { _onActivity(); _unlockRequested = false; }
        Refresh();
        UnlockError.Visibility = Visibility.Collapsed;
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
            case Key.Down or Key.Up when _rows.Count > 0 && !MasterPassword.IsKeyboardFocused:
                int i = Results.SelectedIndex + (e.Key == Key.Down ? 1 : -1);
                Results.SelectedIndex = Math.Clamp(i, 0, _rows.Count - 1);
                Results.ScrollIntoView(Results.SelectedItem);
                e.Handled = true;
                break;
            case Key.PageDown or Key.PageUp when _rows.Count > 0 && !MasterPassword.IsKeyboardFocused:
                int j = Results.SelectedIndex + (e.Key == Key.PageDown ? 8 : -8);
                Results.SelectedIndex = Math.Clamp(j, 0, _rows.Count - 1);
                Results.ScrollIntoView(Results.SelectedItem);
                e.Handled = true;
                break;
            case Key.Enter when !MasterPassword.IsKeyboardFocused && Results.SelectedItem is EntryRow row:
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

    private void OnResultsDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (Results.SelectedItem is EntryRow row) CopyDefault(row);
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
