using System.IO;
using AuthTool.Core.Vault;

namespace AuthTool.Services;

/// <summary>
/// Unlock policy. A master password is typed once and remembered (encrypted to the Windows account).
///
/// Without Windows Hello protection, remembered databases and AuthTool's own 2FA codes open silently at
/// start-up, and after the app locks Windows Hello is asked before they reopen.
///
/// While locking is on (after a period of no use, or with Windows), the saved passwords and 2FA codes are
/// also encrypted with the Windows Hello key (<see cref="HelloLock"/>): nothing saved opens without
/// fingerprint, face or PIN, at start-up included, and other programs can't read them either.
/// </summary>
internal sealed class UnlockService(VaultService vault, CredentialStore store, HelloLock hello, Func<AppSettings> settings)
{
    private bool _lockedSinceStart;

    public CredentialStore Store => store;
    public HelloLock Hello => hello;

    /// <summary>Saved secrets are encrypted with the Windows Hello key.</summary>
    public bool HelloProtected => hello.IsEnabled;

    /// <summary>AuthTool is set to lock, so its saved secrets should need Windows Hello.</summary>
    public bool WantsHelloProtection => settings() is { } s && (s.LockWhenIdle || s.LockOnWindowsLock);

    /// <summary>Remembered passwords and the 2FA codes need Windows Hello before they open.</summary>
    public bool HelloRequired => hello.IsEnabled ? !hello.IsOpen : _lockedSinceStart;

    public List<VaultDatabase> LockedWithSavedPassword =>
        vault.Locked.Where(d => !d.Config.UsePassword || store.Has(d.Config.Path)).ToList();

    /// <summary>AuthTool's own 2FA codes are locked (they open whenever the saved passwords do).</summary>
    public bool TwoFactorLocked => vault.TwoFactor is { IsUnlocked: false };

    /// <summary>Something can open without typing: a remembered database or the 2FA codes.</summary>
    public bool AnythingToOpenSilently => LockedWithSavedPassword.Count > 0 || TwoFactorLocked;

    public List<VaultDatabase> LockedNeedingPassword =>
        vault.Locked.Where(d => d.Config.UsePassword && !store.Has(d.Config.Path)).ToList();

    /// <summary>
    /// Opens every database that needs no typing, all at once (each one's key derivation takes a second or
    /// more), and the 2FA codes. Reports what it's opening. Does nothing while Hello protection is locked.
    /// </summary>
    public List<VaultDatabase> UnlockSaved(IProgress<string>? progress = null)
    {
        if (hello.IsEnabled && !hello.IsOpen) return []; // Windows Hello first.

        var work = new List<(VaultDatabase Db, string? Password)>();
        foreach (var d in LockedWithSavedPassword)
        {
            string? pw = d.Config.UsePassword ? store.Load(d.Config.Path) : null;
            if (d.Config.UsePassword && pw == null) { store.Remove(d.Config.Path); continue; } // Unreadable here.
            work.Add((d, pw));
        }

        var opened = new List<VaultDatabase>();
        var busy = work.Select(w => w.Db.Config.Name).ToList();
        void Report() { lock (busy) progress?.Report(busy.Count > 0 ? $"Opening {Names(busy)}…" : "Opening 2FA codes…"); }
        if (work.Count > 0) Report();

        Parallel.ForEach(work, w =>
        {
            bool ok = w.Db.TryUnlock(w.Password);
            lock (busy)
            {
                if (ok) opened.Add(w.Db);
                busy.Remove(w.Db.Config.Name);
            }
            if (!ok && w.Db.LastError?.StartsWith("Wrong") == true) lock (store) store.Remove(w.Db.Config.Path); // Password changed in KeePass.
            Report();
        });

        if (TwoFactorLocked)
        {
            if (work.Count == 0) progress?.Report("Opening 2FA codes…");
            vault.TwoFactor!.TryUnlock();
        }
        if (vault.AllUnlocked) _lockedSinceStart = false;
        return opened;
    }

    /// <summary>Asks for Windows Hello, then opens everything saved.</summary>
    public async Task<WindowsHello.Result> UnlockSavedWithHelloAsync(IntPtr hwnd, IProgress<string>? progress)
    {
        if (hello.IsEnabled)
        {
            if (!hello.IsOpen)
            {
                HelloSignStatus status;
                try { status = await hello.OpenAsync(); }
                catch (Exception) { status = HelloSignStatus.KeyMissing; } // Damaged file or a different key.
                if (status != HelloSignStatus.Signed)
                {
                    LastHelloProblem = status;
                    return status == HelloSignStatus.Cancelled ? WindowsHello.Result.Cancelled : WindowsHello.Result.Unavailable;
                }
            }
        }
        else if (WantsHelloProtection)
        {
            // Locking is on but the secrets aren't Hello-encrypted yet (just turned on, or an older version):
            // create the Hello key now (this is the Windows Hello prompt), open, then re-encrypt with it.
            var status = await hello.EnableAsync();
            if (status == HelloSignStatus.Cancelled) return WindowsHello.Result.Cancelled;
            if (status != HelloSignStatus.Signed) return WindowsHello.Result.Unavailable;
            LastHelloProblem = null;
            await Task.Run(() =>
            {
                UnlockSaved(progress);
                store.Reprotect();
                vault.TwoFactor?.Rewrite();
            });
            return WindowsHello.Result.Verified;
        }
        else
        {
            var result = await WindowsHello.VerifyAsync(hwnd, "Unlock AuthTool");
            if (result != WindowsHello.Result.Verified) return result;
        }
        LastHelloProblem = null;
        await Task.Run(() => UnlockSaved(progress));
        return WindowsHello.Result.Verified;
    }

    /// <summary>Why the last Hello-protected unlock failed (KeyMissing: the Windows Hello key is gone).</summary>
    public HelloSignStatus? LastHelloProblem { get; private set; }

    /// <summary>Tries a typed password on databases that have none saved; remembers it for those it opens.</summary>
    public List<VaultDatabase> UnlockWithPassword(string password, bool includeSaved)
    {
        var targets = includeSaved ? vault.Locked.ToList() : LockedNeedingPassword;
        var opened = new List<VaultDatabase>();
        var results = new bool[targets.Count];
        Parallel.For(0, targets.Count, i => results[i] = targets[i].TryUnlock(password));
        for (int i = 0; i < targets.Count; i++)
        {
            if (!results[i]) continue;
            var d = targets[i];
            opened.Add(d);
            if (settings().RememberPasswords && d.Config.UsePassword) store.Save(d.Config.Path, password); // Skipped while Hello-locked.
        }
        // A master password also proves it's you, but Hello-protected codes can only be read after Windows Hello.
        if (opened.Count > 0 && TwoFactorLocked && !HelloRequired) vault.TwoFactor!.TryUnlock();
        if (vault.AllUnlocked) _lockedSinceStart = false;
        return opened;
    }

    public void LockAll()
    {
        vault.LockAll();
        hello.Close();
        _lockedSinceStart = true;
    }

    /// <summary>Brings the protection in line with the lock settings (after Settings is saved). Returns an error, or null.</summary>
    public async Task<string?> SyncHelloProtectionAsync()
    {
        if (WantsHelloProtection && !hello.IsEnabled)
            return HelloRequired ? null : await EnableHelloProtectionAsync(); // While locked, the next unlock does it.
        if (!WantsHelloProtection && hello.IsEnabled)
            return await DisableHelloProtectionAsync();
        return null;
    }

    /// <summary>
    /// Turns Windows Hello protection on: creates the Hello key (Windows asks for the gesture) and re-encrypts
    /// the saved passwords and 2FA codes with it. Returns an error message, or null.
    /// </summary>
    public async Task<string?> EnableHelloProtectionAsync()
    {
        if (hello.IsEnabled) return null;
        if (HelloRequired) return "Unlock AuthTool first, then turn this on.";
        var codes = vault.TwoFactor;
        if (codes is { IsUnlocked: false } && File.Exists(codes.FilePath) && !codes.TryUnlock())
            return codes.LastError ?? "Couldn't open the 2FA codes.";

        var status = await hello.EnableAsync();
        if (status != HelloSignStatus.Signed)
            return status == HelloSignStatus.Cancelled ? "Windows Hello was cancelled. Nothing changed." : "Windows Hello isn't available on this PC.";
        store.Reprotect();
        codes?.Rewrite();
        return null;
    }

    /// <summary>Turns Windows Hello protection off: the saved secrets go back to Windows account encryption only.</summary>
    public async Task<string?> DisableHelloProtectionAsync()
    {
        if (!hello.IsEnabled) return null;
        if (!hello.IsOpen)
        {
            HelloSignStatus status;
            try { status = await hello.OpenAsync(); }
            catch (Exception) { status = HelloSignStatus.KeyMissing; }
            if (status != HelloSignStatus.Signed)
            {
                LastHelloProblem = status;
                return status == HelloSignStatus.Cancelled ? "Windows Hello was cancelled. Nothing changed." : "Windows Hello couldn't unlock the saved secrets.";
            }
        }
        var codes = vault.TwoFactor;
        if (codes is { IsUnlocked: false } && File.Exists(codes.FilePath) && !codes.TryUnlock())
            return codes.LastError ?? "Couldn't open the 2FA codes.";

        hello.BeginDisable();
        store.Reprotect();
        codes?.Rewrite();
        await hello.FinishDisableAsync();
        return null;
    }

    /// <summary>
    /// The Windows Hello key is gone (Hello was reset, or a new PC). Forgets the saved passwords, sets the
    /// unreadable 2FA file aside, and turns protection off. The codes come back from a backup.
    /// </summary>
    public async Task ResetLostHelloProtectionAsync()
    {
        store.Clear();
        var codes = vault.TwoFactor;
        if (codes != null && File.Exists(codes.FilePath) && !codes.IsUnlocked)
            File.Move(codes.FilePath, codes.FilePath + $".unreadable-{DateTime.Now:yyyyMMdd-HHmmss}");
        hello.BeginDisable();
        await hello.FinishDisableAsync();
        LastHelloProblem = null;
    }

    private static string Names(List<string> names) => names.Count switch
    {
        1 => names[0],
        2 => $"{names[0]} and {names[1]}",
        _ => string.Join(", ", names.Take(names.Count - 1)) + " and " + names[^1],
    };
}
