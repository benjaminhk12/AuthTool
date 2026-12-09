using AuthTool.Core.Vault;

namespace AuthTool.Services;

/// <summary>
/// Unlock policy: a master password is typed once and remembered (encrypted to the
/// Windows account). At start-up remembered databases and AuthTool's own 2FA codes open
/// silently. After the app locks (only if the user turned locking on, or pressed Lock),
/// Windows Hello is needed to reopen them.
/// </summary>
internal sealed class UnlockService(VaultService vault, CredentialStore store, Func<AppSettings> settings)
{
    public CredentialStore Store => store;

    /// <summary>True once the app has locked since start-up: remembered passwords then need Windows Hello.</summary>
    public bool HelloRequired { get; private set; }

    public List<VaultDatabase> LockedWithSavedPassword =>
        vault.Locked.Where(d => !d.Config.UsePassword || store.Has(d.Config.Path)).ToList();

    /// <summary>AuthTool's own 2FA codes are locked (they open whenever the saved passwords do).</summary>
    public bool TwoFactorLocked => vault.TwoFactor is { IsUnlocked: false };

    /// <summary>Something can open without typing: a remembered database or the 2FA codes.</summary>
    public bool AnythingToOpenSilently => LockedWithSavedPassword.Count > 0 || TwoFactorLocked;

    public List<VaultDatabase> LockedNeedingPassword =>
        vault.Locked.Where(d => d.Config.UsePassword && !store.Has(d.Config.Path)).ToList();

    /// <summary>Opens every database that needs no typing. Call without Hello only at start-up.</summary>
    public List<VaultDatabase> UnlockSaved()
    {
        var opened = new List<VaultDatabase>();
        foreach (var d in LockedWithSavedPassword)
        {
            string? pw = d.Config.UsePassword ? store.Load(d.Config.Path) : null;
            if (d.Config.UsePassword && pw == null) { store.Remove(d.Config.Path); continue; }
            if (d.TryUnlock(pw)) opened.Add(d);
            else if (d.LastError?.StartsWith("Wrong") == true) store.Remove(d.Config.Path); // Password changed in KeePass.
        }
        if (TwoFactorLocked) vault.TwoFactor!.TryUnlock();
        if (vault.AllUnlocked) HelloRequired = false;
        return opened;
    }

    public async Task<WindowsHello.Result> UnlockSavedWithHelloAsync(IntPtr hwnd)
    {
        var result = await WindowsHello.VerifyAsync(hwnd, "Unlock AuthTool");
        if (result == WindowsHello.Result.Verified) await Task.Run(UnlockSaved);
        return result;
    }

    /// <summary>Tries a typed password on databases that have none saved; remembers it for those it opens.</summary>
    public List<VaultDatabase> UnlockWithPassword(string password, bool includeSaved)
    {
        var targets = includeSaved ? vault.Locked.ToList() : LockedNeedingPassword;
        var opened = new List<VaultDatabase>();
        foreach (var d in targets)
        {
            if (!d.TryUnlock(password)) continue;
            opened.Add(d);
            if (settings().RememberPasswords && d.Config.UsePassword) store.Save(d.Config.Path, password);
        }
        if (opened.Count > 0 && TwoFactorLocked) vault.TwoFactor!.TryUnlock(); // A master password also proves it's you.
        if (vault.AllUnlocked) HelloRequired = false;
        return opened;
    }

    public void LockAll()
    {
        vault.LockAll();
        HelloRequired = true;
    }
}
