namespace AuthTool.Core.Vault;

/// <summary>All configured KeePass databases, plus AuthTool's own 2FA store.</summary>
public sealed class VaultService : IDisposable
{
    private readonly List<VaultDatabase> _databases = [];

    public IReadOnlyList<VaultDatabase> Databases => _databases;

    /// <summary>AuthTool's own 2FA codes, or null if not set up (tests).</summary>
    public TwoFactorStore? TwoFactor { get; private set; }

    public bool AnyUnlocked => _databases.Any(d => d.IsUnlocked) || TwoFactor is { IsUnlocked: true, Entries.Count: > 0 };
    public bool AllUnlocked => _databases.All(d => d.IsUnlocked) && TwoFactor is null or { IsUnlocked: true };
    public IEnumerable<VaultDatabase> Locked => _databases.Where(d => !d.IsUnlocked);

    /// <summary>Entries from every open source: the databases in their configured order, then the 2FA codes.</summary>
    public IEnumerable<VaultEntry> AllEntries =>
        _databases.Where(d => d.IsUnlocked).SelectMany(d => d.Entries).Concat(TwoFactor?.Entries ?? []);

    /// <summary>Sources in the order the picker lists them.</summary>
    public int SourceOrder(IEntrySource s) => s is VaultDatabase d ? _databases.IndexOf(d) : _databases.Count;

    public void SetTwoFactor(TwoFactorStore store)
    {
        if (TwoFactor != null) TwoFactor.Changed -= OnChanged;
        TwoFactor = store;
        store.Changed += OnChanged;
    }

    public event EventHandler? Changed;

    public void Configure(IEnumerable<DatabaseConfig> configs)
    {
        foreach (var d in _databases) { d.Changed -= OnChanged; d.Dispose(); }
        _databases.Clear();
        foreach (var c in configs)
        {
            var d = new VaultDatabase(c);
            d.Changed += OnChanged;
            _databases.Add(d);
        }
        Changed?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>
    /// Tries the password on every locked database (many people use one master password
    /// for several files). Returns the databases that opened.
    /// </summary>
    public List<VaultDatabase> UnlockLocked(string? password)
    {
        var opened = new List<VaultDatabase>();
        foreach (var d in Locked.ToList())
            if (d.TryUnlock(password)) opened.Add(d);
        return opened;
    }

    public void LockAll()
    {
        foreach (var d in _databases) d.Lock();
        TwoFactor?.Lock();
    }

    private void OnChanged(object? sender, EventArgs e) => Changed?.Invoke(this, EventArgs.Empty);

    public void Dispose()
    {
        foreach (var d in _databases) d.Dispose();
        _databases.Clear();
    }
}
