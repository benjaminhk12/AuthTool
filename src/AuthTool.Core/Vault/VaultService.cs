namespace AuthTool.Core.Vault;

/// <summary>All configured databases.</summary>
public sealed class VaultService : IDisposable
{
    private readonly List<VaultDatabase> _databases = [];

    public IReadOnlyList<VaultDatabase> Databases => _databases;
    public bool AnyUnlocked => _databases.Any(d => d.IsUnlocked);
    public bool AllUnlocked => _databases.Count > 0 && _databases.All(d => d.IsUnlocked);
    public IEnumerable<VaultDatabase> Locked => _databases.Where(d => !d.IsUnlocked);
    public IEnumerable<VaultEntry> AllEntries => _databases.Where(d => d.IsUnlocked).SelectMany(d => d.Entries);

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
    }

    private void OnChanged(object? sender, EventArgs e) => Changed?.Invoke(this, EventArgs.Empty);

    public void Dispose()
    {
        foreach (var d in _databases) d.Dispose();
        _databases.Clear();
    }
}
