using System.IO;
using System.Windows.Threading;
using AuthTool.Core.Vault;

namespace AuthTool.Services;

/// <summary>Reloads an unlocked database when KeePass (or a sync tool) changes the file.</summary>
internal sealed class DatabaseWatcher : IDisposable
{
    private readonly List<(FileSystemWatcher Watcher, DispatcherTimer Debounce)> _items = [];

    public void Watch(IEnumerable<VaultDatabase> databases)
    {
        Dispose();
        foreach (var db in databases)
        {
            string? dir = Path.GetDirectoryName(db.Config.Path);
            if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) continue;

            var debounce = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1.5) };
            debounce.Tick += (_, _) =>
            {
                debounce.Stop();
                if (db.IsUnlocked) Task.Run(db.Reload);
            };

            var w = new FileSystemWatcher(dir, Path.GetFileName(db.Config.Path))
            {
                NotifyFilter = NotifyFilters.LastWrite | NotifyFilters.FileName | NotifyFilters.Size,
            };
            void Kick(object? s, FileSystemEventArgs e) =>
                debounce.Dispatcher.BeginInvoke(() => { debounce.Stop(); debounce.Start(); });
            w.Changed += Kick;
            w.Created += Kick;
            w.Renamed += (s, e) => Kick(s, e); // KeePass saves to a temp file, then renames it.
            w.EnableRaisingEvents = true;
            _items.Add((w, debounce));
        }
    }

    public void Dispose()
    {
        foreach (var (w, t) in _items) { w.Dispose(); t.Stop(); }
        _items.Clear();
    }
}
