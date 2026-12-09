namespace AuthTool.Core.Vault;

/// <summary>
/// Lays entries out as a collapsible tree for the picker: each source (database) is a top-level folder,
/// with its KeePass folders inside. Folders start collapsed. A level with only one folder and no entries
/// is skipped: at the top its heading is left out (one database shows its folders straight away), and
/// further down it merges into its parent's heading ("Work / Email").
/// </summary>
public static class FolderTree
{
    /// <param name="Value">What the leaf row shows.</param>
    /// <param name="SourceKey">Identifies the source (the database path). Folder keys start with it.</param>
    /// <param name="SourceName">Heading for the source.</param>
    /// <param name="SourceOrder">Sources are listed in this order.</param>
    /// <param name="Folders">Folder names from the source's root down to the entry's folder.</param>
    /// <param name="FolderOrder">Position of the entry's folder in the source's own folder order.</param>
    /// <param name="Title">Entries within a folder are sorted by this.</param>
    public sealed record Item<T>(T Value, string SourceKey, string SourceName, int SourceOrder,
        IReadOnlyList<string> Folders, int FolderOrder, string Title);

    public abstract record Row<T>(int Depth);

    /// <param name="Key">Stable id for remembering whether it is expanded.</param>
    /// <param name="Label">Heading text; merged levels are joined with " / ".</param>
    /// <param name="Count">Entries anywhere inside it.</param>
    public sealed record FolderRow<T>(int Depth, string Key, string Label, int Count, bool Expanded) : Row<T>(Depth);

    public sealed record LeafRow<T>(int Depth, T Value) : Row<T>(Depth);

    public static List<Row<T>> Build<T>(IEnumerable<Item<T>> items, Func<string, bool> isExpanded)
    {
        var root = new Node("", "", int.MinValue);
        foreach (var item in items)
        {
            var node = root.Child(item.SourceKey + "|", item.SourceName, item.SourceOrder);
            for (int i = 0; i < item.Folders.Count; i++)
                node = node.Child(item.SourceKey + "|" + string.Join(" / ", item.Folders.Take(i + 1)), item.Folders[i], item.FolderOrder);
            node.Items.Add(item);
        }

        // The top level has no heading, so a lone source or folder there just opens up.
        var top = root;
        while (top.Children.Count == 1 && top.Items.Count == 0) top = top.Children.Values.Single();

        var rows = new List<Row<T>>();
        EmitContents(top, 0, rows, isExpanded);
        return rows;
    }

    private static void EmitContents<T>(Node node, int depth, List<Row<T>> rows, Func<string, bool> isExpanded)
    {
        foreach (var child in node.Children.Values.OrderBy(c => c.Order).ThenBy(c => c.Name, StringComparer.CurrentCultureIgnoreCase))
        {
            var labels = new List<string> { child.Name };
            var shown = child;
            while (shown.Children.Count == 1 && shown.Items.Count == 0)
            {
                shown = shown.Children.Values.Single();
                labels.Add(shown.Name);
            }
            bool expanded = isExpanded(shown.Key);
            rows.Add(new FolderRow<T>(depth, shown.Key, string.Join(" / ", labels), shown.Total, expanded));
            if (expanded) EmitContents(shown, depth + 1, rows, isExpanded);
        }
        foreach (var item in node.Items.Cast<Item<T>>().OrderBy(i => i.Title, StringComparer.CurrentCultureIgnoreCase))
            rows.Add(new LeafRow<T>(depth, item.Value));
    }

    private sealed class Node(string key, string name, int order)
    {
        public string Key { get; } = key;
        public string Name { get; } = name;

        /// <summary>The smallest folder order inside it, so folders keep the source's own order.</summary>
        public int Order { get; set; } = order;
        public Dictionary<string, Node> Children { get; } = new(StringComparer.Ordinal);
        public List<object> Items { get; } = [];
        public int Total => Items.Count + Children.Values.Sum(c => c.Total);

        public Node Child(string key, string name, int order)
        {
            if (!Children.TryGetValue(key, out var c)) Children[key] = c = new Node(key, name, order);
            else c.Order = Math.Min(c.Order, order);
            return c;
        }
    }
}
