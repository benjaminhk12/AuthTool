using AuthTool.Core.Vault;

namespace AuthTool.Tests;

public sealed class FolderTreeTests
{
    private static FolderTree.Item<string> E(string db, int dbOrder, string title, int folderOrder = 0, params string[] folders) =>
        new(title, db, db, dbOrder, folders, folderOrder, title);

    /// <summary>Renders rows as "  [+] Label (n)" / "  - Leaf", indented two spaces per level.</summary>
    private static string[] Show(IEnumerable<FolderTree.Item<string>> items, params string[] expanded)
    {
        var open = new HashSet<string>(expanded);
        return FolderTree.Build(items, open.Contains).Select(r => new string(' ', r.Depth * 2) + r switch
        {
            FolderTree.FolderRow<string> f => $"[{(f.Expanded ? "-" : "+")}] {f.Label} ({f.Count})",
            FolderTree.LeafRow<string> l => "- " + l.Value,
            _ => "?",
        }).ToArray();
    }

    [Fact]
    public void SeveralSources_AreCollapsedTopLevelFolders()
    {
        var items = new[]
        {
            E("Technician", 0, "Router", 1, "Network"),
            E("R&D", 1, "Build server", 1, "Servers"),
            E("2FA", 2, "GitHub"),
            E("2FA", 2, "Microsoft"),
        };
        Assert.Equal(["[+] Technician / Network (1)", "[+] R&D / Servers (1)", "[+] 2FA (2)"], Show(items));
    }

    [Fact]
    public void ExpandingASource_ShowsItsFoldersCollapsedThenItsLooseEntries()
    {
        var items = new[]
        {
            E("Technician", 0, "Root entry"),
            E("Technician", 0, "Router", 2, "Network"),
            E("Technician", 0, "Gmail", 1, "Email"),
            E("2FA", 1, "GitHub"),
        };
        Assert.Equal(
            ["[-] Technician (3)", "  [+] Email (1)", "  [+] Network (1)", "  - Root entry", "[+] 2FA (1)"],
            Show(items, "Technician|"));
    }

    [Fact]
    public void OnlyOneSource_ShowsItsContentsWithoutAHeading()
    {
        var items = new[] { E("2FA", 0, "Microsoft"), E("2FA", 0, "GitHub") };
        Assert.Equal(["- GitHub", "- Microsoft"], Show(items));
    }

    [Fact]
    public void OneKeePass_KeepsItsFolders()
    {
        var items = new[]
        {
            E("Technician", 0, "Router", 1, "Network"),
            E("Technician", 0, "Gmail", 2, "Email"),
        };
        Assert.Equal(["[+] Network (1)", "[+] Email (1)"], Show(items));
    }

    [Fact]
    public void OneSourceWithOneFolder_OpensStraightToTheEntries()
    {
        var items = new[]
        {
            E("Technician", 0, "Router", 2, "Sites", "Network"),
            E("Technician", 0, "Switch", 2, "Sites", "Network"),
        };
        Assert.Equal(["- Router", "- Switch"], Show(items));
    }

    [Fact]
    public void AFolderWithOnlyOneSubfolder_MergesIntoOneHeading()
    {
        var items = new[]
        {
            E("Technician", 0, "Router", 2, "Sites", "Network"),
            E("R&D", 1, "Build server", 1, "Servers"),
        };
        Assert.Equal(
            ["[-] Technician / Sites / Network (1)", "  - Router", "[+] R&D / Servers (1)"],
            Show(items, "Technician|Sites / Network"));
    }

    [Fact]
    public void NestedFolders_ExpandOneLevelAtATime()
    {
        var items = new[]
        {
            E("Technician", 0, "Router", 2, "Sites", "Hastings"),
            E("Technician", 0, "Switch", 3, "Sites", "Napier"),
            E("Technician", 0, "Gmail", 4, "Email"),
        };
        Assert.Equal(["[+] Sites (2)", "[+] Email (1)"], Show(items));
        Assert.Equal(
            ["[-] Sites (2)", "  [+] Hastings (1)", "  [-] Napier (1)", "    - Switch", "[+] Email (1)"],
            Show(items, "Technician|Sites", "Technician|Sites / Napier"));
    }

    [Fact]
    public void Sources_KeepTheirOrder_EvenWhenAnEntryIsInTheRootFolder()
    {
        var items = new[]
        {
            E("B", 1, "Loose"),
            E("A", 0, "Deep", 9, "Folder"),
        };
        Assert.Equal(["[+] A / Folder (1)", "[+] B (1)"], Show(items));
    }

    [Fact]
    public void Nothing_GivesNoRows() => Assert.Empty(Show([]));
}
