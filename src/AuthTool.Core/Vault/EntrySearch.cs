namespace AuthTool.Core.Vault;

/// <summary>Filters and ranks entries for the picker's search box.</summary>
public static class EntrySearch
{
    public enum Kind { All, PasswordsOnly, OtpOnly }

    public static List<VaultEntry> Filter(IEnumerable<VaultEntry> entries, string query, Kind kind = Kind.All)
    {
        var tokens = query.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var scored = new List<(VaultEntry Entry, int Score)>();
        foreach (var e in entries)
        {
            if (kind == Kind.PasswordsOnly && !e.HasPassword) continue;
            if (kind == Kind.OtpOnly && !e.HasOtp) continue;

            int score = 0;
            bool all = true;
            foreach (var t in tokens)
            {
                int s = Score(e, t);
                if (s == 0) { all = false; break; }
                score += s;
            }
            if (all) scored.Add((e, score));
        }
        return scored
            .OrderByDescending(x => x.Score)
            .ThenBy(x => x.Entry.Title, StringComparer.CurrentCultureIgnoreCase)
            .ThenBy(x => x.Entry.UserName, StringComparer.CurrentCultureIgnoreCase)
            .Select(x => x.Entry)
            .ToList();
    }

    private static int Score(VaultEntry e, string token)
    {
        const StringComparison ci = StringComparison.CurrentCultureIgnoreCase;
        if (e.Title.Equals(token, ci)) return 100;
        if (e.Title.StartsWith(token, ci)) return 60;
        if (WordStarts(e.Title, token)) return 40;
        if (e.Title.Contains(token, ci)) return 30;
        if (e.Url.Contains(token, ci)) return 20;
        if (e.UserName.Contains(token, ci)) return 15;
        if (e.Otp != null && e.Otp.Issuer.Contains(token, ci)) return 15;
        if (e.GroupPath.Contains(token, ci) || e.DatabaseName.Contains(token, ci)) return 5;
        return 0;
    }

    private static bool WordStarts(string text, string token)
    {
        for (int i = 1; i < text.Length; i++)
        {
            if (!char.IsLetterOrDigit(text[i - 1]) &&
                text.AsSpan(i).StartsWith(token, StringComparison.CurrentCultureIgnoreCase)) return true;
        }
        return false;
    }
}
