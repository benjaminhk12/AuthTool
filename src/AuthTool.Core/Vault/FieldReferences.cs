using System.Text.RegularExpressions;
using KeePassLib;

namespace AuthTool.Core.Vault;

/// <summary>
/// Resolves KeePass field references such as {REF:P@I:46C9B1FFBD4ABC4BBB260C6190BAD20C},
/// which point an entry's password or user name at another entry.
/// Supports lookups by UUID (@I) and title (@T), the two KeePass creates by default.
/// </summary>
public static partial class FieldReferences
{
    [GeneratedRegex(@"\{REF:([TUPAN])@([IT]):([^}]+)\}", RegexOptions.IgnoreCase)]
    private static partial Regex RefRegex();

    public static string Resolve(string value, PwDatabase db, int depth = 0)
    {
        if (depth > 10 || !value.Contains("{REF:", StringComparison.OrdinalIgnoreCase)) return value;
        return RefRegex().Replace(value, m =>
        {
            PwEntry? target = null;
            string search = m.Groups[3].Value;
            if (char.ToUpperInvariant(m.Groups[2].Value[0]) == 'I')
            {
                try { target = db.RootGroup.FindEntry(new PwUuid(Convert.FromHexString(search)), true); }
                catch (Exception) { }
            }
            else
            {
                target = db.RootGroup.GetEntries(true).FirstOrDefault(e =>
                    string.Equals(e.Strings.ReadSafe(PwDefs.TitleField), search, StringComparison.OrdinalIgnoreCase));
            }
            if (target == null) return m.Value;

            string field = char.ToUpperInvariant(m.Groups[1].Value[0]) switch
            {
                'T' => PwDefs.TitleField,
                'U' => PwDefs.UserNameField,
                'P' => PwDefs.PasswordField,
                'A' => PwDefs.UrlField,
                _ => PwDefs.NotesField,
            };
            return Resolve(target.Strings.ReadSafe(field), db, depth + 1);
        });
    }
}
