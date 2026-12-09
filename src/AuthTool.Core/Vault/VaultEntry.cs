using AuthTool.Core.Otp;
using KeePassLib;

namespace AuthTool.Core.Vault;

/// <summary>A searchable item in the picker. Holds no password; ask the database for it on copy.</summary>
public sealed class VaultEntry
{
    public required IEntrySource Source { get; init; }
    public required PwUuid Uuid { get; init; }
    public required string Title { get; init; }
    public required string UserName { get; init; }
    public required string Url { get; init; }
    public required string GroupPath { get; init; }

    /// <summary>The KeePass folders the entry sits in, outermost first (the database's root folder left out).</summary>
    public IReadOnlyList<string> GroupNames { get; init; } = [];

    /// <summary>Position of the entry's group in the KeePass tree (root first), for showing folders in KeePass order.</summary>
    public int GroupOrder { get; init; }
    public required bool HasPassword { get; init; }
    public OtpSettings? Otp { get; init; }

    public bool HasOtp => Otp != null;
    public string DatabaseName => Source.Name;

    public string Subtitle
    {
        get
        {
            var parts = new List<string>();
            if (UserName.Length > 0) parts.Add(UserName);
            parts.Add(GroupPath.Length > 0 ? $"{DatabaseName} / {GroupPath}" : DatabaseName);
            return string.Join("  ·  ", parts);
        }
    }

    public string? GetPassword() => Source.ReadField(Uuid, PwDefs.PasswordField);
    public string? GetUserName() => Source.ReadField(Uuid, PwDefs.UserNameField);
    public string? GetCurrentCode() => Otp?.Generate();
}
