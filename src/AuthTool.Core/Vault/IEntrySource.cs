using KeePassLib;

namespace AuthTool.Core.Vault;

/// <summary>Where picker entries come from: a KeePass database, or AuthTool's own 2FA store.</summary>
public interface IEntrySource
{
    /// <summary>Stable id (a database's file path), used for remembering which folders are open.</summary>
    string SourceKey { get; }

    /// <summary>Shown as the source's folder in the picker.</summary>
    string Name { get; }

    /// <summary>Reads a field (password, user name) of an entry when it's copied, or null if it's gone.</summary>
    string? ReadField(PwUuid uuid, string field);
}
