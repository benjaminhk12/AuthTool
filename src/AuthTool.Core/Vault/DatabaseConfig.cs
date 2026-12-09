namespace AuthTool.Core.Vault;

/// <summary>One .kdbx file the app opens. Contains no secrets.</summary>
public sealed class DatabaseConfig
{
    public string Path { get; set; } = "";

    /// <summary>Optional key file, if the database uses one.</summary>
    public string? KeyFilePath { get; set; }

    /// <summary>True if the database's master key includes "Windows user account".</summary>
    public bool UseWindowsAccount { get; set; }

    /// <summary>True if the master key includes a password (the usual case).</summary>
    public bool UsePassword { get; set; } = true;

    /// <summary>Short name shown in the list; defaults to the file name.</summary>
    public string? DisplayName { get; set; }

    public string Name => string.IsNullOrWhiteSpace(DisplayName)
        ? System.IO.Path.GetFileNameWithoutExtension(Path)
        : DisplayName!;
}
