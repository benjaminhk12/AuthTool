namespace AuthTool.Core.Otp;

public enum OtpAlgorithm { Sha1, Sha256, Sha512 }

/// <summary>Everything needed to generate a TOTP code.</summary>
public sealed record OtpSettings
{
    public required byte[] Secret { get; init; }
    public OtpAlgorithm Algorithm { get; init; } = OtpAlgorithm.Sha1;
    public int Digits { get; init; } = 6;
    public int Period { get; init; } = 30;

    /// <summary>Service name, e.g. "GitHub". Optional.</summary>
    public string Issuer { get; init; } = "";

    /// <summary>Account name, e.g. an email address. Optional.</summary>
    public string Account { get; init; } = "";

    public string SecretBase32 => Base32.Encode(Secret);

    public string DisplayName =>
        Issuer.Length > 0 && Account.Length > 0 ? $"{Issuer} ({Account})"
        : Issuer.Length > 0 ? Issuer
        : Account;

    public string Generate(DateTimeOffset? now = null) => Totp.Generate(this, now ?? DateTimeOffset.UtcNow);

    public int SecondsRemaining(DateTimeOffset? now = null) => Totp.SecondsRemaining(Period, now ?? DateTimeOffset.UtcNow);
}
