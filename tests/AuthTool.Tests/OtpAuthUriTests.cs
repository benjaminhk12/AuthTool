using AuthTool.Core.Otp;

namespace AuthTool.Tests;

public class OtpAuthUriTests
{
    [Fact]
    public void ParsesStandardLink()
    {
        var s = OtpAuthUri.Parse("otpauth://totp/ACME%20Co:john.doe@email.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co&algorithm=SHA1&digits=6&period=30");
        Assert.Equal("ACME Co", s.Issuer);
        Assert.Equal("john.doe@email.com", s.Account);
        Assert.Equal("HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ", s.SecretBase32);
        Assert.Equal(6, s.Digits);
        Assert.Equal(30, s.Period);
    }

    [Fact]
    public void IssuerParameterWinsAndDefaultsApply()
    {
        var s = OtpAuthUri.Parse("otpauth://totp/Old:me?secret=JBSWY3DPEHPK3PXP&issuer=New&algorithm=SHA256&digits=8&period=60");
        Assert.Equal("New", s.Issuer);
        Assert.Equal(OtpAlgorithm.Sha256, s.Algorithm);
        Assert.Equal(8, s.Digits);
        Assert.Equal(60, s.Period);

        var bare = OtpAuthUri.Parse("otpauth://totp/me@example.com?secret=JBSWY3DPEHPK3PXP");
        Assert.Equal("", bare.Issuer);
        Assert.Equal("me@example.com", bare.Account);
        Assert.Equal(OtpAlgorithm.Sha1, bare.Algorithm);
    }

    [Fact]
    public void RejectsHotpAndMissingSecret()
    {
        Assert.Throws<NotSupportedException>(() => OtpAuthUri.Parse("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1"));
        Assert.Throws<FormatException>(() => OtpAuthUri.Parse("otpauth://totp/x?issuer=y"));
    }

    [Fact]
    public void BuildRoundTrips()
    {
        var s = new OtpSettings { Secret = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10], Issuer = "My Bank", Account = "a@b.c", Digits = 8, Algorithm = OtpAlgorithm.Sha512 };
        var back = OtpAuthUri.Parse(OtpAuthUri.Build(s));
        Assert.Equal(s.Secret, back.Secret);
        Assert.Equal(s.Issuer, back.Issuer);
        Assert.Equal(s.Account, back.Account);
        Assert.Equal(8, back.Digits);
        Assert.Equal(OtpAlgorithm.Sha512, back.Algorithm);
    }
}
