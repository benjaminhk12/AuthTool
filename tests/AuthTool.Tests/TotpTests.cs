using System.Text;
using AuthTool.Core.Otp;

namespace AuthTool.Tests;

public class TotpTests
{
    // RFC 6238 Appendix B test vectors (8 digits).
    [Theory]
    [InlineData(59, OtpAlgorithm.Sha1, "94287082")]
    [InlineData(1111111109, OtpAlgorithm.Sha1, "07081804")]
    [InlineData(1234567890, OtpAlgorithm.Sha1, "89005924")]
    [InlineData(20000000000, OtpAlgorithm.Sha1, "65353130")]
    [InlineData(59, OtpAlgorithm.Sha256, "46119246")]
    [InlineData(1111111109, OtpAlgorithm.Sha256, "68084774")]
    [InlineData(59, OtpAlgorithm.Sha512, "90693936")]
    [InlineData(1234567890, OtpAlgorithm.Sha512, "93441116")]
    public void MatchesRfc6238Vectors(long unixTime, OtpAlgorithm alg, string expected)
    {
        string seed = alg switch
        {
            OtpAlgorithm.Sha256 => "12345678901234567890123456789012",
            OtpAlgorithm.Sha512 => "1234567890123456789012345678901234567890123456789012345678901234",
            _ => "12345678901234567890",
        };
        var s = new OtpSettings { Secret = Encoding.ASCII.GetBytes(seed), Algorithm = alg, Digits = 8 };
        Assert.Equal(expected, s.Generate(DateTimeOffset.FromUnixTimeSeconds(unixTime)));
    }

    [Fact]
    public void SixDigitCodeIsLastSixOfEight()
    {
        var s = new OtpSettings { Secret = Encoding.ASCII.GetBytes("12345678901234567890") };
        Assert.Equal("287082", s.Generate(DateTimeOffset.FromUnixTimeSeconds(59)));
    }

    [Fact]
    public void SecondsRemainingCountsDown()
    {
        Assert.Equal(30, Totp.SecondsRemaining(30, DateTimeOffset.FromUnixTimeSeconds(60)));
        Assert.Equal(1, Totp.SecondsRemaining(30, DateTimeOffset.FromUnixTimeSeconds(89)));
    }

    [Fact]
    public void Base32RoundTripsAndToleratesFormatting()
    {
        byte[] data = Encoding.ASCII.GetBytes("Hello!Þ");
        Assert.Equal(Encoding.ASCII.GetBytes("12345678901234567890"), Base32.Decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"));
        Assert.Equal(Encoding.ASCII.GetBytes("12345678901234567890"), Base32.Decode("gezd gnbv gy3t qojq gezd gnbv gy3t qojq"));
        Assert.Equal(new byte[] { 0x66, 0x6F, 0x6F }, Base32.Decode("MZXW6==="));
        var rnd = new byte[37]; Random.Shared.NextBytes(rnd);
        Assert.Equal(rnd, Base32.Decode(Base32.Encode(rnd)));
        Assert.Throws<FormatException>(() => Base32.Decode("ABC1"));
        _ = data;
    }

    [Fact]
    public void FormatsCodesForReading()
    {
        Assert.Equal("123 456", Totp.Format("123456"));
        Assert.Equal("1234 5678", Totp.Format("12345678"));
    }
}
