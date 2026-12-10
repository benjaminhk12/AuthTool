using System.Security.Cryptography;
using System.Text;
using AuthTool.Core.Vault;

namespace AuthTool.Tests;

public sealed class HelloLockTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("authtool-hello").FullName;
    private string LockPath => Path.Combine(_dir, "hello.dat");

    public void Dispose() => Directory.Delete(_dir, true);

    /// <summary>Stands in for the Windows Hello key: a deterministic signature, or the answer the test wants.</summary>
    private sealed class FakeSigner(byte[] secret) : IHelloSigner
    {
        public HelloSignStatus Next = HelloSignStatus.Signed;
        public int Prompts;
        public bool Deleted;
        public Task<HelloSignResult> SignAsync(byte[] data, bool create)
        {
            Prompts++;
            return Task.FromResult(Next == HelloSignStatus.Signed
                ? new HelloSignResult(HelloSignStatus.Signed, HMACSHA256.HashData(secret, data))
                : new HelloSignResult(Next));
        }
        public Task DeleteKeyAsync() { Deleted = true; return Task.CompletedTask; }
    }

    /// <summary>Stands in for DPAPI.</summary>
    private sealed class XorProtector : ISecretProtector
    {
        public byte[] Protect(byte[] plain) => plain.Select(b => (byte)(b ^ 0x33)).ToArray();
        public byte[] Unprotect(byte[] enc) => enc.Select(b => (byte)(b ^ 0x33)).ToArray();
    }

    [Fact]
    public async Task Sealed_data_needs_Hello_after_closing()
    {
        var signer = new FakeSigner([1, 2, 3]);
        var hello = new HelloLock(LockPath, signer);
        Assert.False(hello.IsEnabled);

        Assert.Equal(HelloSignStatus.Signed, await hello.EnableAsync());
        Assert.True(hello.IsEnabled && hello.IsOpen);
        byte[] sealedData = hello.Seal("secret"u8.ToArray());
        Assert.True(HelloLock.IsSealed(sealedData));
        Assert.DoesNotContain("secret", Encoding.UTF8.GetString(sealedData));

        hello.Close();
        Assert.Throws<InvalidOperationException>(() => hello.Unseal(sealedData));

        // A new start of the app: the lock file is there, Hello opens it.
        var again = new HelloLock(LockPath, signer);
        Assert.True(again.IsEnabled);
        Assert.False(again.IsOpen);
        Assert.Equal(HelloSignStatus.Signed, await again.OpenAsync());
        Assert.Equal("secret", Encoding.UTF8.GetString(again.Unseal(sealedData)));
    }

    [Fact]
    public async Task A_different_Hello_key_cannot_open_it()
    {
        await new HelloLock(LockPath, new FakeSigner([1])).EnableAsync();
        var other = new HelloLock(LockPath, new FakeSigner([2]));
        await Assert.ThrowsAsync<CryptographicException>(other.OpenAsync);
        Assert.False(other.IsOpen);
    }

    [Fact]
    public async Task Cancelling_Hello_leaves_it_locked()
    {
        var signer = new FakeSigner([1]);
        await new HelloLock(LockPath, signer).EnableAsync();
        var hello = new HelloLock(LockPath, signer);
        signer.Next = HelloSignStatus.Cancelled;
        Assert.Equal(HelloSignStatus.Cancelled, await hello.OpenAsync());
        Assert.False(hello.IsOpen);
    }

    [Fact]
    public async Task Protector_refuses_to_write_unsealed_while_locked_and_reads_both_forms()
    {
        var signer = new FakeSigner([7]);
        var hello = new HelloLock(LockPath, signer);
        var protector = new HelloAwareProtector(new XorProtector(), hello);

        byte[] before = protector.Protect("old"u8.ToArray()); // Protection off: account encryption only.
        await hello.EnableAsync();
        byte[] after = protector.Protect("new"u8.ToArray());
        Assert.Equal("old", Encoding.UTF8.GetString(protector.Unprotect(before))); // Half-finished switch-over still reads.
        Assert.Equal("new", Encoding.UTF8.GetString(protector.Unprotect(after)));

        hello.Close();
        Assert.Throws<InvalidOperationException>(() => protector.Protect("x"u8.ToArray()));
        Assert.Throws<InvalidOperationException>(() => protector.Unprotect(after));
    }

    [Fact]
    public async Task Turning_off_rewrites_unsealed_and_removes_the_key()
    {
        var signer = new FakeSigner([9]);
        var hello = new HelloLock(LockPath, signer);
        var protector = new HelloAwareProtector(new XorProtector(), hello);
        await hello.EnableAsync();
        byte[] sealedData = protector.Protect("code"u8.ToArray());

        hello.BeginDisable();
        byte[] plainAgain = protector.Protect(protector.Unprotect(sealedData));
        await hello.FinishDisableAsync();

        Assert.False(hello.IsEnabled);
        Assert.True(signer.Deleted);
        Assert.Equal("code", Encoding.UTF8.GetString(protector.Unprotect(plainAgain)));
        Assert.Throws<InvalidOperationException>(() => protector.Unprotect(sealedData));
    }
}
