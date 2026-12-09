using System.Security.Cryptography;
using System.Text;
using AuthTool.Core.Vault;

namespace AuthTool.Services;

/// <summary>Encrypts AuthTool's 2FA codes to the current Windows account (DPAPI), like the saved master passwords.</summary>
internal sealed class DpapiProtector : ISecretProtector
{
    private static readonly byte[] Entropy = SHA256.HashData(Encoding.UTF8.GetBytes("AuthTool/v1/2fa-store"));

    public byte[] Protect(byte[] plain) => ProtectedData.Protect(plain, Entropy, DataProtectionScope.CurrentUser);
    public byte[] Unprotect(byte[] encrypted) => ProtectedData.Unprotect(encrypted, Entropy, DataProtectionScope.CurrentUser);
}
