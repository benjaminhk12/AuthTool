# KeePassLib (vendored)

This folder is KeePassLib from the official **KeePass 2.57.1** source package
(`KeePass-2.57.1-Source.zip` from the KeePass SourceForge project,
SHA-256 `f7b657d44ce132fe01dd86771e852a9464c432c427ddc98d1abfaebd2e802986`),
built for .NET 10 instead of .NET Framework. KeePassLib is GPL-2.0+ by Dominik Reichl
(see `LICENSE-KeePass.txt`).

It is vendored rather than pulled from an unofficial NuGet package because it
handles every password in your databases.

Changes, all marked with `AuthTool:` comments:

- `KeePassLib.csproj` replaced with an SDK-style project (`AUTHTOOL_NOWINFORMS` defined).
- `Translation/` (Windows Forms UI translation) excluded from the build.
- Windows Forms-only code paths compiled out in `CryptoRandom.cs`, `NativeLib.cs`,
  `NativeMethods.Unix.cs`, `MonoWorkarounds.cs`.
- `Utility/MessageService.cs` replaced with a small UI-free version.
- `Security/ProtectedMemoryShim.cs` added: `ProtectedMemory` via `CryptProtectMemory`
  (DPAPI) on Windows, because .NET (Core) dropped that class.
- `FileTransactionEx.cs`: `File.Get/SetAccessControl` changed to the `FileInfo` extension methods.
- `Properties/AssemblyInfo.cs`: fixed version instead of a wildcard.
- `KeePassLib.pfx` (signing key) removed.

To verify, diff this folder against `KeePassLib/` in the official source zip.
