# AuthTool

**[Website and download](https://benjaminhk12.github.io/AuthTool/)**

A small Windows tray app that puts your **passwords and 2FA codes**, from several sources, one shortcut away.
Press the shortcut, search, and click: the password or the current 2FA code goes to the clipboard.

- **Sources** sit side by side and are never merged:
  - **KeePass databases** (`.kdbx`), read-only; KeePass stays the editor. Several at once. 2FA codes
    already stored in a KeePass entry are shown too (KeePass 2's `TimeOtp-*` fields, KeePassXC's `otp`
    field and the older KeeTrayTOTP fields), but AuthTool never writes to KeePass.
  - **2FA codes**: AuthTool's own store, kept apart from KeePass in
    `%AppData%\AuthTool\2fa.dat`, encrypted to your Windows account (and with Windows Hello while
    AuthTool is set to lock). Codes come in from
    Google Authenticator's export QR codes, the Authenticator Chrome extension (backup file or QR on
    screen), any `otpauth://` link, or a secret typed by hand.
- One **+ Add** button (in the picker, Settings and the tray menu) adds a KeePass database or 2FA codes.
- In the picker each source is a folder, closed until you open it (Enter, → or click). With only one
  source, or a folder holding just one subfolder, that level is skipped.
- AuthTool's 2FA codes can be renamed, filed in folders and deleted: right-click one in the picker.
- **Back up** the 2FA codes from Settings: a password-protected `.authtool2fa` file that any PC can restore.
- **Move codes to another app**: right-click a code → **Show QR code…** to scan it with a phone app, or
  **Export** in Settings to save all codes as `otpauth://` links (unencrypted; delete the file after
  importing). Both ask for Windows Hello first while AuthTool is set to lock.
- Light and dark themes (or follow Windows).
- Installs itself for the current user and updates itself from GitHub releases, quietly: an orange dot
  on the tray icon and in the picker says an update is ready.

## Installing

Download `AuthTool.exe` from the [latest release](https://github.com/benjaminhk12/AuthTool/releases/latest)
and run it. It needs the [.NET 10 Desktop Runtime](https://dotnet.microsoft.com/download/dotnet/10.0)
(Windows shows a download link if it's missing). Choose **Install**: it copies itself to
`%LocalAppData%\Programs\AuthTool` (no administrator rights), adds a Start-menu shortcut and starts at
sign-in. Choose **No** to run it without installing, or start it with `--portable`.
Uninstall from Settings > Apps; you're asked whether to keep the settings and 2FA codes.

## Using it

| Key | Action |
| --- | --- |
| `Ctrl+Alt+K` (default) | Open the picker. Change it in Settings. |
| Type | Search title, user name, URL, group |
| `↑` `↓` | Move |
| `→` `←` / `Enter` on a folder | Open / close it |
| `Enter` / click the row | Copy password (or the code if there is no password) |
| Eye button | Show or hide the password in the row |
| `Shift+Enter` / click the code | Copy the current 2FA code |
| `Ctrl+B` | Copy user name |
| `Alt+1` `Alt+2` `Alt+3` | All / Passwords / 2FA codes |
| `Esc` | Close |

## How unlocking works

1. Type each master password once: in Settings (each database has a box that tests and saves it), or in the popup the first time it opens. One password is tried on every
   locked database, so databases that share a password open together.
2. With **Remember master passwords** on (the default), the password is saved encrypted with Windows
   DPAPI for your Windows account (`%AppData%\AuthTool\credentials.dat`). After that the databases open
   with no prompt, including after a restart.
3. AuthTool's own 2FA codes open the same way.
4. If AuthTool locks (the optional idle timer, the optional "lock when Windows locks", or the Lock
   button), reopening it asks for **Windows Hello** (fingerprint, face or PIN) instead of the password.
   If Hello isn't set up, it asks for the master password.
5. **Forget saved** in Settings deletes the saved passwords.

You choose the level of protection:

| Setting | Saved passwords and 2FA codes | Comparable to |
|---|---|---|
| Locking off | Encrypted to your Windows account (DPAPI). Open by themselves when you sign in. | Browser-saved passwords |
| Lock after idle, or when Windows locks | Also encrypted with a **Windows Hello key** (kept in the TPM where there is one). Nothing saved opens without fingerprint, face or PIN, including after a restart. | Stronger than a browser |
| Remember master passwords off | Nothing saved; you type the master password each time it locks. | KeePass itself |

With locking off, any program running as you could decrypt the saved secrets, the same as with
browser-saved passwords. With locking on, such a program gets only ciphertext unless you approve a
Windows Hello prompt; while AuthTool is unlocked the secrets are in its memory, as with any password manager.

Use **Back up** in Settings for the 2FA codes (Settings shows when they have changed since the last
backup). A new PC, a reset Windows profile or a reset Windows Hello can't read `2fa.dat`; the codes then
come back only from a backup.

The clipboard is cleared after 20 seconds by default (only if it still holds what AuthTool put there).
Copied secrets are marked so they stay out of Windows clipboard history (Win+V) and cloud clipboard sync.

## Building

Requires the .NET 10 SDK.

```powershell
dotnet test tests/AuthTool.Tests
dotnet run --project src/AuthTool
# Single-file build (about 1.3 MB; uses the .NET 10 Desktop Runtime on the PC):
dotnet publish src/AuthTool -c Release -r win-x64 -p:PublishSingleFile=true -o publish
```

## Releasing

```powershell
./build/release.ps1 -Version 0.2.0                                   # Build and check only.
./build/release.ps1 -Version 0.2.0 -Publish -Notes "What changed"    # Also create the GitHub release.
```

The release holds `AuthTool.exe` and `AuthTool.exe.sha256`; installed copies find it through the GitHub
API and check the checksum before installing. **Code signing** is optional: set the User environment
variable `AUTHTOOL_SIGN_THUMBPRINT` (a certificate in your store), or `AUTHTOOL_SIGN_DLIB` and
`AUTHTOOL_SIGN_METADATA` (Azure Artifact Signing). Once releases are signed, AuthTool only accepts updates
signed by the same publisher.

The website is `docs/` (GitHub Pages). `./build/screenshots.ps1` regenerates its screenshots from made-up
demo data (`tools/DemoData`), never from your own databases.

## Layout

- `src/KeePassLib` - official KeePassLib 2.57.1 source, built for .NET 10. See `README-PORT.md` for the
  small, marked changes.
- `src/AuthTool.Core` - TOTP, import parsers, KeePass database access. No UI; tested on any OS.
- `src/AuthTool` - the WPF tray app, its installer and updater.
- `tests/AuthTool.Tests` - RFC 6238 vectors, import formats, real `.kdbx` round trips, the 2FA store and backups.
- `build/` - release and screenshot scripts. `tools/DemoData` - demo data for screenshots. `docs/` - the website.

## Licence

KeePassLib is GPL-2.0-or-later, so this app as a whole is distributed under GPL-2.0-or-later too.
