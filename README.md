# AuthTool

A small Windows tray app that puts your **KeePass passwords and 2FA codes** one shortcut away.
Press the shortcut (mapped to the thumb button on an MX Master through Logi Options+), search, and
click: the password or the current 2FA code goes to the clipboard.

- Reads your KeePass 2 `.kdbx` files directly. Several databases at once.
- 2FA codes use KeePass 2's own TOTP fields (`TimeOtp-Secret-Base32` and friends), so codes you add
  here also work in KeePass's `{TIMEOTP}` placeholder, and codes set up in KeePass show up here.
  Also reads the KeePassXC `otp` field and the older KeeTrayTOTP plugin fields.
- **Add 2FA codes** window imports from Google Authenticator's export QR codes, the Authenticator
  Chrome extension (backup file or QR on screen), any `otpauth://` link, or a secret typed by hand.
- Light and dark themes (or follow Windows).

## Using it

| Key | Action |
| --- | --- |
| `Ctrl+Alt+K` (default) | Open the picker. Change it in Settings. |
| Type | Search title, user name, URL, group |
| `↑` `↓` | Move |
| `Enter` / click the row | Copy password (or the code if there is no password) |
| Eye button | Show or hide the password in the row |
| `Shift+Enter` / click the code | Copy the current 2FA code |
| `Ctrl+B` | Copy user name |
| `Alt+1` `Alt+2` `Alt+3` | All / Passwords / 2FA codes |
| `Esc` | Close |

**Logi Options+:** select the MX Master, click the thumb (gesture) button, choose
**Keyboard shortcut**, and press `Ctrl+Alt+K` (or whatever you set in Settings).

## How unlocking works

1. Type each master password once: in Settings (each database has a box that tests and saves it), or in the popup the first time it opens. One password is tried on every
   locked database, so databases that share a password open together.
2. With **Remember master passwords** on (the default), the password is saved encrypted with Windows
   DPAPI for your Windows account (`%AppData%\AuthTool\credentials.dat`). After that the databases open
   with no prompt, including after a restart.
3. If AuthTool locks (the optional idle timer, the optional "lock when Windows locks", or the Lock
   button), reopening it asks for **Windows Hello** (fingerprint, face or PIN) instead of the password.
   If Hello isn't set up, it asks for the master password.
4. **Forget saved** in Settings deletes the saved passwords.

Be aware that DPAPI ties the saved passwords to your Windows account. Malware running as you could
decrypt them, the same as with browser-saved passwords. The Windows Hello prompt protects against
someone at your unlocked PC, not against malware. If you want neither, turn off **Remember master
passwords** and type the password each time it locks.

The clipboard is cleared after 20 seconds by default (only if it still holds what AuthTool put there).
Copied secrets are marked so they stay out of Windows clipboard history (Win+V) and cloud clipboard sync.

## Building

Requires the .NET 10 SDK.

```powershell
dotnet test tests/AuthTool.Tests
dotnet run --project src/AuthTool
# Single-file build:
dotnet publish src/AuthTool -c Release -r win-x64 --self-contained -p:PublishSingleFile=true -o publish
```

## Layout

- `src/KeePassLib` - official KeePassLib 2.57.1 source, built for .NET 10. See `README-PORT.md` for the
  small, marked changes.
- `src/AuthTool.Core` - TOTP, import parsers, KeePass database access. No UI; tested on any OS.
- `src/AuthTool` - the WPF tray app.
- `tests/AuthTool.Tests` - RFC 6238 vectors, import formats, real `.kdbx` round trips.

## Licence

KeePassLib is GPL-2.0-or-later, so this app as a whole is distributed under GPL-2.0-or-later too.
