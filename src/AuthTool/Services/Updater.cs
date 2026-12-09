using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AuthTool.Services;

/// <summary>
/// Updates from the GitHub releases of benjaminhk12/AuthTool. A release carries AuthTool.exe and
/// AuthTool.exe.sha256. The download must match the checksum, and if this copy is code-signed the new one
/// must be validly signed by the same publisher. The new exe then installs itself ("--install").
/// </summary>
internal static class Updater
{
    public const string Repo = "benjaminhk12/AuthTool";
    public const string ExeAsset = "AuthTool.exe", ShaAsset = "AuthTool.exe.sha256";
    public static string ReleasesPage => $"https://github.com/{Repo}/releases";

    public sealed record Release(Version Version, string Tag, string Notes, string ExeUrl, string? ShaUrl, string PageUrl)
    {
        public string VersionText => $"{Version.Major}.{Version.Minor}.{Version.Build}";
    }

    public const string NotesAsset = "AuthTool.notes.txt";

    private static readonly HttpClient Http = CreateClient(followRedirects: true);

    // For reading where /releases/latest points, without following it.
    private static readonly HttpClient NoRedirect = CreateClient(followRedirects: false);

    private static HttpClient CreateClient(bool followRedirects)
    {
        var c = new HttpClient(new HttpClientHandler { AllowAutoRedirect = followRedirects }) { Timeout = TimeSpan.FromMinutes(2) };
        c.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("AuthTool", Installer.CurrentVersionText));
        return c;
    }

    /// <summary>
    /// The latest release if it's newer than this copy, otherwise null. Uses github.com's own
    /// "releases/latest" redirect rather than GitHub's API, which allows only 60 anonymous calls an hour per
    /// internet connection (shared by a whole office).
    /// </summary>
    public static async Task<Release?> CheckAsync()
    {
        using var req = new HttpRequestMessage(HttpMethod.Head, $"https://github.com/{Repo}/releases/latest");
        using var resp = await NoRedirect.SendAsync(req);
        if (resp.StatusCode == System.Net.HttpStatusCode.NotFound) return null; // No releases yet (or the repo is private).
        if ((int)resp.StatusCode is 403 or 429) throw new HttpRequestException("GitHub is busy right now. Try again later.");
        if ((int)resp.StatusCode is < 300 or > 399 || resp.Headers.Location is not { } location) return null;

        // e.g. https://github.com/benjaminhk12/AuthTool/releases/tag/v0.2.2
        string tag = Uri.UnescapeDataString(location.ToString().TrimEnd('/').Split('/')[^1]);
        if (!Version.TryParse(tag.TrimStart('v', 'V'), out var version) || Normalize(version) <= Normalize(Installer.CurrentVersion))
            return null;

        string download = $"https://github.com/{Repo}/releases/download/{Uri.EscapeDataString(tag)}/";
        string notes = "";
        try
        {
            using var n = await Http.GetAsync(download + NotesAsset);
            if (n.IsSuccessStatusCode) notes = (await n.Content.ReadAsStringAsync()).Trim();
        }
        catch (HttpRequestException) { } // Notes are optional (older releases have none).
        return new Release(Normalize(version), tag, notes, download + ExeAsset, download + ShaAsset,
            $"https://github.com/{Repo}/releases/tag/{Uri.EscapeDataString(tag)}");
    }

    /// <summary>Downloads and checks the new exe. Returns its path, or throws with a reason to show.</summary>
    public static async Task<string> DownloadAsync(Release r)
    {
        if (r.ShaUrl == null) throw new InvalidOperationException("This release has no checksum, so it can't be checked. Download it from GitHub instead.");
        string expected = (await Http.GetStringAsync(r.ShaUrl)).Trim().Split(' ', '\t', '\n', '\r')[0].ToLowerInvariant();

        string dir = Path.Combine(Path.GetTempPath(), "AuthTool-update");
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, $"AuthTool-{r.VersionText}.exe");
        await using (var src = await Http.GetStreamAsync(r.ExeUrl))
        await using (var dst = File.Create(path))
            await src.CopyToAsync(dst);

        string actual;
        await using (var f = File.OpenRead(path)) actual = Convert.ToHexStringLower(await SHA256.HashDataAsync(f));
        if (actual != expected)
        {
            File.Delete(path);
            throw new InvalidDataException("The download didn't match its checksum, so it wasn't installed.");
        }
        CheckSignature(path);
        return path;
    }

    /// <summary>Starts the new exe, which replaces this one and restarts AuthTool. The caller then exits.</summary>
    public static void Apply(string downloadedExe) =>
        Process.Start(new ProcessStartInfo(downloadedExe, $"{Installer.InstallArg} --update") { UseShellExecute = true });

    /// <summary>
    /// Once AuthTool is code-signed, an update must be validly signed by the same publisher, so a
    /// compromised GitHub account alone can't push a different program.
    /// </summary>
    private static void CheckSignature(string newExe)
    {
        if (SignerOf(Environment.ProcessPath!) is not { } current) return; // This copy isn't signed (yet).
        var next = SignerOf(newExe);
        if (next == null || !string.Equals(next.Subject, current.Subject, StringComparison.Ordinal) || !IsTrusted(newExe))
        {
            File.Delete(newExe);
            throw new InvalidDataException("The update isn't signed by the same publisher as this copy, so it wasn't installed.");
        }
    }

    private static X509Certificate2? SignerOf(string file)
    {
        // CreateFromSignedFile is the only .NET way to read an exe's Authenticode signer; X509CertificateLoader
        // (the suggested replacement) can't read signed files.
#pragma warning disable SYSLIB0057
        try { return X509CertificateLoader.LoadCertificate(X509Certificate.CreateFromSignedFile(file).GetRawCertData()); }
#pragma warning restore SYSLIB0057
        catch (CryptographicException) { return null; } // Not signed.
    }

    private static Version Normalize(Version v) => new(v.Major, v.Minor, Math.Max(v.Build, 0));

    // ----- WinVerifyTrust: is the file's Authenticode signature valid and trusted? -----

    private static bool IsTrusted(string file)
    {
        var fileInfo = new WinTrustFileInfo { cbStruct = (uint)Marshal.SizeOf<WinTrustFileInfo>(), pcwszFilePath = file };
        IntPtr pFile = Marshal.AllocHGlobal(Marshal.SizeOf<WinTrustFileInfo>());
        try
        {
            Marshal.StructureToPtr(fileInfo, pFile, false);
            var data = new WinTrustData
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustData>(),
                dwUIChoice = 2,          // WTD_UI_NONE
                fdwRevocationChecks = 0, // WTD_REVOKE_NONE (works offline)
                dwUnionChoice = 1,       // WTD_CHOICE_FILE
                pFile = pFile,
                dwStateAction = 0,
            };
            Guid action = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"); // WINTRUST_ACTION_GENERIC_VERIFY_V2
            return WinVerifyTrust(IntPtr.Zero, ref action, ref data) == 0;
        }
        finally { Marshal.FreeHGlobal(pFile); }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WinTrustFileInfo
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustData
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WinTrustData data);
}
