using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using AuthTool.Core.Vault;

namespace AuthTool.Services;

/// <summary>
/// AuthTool's Windows Hello key (WinRT KeyCredentialManager): an RSA key Windows keeps for this user, in the
/// TPM where there is one, that signs only after fingerprint, face or PIN. Called through COM directly, like
/// <see cref="WindowsHello"/>, to keep the exe small.
/// </summary>
internal sealed class HelloKey : IHelloSigner
{
    private const string ManagerClass = "Windows.Security.Credentials.KeyCredentialManager";
    private const string BufferClass = "Windows.Security.Cryptography.CryptographicBuffer";
    private static readonly Guid IidManagerStatics = new("6AAC468B-0EF1-4CE0-8290-4106DA6A63B5"); // IKeyCredentialManagerStatics
    private static readonly Guid IidBufferStatics = new("320B7E22-3CB0-4CDF-8663-1D28910065EB");  // ICryptographicBufferStatics
    private static readonly Guid IidAsyncInfo = new("00000036-0000-0000-C000-000000000046");

    // KeyCredentialStatus values.
    private const int Success = 0, NotFound = 2, UserCanceled = 3, UserPrefersPassword = 4;
    private const int ReplaceExisting = 0; // KeyCredentialCreationOption.

    private readonly string _name;

    public HelloKey()
    {
        // Demo copies (AUTHTOOL_DATA_DIR) get their own key, so they never touch the real one.
        _name = AppSettings.IsDemo
            ? "AuthTool-demo-" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(AppSettings.Folder.ToUpperInvariant())))[..12]
            : "AuthTool";
    }

    public async Task<HelloSignResult> SignAsync(byte[] data, bool create)
    {
        AllowSetForegroundWindow(-1); // The prompt runs in another process: let it come to the front.
        IntPtr credential = IntPtr.Zero;
        try
        {
            // Create (asks for the gesture) or open (no prompt) the key.
            IntPtr retrieval = await AwaitObject(create ? StartCreate(_name) : StartOpen(_name), bringPromptForward: create);
            try
            {
                int status = GetInt(retrieval, 7);
                if (status != Success) return new(Map(status));
                credential = GetObject(retrieval, 6);
            }
            finally { Marshal.Release(retrieval); }

            // Sign: Windows asks for fingerprint, face or PIN.
            IntPtr buffer = CreateBuffer(data);
            IntPtr result;
            try { result = await AwaitObject(StartSign(credential, buffer), bringPromptForward: true); }
            finally { Marshal.Release(buffer); }
            try
            {
                int status = GetInt(result, 7);
                if (status != Success) return new(Map(status));
                IntPtr sigBuffer = GetObject(result, 6);
                try { return new(HelloSignStatus.Signed, ReadBuffer(sigBuffer)); }
                finally { Marshal.Release(sigBuffer); }
            }
            finally { Marshal.Release(result); }
        }
        catch (OperationCanceledException) { return new(HelloSignStatus.Cancelled); }
        catch (Exception) { return new(HelloSignStatus.Unavailable); }
        finally { if (credential != IntPtr.Zero) Marshal.Release(credential); }
    }

    public async Task DeleteKeyAsync()
    {
        IntPtr op = StartDelete(_name);
        await WaitDone(op, false);
        Marshal.Release(op);
    }

    private static HelloSignStatus Map(int status) => status switch
    {
        NotFound => HelloSignStatus.KeyMissing,
        UserCanceled or UserPrefersPassword => HelloSignStatus.Cancelled,
        _ => HelloSignStatus.Unavailable,
    };

    // IKeyCredentialManagerStatics: IsSupportedAsync 6, RenewAttestationAsync 7, RequestCreateAsync 8, OpenAsync 9, DeleteAsync 10.
    private static unsafe IntPtr StartCreate(string name) => WithFactory(ManagerClass, IidManagerStatics, f =>
        WithHString(name, h => { IntPtr o; Check(((delegate* unmanaged[Stdcall]<IntPtr, IntPtr, int, IntPtr*, int>)VTable(f)[8])(f, h, ReplaceExisting, &o)); return o; }));

    private static unsafe IntPtr StartOpen(string name) => WithFactory(ManagerClass, IidManagerStatics, f =>
        WithHString(name, h => { IntPtr o; Check(((delegate* unmanaged[Stdcall]<IntPtr, IntPtr, IntPtr*, int>)VTable(f)[9])(f, h, &o)); return o; }));

    private static unsafe IntPtr StartDelete(string name) => WithFactory(ManagerClass, IidManagerStatics, f =>
        WithHString(name, h => { IntPtr o; Check(((delegate* unmanaged[Stdcall]<IntPtr, IntPtr, IntPtr*, int>)VTable(f)[10])(f, h, &o)); return o; }));

    // IKeyCredential: get_Name 6, RetrievePublicKey 7 and 8, RequestSignAsync 9.
    private static unsafe IntPtr StartSign(IntPtr credential, IntPtr buffer)
    {
        IntPtr o;
        Check(((delegate* unmanaged[Stdcall]<IntPtr, IntPtr, IntPtr*, int>)VTable(credential)[9])(credential, buffer, &o));
        return o;
    }

    // ICryptographicBufferStatics: CreateFromByteArray 9, CopyToByteArray 10.
    private static unsafe IntPtr CreateBuffer(byte[] data) => WithFactory(BufferClass, IidBufferStatics, f =>
    {
        IntPtr o;
        fixed (byte* p = data)
            Check(((delegate* unmanaged[Stdcall]<IntPtr, uint, byte*, IntPtr*, int>)VTable(f)[9])(f, (uint)data.Length, p, &o));
        return o;
    });

    private static unsafe byte[] ReadBuffer(IntPtr buffer) => WithFactory(BufferClass, IidBufferStatics, f =>
    {
        uint length; byte* p;
        Check(((delegate* unmanaged[Stdcall]<IntPtr, IntPtr, uint*, byte**, int>)VTable(f)[10])(f, buffer, &length, &p));
        try { return new ReadOnlySpan<byte>(p, (int)length).ToArray(); }
        finally { Marshal.FreeCoTaskMem((IntPtr)p); }
    });

    /// <summary>Waits for an IAsyncOperation whose result is an object, returns it and releases the operation.</summary>
    private async Task<IntPtr> AwaitObject(IntPtr op, bool bringPromptForward)
    {
        try
        {
            await WaitDone(op, bringPromptForward);
            return GetObject(op, 8); // IAsyncOperation<T>::GetResults.
        }
        finally { Marshal.Release(op); }
    }

    private async Task WaitDone(IntPtr op, bool bringPromptForward)
    {
        Guid iid = IidAsyncInfo;
        Check(Marshal.QueryInterface(op, in iid, out IntPtr info));
        try
        {
            bool inFront = false;
            for (int i = 0; ; i++)
            {
                int status = GetInt(info, 7); // IAsyncInfo::get_Status.
                if (status == 1) return;
                if (status != 0) throw new OperationCanceledException();
                // A desktop app's Hello prompt can open behind other windows; bring it forward while it appears.
                if (bringPromptForward && !inFront && i < 200) inFront = BringPromptForward(); // Up to 10 s, once.
                await Task.Delay(50);
            }
        }
        finally { Marshal.Release(info); }
    }

    /// <summary>
    /// The prompt has no owner window here, so it can open behind AuthTool's always-on-top popup. Put it on
    /// top and in front.
    /// </summary>
    private static bool BringPromptForward()
    {
        IntPtr prompt = FindWindow("Credential Dialog Xaml Host", null);
        if (prompt == IntPtr.Zero)
        {
            foreach (var p in System.Diagnostics.Process.GetProcessesByName("CredentialUIBroker"))
            {
                if (p.MainWindowHandle != IntPtr.Zero) prompt = p.MainWindowHandle;
                p.Dispose();
            }
        }
        if (prompt == IntPtr.Zero) return false;
        SetWindowPos(prompt, new IntPtr(-1), 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0010); // HWND_TOPMOST; no move, size or activate.
        if (GetForegroundWindow() != prompt) SetForegroundWindow(prompt);
        return GetForegroundWindow() == prompt;
    }

    private static unsafe int GetInt(IntPtr obj, int slot)
    {
        int value;
        Check(((delegate* unmanaged[Stdcall]<IntPtr, int*, int>)VTable(obj)[slot])(obj, &value));
        return value;
    }

    private static unsafe IntPtr GetObject(IntPtr obj, int slot)
    {
        IntPtr value;
        Check(((delegate* unmanaged[Stdcall]<IntPtr, IntPtr*, int>)VTable(obj)[slot])(obj, &value));
        return value;
    }

    private static T WithFactory<T>(string className, Guid iid, Func<IntPtr, T> use) => WithHString(className, name =>
    {
        Check(RoGetActivationFactory(name, in iid, out IntPtr factory));
        try { return use(factory); }
        finally { Marshal.Release(factory); }
    });

    private static T WithHString<T>(string s, Func<IntPtr, T> use)
    {
        Check(WindowsCreateString(s, s.Length, out IntPtr h));
        try { return use(h); }
        finally { WindowsDeleteString(h); }
    }

    private static unsafe IntPtr* VTable(IntPtr comObject) => *(IntPtr**)comObject;

    private static void Check(int hr) { if (hr < 0) Marshal.ThrowExceptionForHR(hr); }

    [DllImport("combase.dll", PreserveSig = true)]
    private static extern int RoGetActivationFactory(IntPtr activatableClassId, in Guid iid, out IntPtr factory);

    [DllImport("combase.dll", PreserveSig = true, CharSet = CharSet.Unicode)]
    private static extern int WindowsCreateString(string sourceString, int length, out IntPtr hstring);

    [DllImport("combase.dll", PreserveSig = true)]
    private static extern int WindowsDeleteString(IntPtr hstring);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr FindWindow(string? className, string? windowName);

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hwnd);

    [DllImport("user32.dll")]
    private static extern bool AllowSetForegroundWindow(int processId);

    [DllImport("user32.dll")]
    private static extern bool SetWindowPos(IntPtr hwnd, IntPtr insertAfter, int x, int y, int cx, int cy, uint flags);
}
