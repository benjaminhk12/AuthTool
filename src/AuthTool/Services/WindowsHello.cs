using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace AuthTool.Services;

/// <summary>
/// Asks for fingerprint, face or PIN through Windows Hello (WinRT UserConsentVerifier).
/// Called through COM directly rather than through the Windows SDK projection, which would add
/// a 24 MB DLL to the app for these two calls.
/// </summary>
internal static class WindowsHello
{
    public enum Result { Verified, Cancelled, Unavailable }

    private const string ClassName = "Windows.Security.Credentials.UI.UserConsentVerifier";
    private static readonly Guid IidStatics = new("AF4F3F91-564C-4DDC-B8B5-973447627C65");  // IUserConsentVerifierStatics
    private static readonly Guid IidInterop = new("39E050C3-4E74-441A-8DC0-B81104DF949C");  // IUserConsentVerifierInterop
    private static readonly Guid IidAsyncInfo = new("00000036-0000-0000-C000-000000000046"); // IAsyncInfo

    // IAsyncOperation<UserConsentVerificationResult>, derived the way WinRT derives generic interface ids.
    private static readonly Guid IidAsyncVerificationResult = ParameterizedIid(
        "pinterface({9fc2b0bb-e446-44e2-aa61-9cab8f636af2};enum(Windows.Security.Credentials.UI.UserConsentVerificationResult;i4))");

    // UserConsentVerifierAvailability.Available and UserConsentVerificationResult values.
    private const int Available = 0;
    private const int Verified = 0, DeviceNotPresent = 1, NotConfiguredForUser = 2, DisabledByPolicy = 3;

    public static async Task<bool> IsAvailableAsync()
    {
        try
        {
            return await AwaitResult(StartCheckAvailability()) == Available;
        }
        catch (Exception) { return false; }
    }

    public static async Task<Result> VerifyAsync(IntPtr ownerHwnd, string message)
    {
        try
        {
            return await AwaitResult(StartVerification(ownerHwnd, message)) switch
            {
                Verified => Result.Verified,
                DeviceNotPresent or NotConfiguredForUser or DisabledByPolicy => Result.Unavailable,
                _ => Result.Cancelled,
            };
        }
        catch (Exception) { return Result.Unavailable; }
    }

    private static unsafe IntPtr StartCheckAvailability() => WithFactory(IidStatics, f =>
    {
        IntPtr o;
        // IUserConsentVerifierStatics::CheckAvailabilityAsync (slot 6, after IUnknown and IInspectable).
        Check(((delegate* unmanaged[Stdcall]<IntPtr, IntPtr*, int>)VTable(f)[6])(f, &o));
        return o;
    });

    private static unsafe IntPtr StartVerification(IntPtr ownerHwnd, string message) => WithFactory(IidInterop, f =>
    {
        IntPtr text = CreateHString(message);
        try
        {
            IntPtr o;
            Guid riid = IidAsyncVerificationResult;
            // IUserConsentVerifierInterop::RequestVerificationForWindowAsync(hwnd, message, riid, out op).
            Check(((delegate* unmanaged[Stdcall]<IntPtr, IntPtr, IntPtr, Guid*, IntPtr*, int>)VTable(f)[6])(f, ownerHwnd, text, &riid, &o));
            return o;
        }
        finally { WindowsDeleteString(text); }
    });

    /// <summary>Waits for an IAsyncOperation of an enum (int) and returns its result. Releases the operation.</summary>
    private static async Task<int> AwaitResult(IntPtr op)
    {
        try
        {
            Guid iid = IidAsyncInfo;
            IntPtr info;
            Check(Marshal.QueryInterface(op, in iid, out info));
            try
            {
                while (true)
                {
                    int status = GetStatus(info);
                    if (status == 1) break;                                  // Completed.
                    if (status != 0) throw new OperationCanceledException(); // Canceled or Error.
                    await Task.Delay(100);
                }
            }
            finally { Marshal.Release(info); }
            return GetResults(op);
        }
        finally { Marshal.Release(op); }
    }

    private static unsafe int GetStatus(IntPtr info)
    {
        int status;
        // IAsyncInfo::get_Status (slot 7: get_Id is 6).
        Check(((delegate* unmanaged[Stdcall]<IntPtr, int*, int>)VTable(info)[7])(info, &status));
        return status;
    }

    private static unsafe int GetResults(IntPtr op)
    {
        int result;
        // IAsyncOperation<T>::GetResults (slot 8: put_Completed 6, get_Completed 7).
        Check(((delegate* unmanaged[Stdcall]<IntPtr, int*, int>)VTable(op)[8])(op, &result));
        return result;
    }

    private static T WithFactory<T>(Guid iid, Func<IntPtr, T> use)
    {
        IntPtr name = CreateHString(ClassName);
        try
        {
            Check(RoGetActivationFactory(name, in iid, out IntPtr factory));
            try { return use(factory); }
            finally { Marshal.Release(factory); }
        }
        finally { WindowsDeleteString(name); }
    }

    private static unsafe IntPtr* VTable(IntPtr comObject) => *(IntPtr**)comObject;

    private static IntPtr CreateHString(string s)
    {
        Check(WindowsCreateString(s, s.Length, out IntPtr h));
        return h;
    }

    private static void Check(int hr) { if (hr < 0) Marshal.ThrowExceptionForHR(hr); }

    /// <summary>The WinRT algorithm for generic interface ids: a v5 UUID over the type signature.</summary>
    private static Guid ParameterizedIid(string signature)
    {
        byte[] ns = [0x11, 0xf4, 0x7a, 0xd5, 0x7b, 0x73, 0x42, 0xc0, 0xab, 0xae, 0x87, 0x8b, 0x1e, 0x16, 0xad, 0xee];
        byte[] hash = SHA1.HashData([.. ns, .. Encoding.UTF8.GetBytes(signature)]);
        hash[6] = (byte)((hash[6] & 0x0F) | 0x50);
        hash[8] = (byte)((hash[8] & 0x3F) | 0x80);
        // The hash is big-endian; Guid's byte constructor wants the first three fields little-endian.
        byte[] b = hash[..16];
        Array.Reverse(b, 0, 4); Array.Reverse(b, 4, 2); Array.Reverse(b, 6, 2);
        return new Guid(b);
    }

    [DllImport("combase.dll", PreserveSig = true)]
    private static extern int RoGetActivationFactory(IntPtr activatableClassId, in Guid iid, out IntPtr factory);

    [DllImport("combase.dll", PreserveSig = true, CharSet = CharSet.Unicode)]
    private static extern int WindowsCreateString(string sourceString, int length, out IntPtr hstring);

    [DllImport("combase.dll", PreserveSig = true)]
    private static extern int WindowsDeleteString(IntPtr hstring);
}
