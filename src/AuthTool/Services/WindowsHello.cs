using Windows.Security.Credentials.UI;

namespace AuthTool.Services;

/// <summary>Asks for fingerprint, face or PIN through Windows Hello.</summary>
internal static class WindowsHello
{
    public static async Task<bool> IsAvailableAsync()
    {
        try { return await UserConsentVerifier.CheckAvailabilityAsync() == UserConsentVerifierAvailability.Available; }
        catch (Exception) { return false; }
    }

    public enum Result { Verified, Cancelled, Unavailable }

    public static async Task<Result> VerifyAsync(IntPtr ownerHwnd, string message)
    {
        try
        {
            var r = ownerHwnd != IntPtr.Zero
                ? await UserConsentVerifierInterop.RequestVerificationForWindowAsync(ownerHwnd, message)
                : await UserConsentVerifier.RequestVerificationAsync(message);
            return r switch
            {
                UserConsentVerificationResult.Verified => Result.Verified,
                UserConsentVerificationResult.DeviceNotPresent or UserConsentVerificationResult.NotConfiguredForUser
                    or UserConsentVerificationResult.DisabledByPolicy => Result.Unavailable,
                _ => Result.Cancelled,
            };
        }
        catch (Exception) { return Result.Unavailable; }
    }
}
