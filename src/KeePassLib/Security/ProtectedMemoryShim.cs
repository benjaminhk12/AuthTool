/*
  AuthTool: .NET (Core) has no System.Security.Cryptography.ProtectedMemory.
  This shim provides the same API on Windows via CryptProtectMemory /
  CryptUnprotectMemory (what .NET Framework used internally), so
  KeePassLib keeps protecting in-memory secrets with DPAPI. On other
  platforms it throws, and KeePassLib falls back to its ChaCha20 scheme.
*/

using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace KeePassLib.Security
{
	internal enum MemoryProtectionScope
	{
		SameProcess = 0,
		CrossProcess = 1,
		SameLogon = 2
	}

	internal static class ProtectedMemory
	{
		[DllImport("Crypt32.dll", SetLastError = true)]
		[return: MarshalAs(UnmanagedType.Bool)]
		private static extern bool CryptProtectMemory(byte[] pData, uint cbData, uint dwFlags);

		[DllImport("Crypt32.dll", SetLastError = true)]
		[return: MarshalAs(UnmanagedType.Bool)]
		private static extern bool CryptUnprotectMemory(byte[] pData, uint cbData, uint dwFlags);

		public static void Protect(byte[] userData, MemoryProtectionScope scope)
		{
			Check(userData);
			if(!CryptProtectMemory(userData, (uint)userData.Length, (uint)scope))
				throw new Win32Exception(Marshal.GetLastWin32Error());
		}

		public static void Unprotect(byte[] encryptedData, MemoryProtectionScope scope)
		{
			Check(encryptedData);
			if(!CryptUnprotectMemory(encryptedData, (uint)encryptedData.Length, (uint)scope))
				throw new Win32Exception(Marshal.GetLastWin32Error());
		}

		private static void Check(byte[] pb)
		{
			if(pb == null) throw new ArgumentNullException("pb");
			if(!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
			if((pb.Length % 16) != 0) throw new CryptographicLengthException();
		}

		private sealed class CryptographicLengthException : ArgumentException
		{
			public CryptographicLengthException() :
				base("Data length must be a multiple of 16 bytes.") { }
		}
	}
}
