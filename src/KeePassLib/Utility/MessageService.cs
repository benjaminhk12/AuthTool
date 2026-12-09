/*
  AuthTool: replacement for KeePassLib's Utility/MessageService.cs.
  The original shows Windows Forms message boxes; this app has its own UI,
  so only the members KeePassLib itself uses are kept, and messages are
  raised as an event for the host application to display.
*/

using System;

namespace KeePassLib.Utility
{
	public static class MessageService
	{
		public static event Action<string> MessageShowing;

		public static string NewLine
		{
			get { return Environment.NewLine; }
		}

		public static string NewParagraph
		{
			get { return (Environment.NewLine + Environment.NewLine); }
		}

		public static void ShowInfo(params object[] vLines)
		{
			Raise(vLines);
		}

		public static void ShowWarning(params object[] vLines)
		{
			Raise(vLines);
		}

		private static void Raise(object[] vLines)
		{
			Action<string> h = MessageShowing;
			if(h == null || vLines == null) return;
			h(string.Join(NewParagraph, Array.ConvertAll(vLines,
				o => (o == null) ? string.Empty : o.ToString())));
		}
	}
}
