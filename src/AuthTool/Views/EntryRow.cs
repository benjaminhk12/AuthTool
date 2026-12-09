using System.ComponentModel;
using System.Runtime.CompilerServices;
using AuthTool.Core.Otp;
using AuthTool.Core.Vault;

namespace AuthTool.Views;

/// <summary>One row in the picker, with a live 2FA code.</summary>
public sealed class EntryRow(VaultEntry entry) : INotifyPropertyChanged
{
    private string _code = "";
    private int _remaining;

    public VaultEntry Entry { get; } = entry;
    public string Title => Entry.Title;
    public string Subtitle => Entry.Subtitle;
    public bool HasPassword => Entry.HasPassword;
    public bool HasOtp => Entry.HasOtp;
    public bool HasUserName => Entry.UserName.Length > 0;
    public string Initial => Title.Length > 0 ? char.ToUpperInvariant(Title[0]).ToString() : "?";

    public string Code { get => _code; private set => Set(ref _code, value); }
    public int Remaining { get => _remaining; private set { if (Set(ref _remaining, value)) OnChanged(nameof(Progress)); } }
    public double Progress => Entry.Otp is { } o ? (double)Remaining / o.Period : 0;
    public bool ExpiringSoon => Remaining <= 5;

    public void Tick(DateTimeOffset now)
    {
        if (Entry.Otp is not { } otp) return;
        try
        {
            Code = Totp.Format(otp.Generate(now));
            Remaining = otp.SecondsRemaining(now);
            OnChanged(nameof(ExpiringSoon));
        }
        catch (Exception) { Code = "error"; }
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    private bool Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return false;
        field = value;
        OnChanged(name!);
        return true;
    }

    private void OnChanged(string name) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}
