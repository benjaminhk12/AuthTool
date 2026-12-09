using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;

namespace AuthTool.Views;

/// <summary>
/// The eye button in the PasswordField style. While it is on, a plain text box inside the template shows the
/// password and takes the typing, kept in step with the PasswordBox, so the box's own Password, KeyDown handlers
/// and Clear() keep working. It turns itself off when the box is hidden, so a password is never shown on reopen.
/// </summary>
public static class PasswordReveal
{
    public static readonly DependencyProperty EnabledProperty = DependencyProperty.RegisterAttached(
        "Enabled", typeof(bool), typeof(PasswordReveal), new PropertyMetadata(false, OnEnabledChanged));

    public static bool GetEnabled(DependencyObject o) => (bool)o.GetValue(EnabledProperty);
    public static void SetEnabled(DependencyObject o, bool value) => o.SetValue(EnabledProperty, value);

    private static void OnEnabledChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is not PasswordBox box || e.NewValue is not true) return;
        box.Loaded += (_, _) => Wire(box);
        if (box.IsLoaded) Wire(box);
    }

    private static readonly DependencyProperty WiredProperty = DependencyProperty.RegisterAttached(
        "Wired", typeof(bool), typeof(PasswordReveal));

    private static void Wire(PasswordBox box)
    {
        box.ApplyTemplate();
        if ((bool)box.GetValue(WiredProperty)) return;
        if (box.Template?.FindName("plain", box) is not TextBox plain ||
            box.Template.FindName("eye", box) is not ToggleButton eye ||
            box.Template.FindName("PART_ContentHost", box) is not FrameworkElement dots) return;
        box.SetValue(WiredProperty, true);

        eye.Checked += (_, _) =>
        {
            plain.Text = box.Password;
            plain.Visibility = Visibility.Visible;
            dots.Visibility = Visibility.Hidden;
            plain.CaretIndex = plain.Text.Length;
            plain.Focus();
        };
        eye.Unchecked += (_, _) =>
        {
            // Move focus back before the text box goes, or the window loses focus (and the picker closes).
            if (plain.IsKeyboardFocusWithin) box.Focus();
            dots.Visibility = Visibility.Visible;
            plain.Visibility = Visibility.Collapsed;
            plain.Clear();
        };
        plain.TextChanged += (_, _) =>
        {
            if (eye.IsChecked == true && box.Password != plain.Text) box.Password = plain.Text;
        };
        box.PasswordChanged += (_, _) =>
        {
            if (eye.IsChecked == true && plain.Text != box.Password)
            {
                plain.Text = box.Password;
                plain.CaretIndex = plain.Text.Length;
            }
        };
        // Focusing the box while revealed (e.g. the picker reopening on it) puts the caret in the visible text.
        box.GotKeyboardFocus += (_, e) => { if (eye.IsChecked == true && e.NewFocus == box) plain.Focus(); };
        box.IsVisibleChanged += (_, e) => { if (e.NewValue is false) eye.IsChecked = false; };
    }
}
