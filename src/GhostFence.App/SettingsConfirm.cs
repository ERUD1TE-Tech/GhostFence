using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;

namespace GhostFence.App;

/// <summary>
/// The confirm step for a change that lowers protection, in the way the decision window does it: what will happen in plain sentences, a button that says
/// what it does, and Cancel holds the focus. Esc cancels. Nothing is sent before Confirm.
/// </summary>
internal sealed class SettingsConfirm : Window
{
    private SettingsConfirm(string title, IReadOnlyList<string> lines, string confirmLabel)
    {
        Title = "GhostFence";
        Width = 500;
        Look.Frame(this);
        Look.KeepFocus(this);
        SetResourceReference(FontFamilyProperty, "Sans");
        System.Windows.Media.TextOptions.SetTextFormattingMode(this, System.Windows.Media.TextFormattingMode.Display);
        SizeToContent = SizeToContent.Height;
        MaxHeight = 640;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        ResizeMode = ResizeMode.NoResize;
        FontSize = 14;
        SetResourceReference(BackgroundProperty, "Bg");
        SetResourceReference(ForegroundProperty, "Text");
        AutomationProperties.SetName(this, "GhostFence settings: " + title);

        var body = new StackPanel { Margin = new Thickness(24) };
        body.Children.Add(new TextBlock { Text = title, FontSize = 24, FontWeight = FontWeights.SemiBold, FontFamily = (System.Windows.Media.FontFamily)Application.Current.Resources["Display"], Margin = new Thickness(0, 0, 0, 12) });
        foreach (var l in lines) body.Children.Add(new TextBlock { Text = l, Margin = new Thickness(0, 0, 0, 8) });

        var yes = new Button { Content = confirmLabel, Margin = new Thickness(0, 0, 8, 0), Style = (Style)Application.Current.Resources["Primary"] };
        yes.Click += (_, _) => DialogResult = true;
        var no = new Button { Content = "Cancel" };
        AutomationProperties.SetHelpText(no, "Close this window. Nothing is changed.");
        no.Click += (_, _) => DialogResult = false;
        var row = new WrapPanel { Margin = new Thickness(0, 12, 0, 0), HorizontalAlignment = HorizontalAlignment.Right };
        row.Children.Add(yes);
        row.Children.Add(no);
        body.Children.Add(row);
        Content = new ScrollViewer { Content = body, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        PreviewKeyDown += (_, e) => { if (e.Key == Key.Escape) { DialogResult = false; e.Handled = true; } };
        Loaded += (_, _) => no.Focus();   // the safe answer holds the focus, as in the decision window
    }

    public static bool Ask(Window owner, string title, IReadOnlyList<string> lines, string confirmLabel) =>
        new SettingsConfirm(title, lines, confirmLabel) { Owner = owner }.ShowDialog() == true;
}
