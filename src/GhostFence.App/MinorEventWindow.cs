using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using GhostFence.Client;
using GhostFence.Safety;

namespace GhostFence.App;

/// <summary>Everything GhostFence recorded about one kind of minor event: what it is, what it usually means, which program and which parent, how often, when. Read-only.</summary>
internal sealed class MinorEventWindow : Window
{
    public MinorEventWindow(SeenGroup g)
    {
        Title = "GhostFence";
        Width = 640; Height = 620; MinWidth = 480; MinHeight = 360;
        Look.Frame(this);
        Look.KeepFocus(this);
        System.Windows.Automation.AutomationProperties.SetName(this, "Details of minor event: " + g.Title);
        SetResourceReference(FontFamilyProperty, "Sans");
        FontSize = 14;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        SetResourceReference(BackgroundProperty, "Bg");
        SetResourceReference(ForegroundProperty, "Text");
        PreviewKeyDown += (_, e) => { if (e.Key == System.Windows.Input.Key.Escape) Close(); };

        var body = new StackPanel { Margin = new Thickness(24, 20, 24, 16) };
        var head = Text(g.Title, 22, bold: true);
        head.FontFamily = (System.Windows.Media.FontFamily)Application.Current.Resources["Display"];
        body.Children.Add(head);
        body.Children.Add(Text(g.Count == 1 ? "Happened once." : $"Happened {g.Count:N0} times.", quiet: true, margin: 12));

        if (g.Meaning is { Length: > 0 }) { body.Children.Add(Section("What this means")); body.Children.Add(Text(g.Meaning)); }
        body.Children.Add(Section("Details"));
        void Row(string label, string? value) { if (!string.IsNullOrWhiteSpace(value)) body.Children.Add(Fact(label, Display.Detail(value, 1200))); }
        Row("Program", g.Program);
        Row("Started by", g.StartedBy);
        Row("Account", g.User);
        Row("What was recorded", g.Detail);
        foreach (var line in (g.Extra ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries))
            if (line.IndexOf(": ", StringComparison.Ordinal) is > 0 and var i) Row(line[..i], line[(i + 2)..]);
        Row("First time", Stamp(g.FirstTs));
        if (g.Count > 1) Row("Latest", Stamp(g.LastTs));

        var bar = new WrapPanel { Margin = new Thickness(24, 12, 24, 16), HorizontalAlignment = HorizontalAlignment.Right };
        if (g.Program is { } p && Look.IsLocalFile(p) && File.Exists(p))
            bar.Children.Add(Tool("Open folder", () => Process.Start("explorer.exe", $"/select,\"{p}\"")));
        bar.Children.Add(Tool("Close", Close));
        var dock = new DockPanel();
        DockPanel.SetDock(bar, Dock.Bottom);
        dock.Children.Add(bar);
        dock.Children.Add(new ScrollViewer { Content = body, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        Content = dock;
    }

    private static string Stamp(string iso) => DateTime.TryParse(iso, null, System.Globalization.DateTimeStyles.RoundtripKind, out var t) ? t.ToLocalTime().ToString("MMM d, yyyy, h:mm tt") : iso;

    private TextBlock Text(string s, double size = 14, bool bold = false, bool quiet = false, double margin = 4)
    {
        var t = new TextBlock { Text = s, FontSize = size, FontWeight = bold ? FontWeights.SemiBold : FontWeights.Normal, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, margin) };
        if (quiet) t.SetResourceReference(TextBlock.ForegroundProperty, "Text2");
        return t;
    }

    private TextBlock Section(string s) { var t = Text(s, 16, bold: true, margin: 6); t.Margin = new Thickness(0, 16, 0, 6); return t; }

    private UIElement Fact(string label, string value)
    {
        var g = new Grid { Margin = new Thickness(0, 0, 0, 8) };
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(130) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var l = Text(label, quiet: true); Grid.SetColumn(l, 0);
        var v = new TextBox { Text = value, IsReadOnly = true, TextWrapping = TextWrapping.Wrap, BorderThickness = new Thickness(0), Background = System.Windows.Media.Brushes.Transparent };
        v.SetResourceReference(TextBox.ForegroundProperty, "Text");
        Grid.SetColumn(v, 1);
        g.Children.Add(l); g.Children.Add(v);
        return g;
    }

    private static Button Tool(string label, Action run)
    {
        var b = new Button { Content = label, Margin = new Thickness(8, 0, 0, 0) };
        b.Click += (_, _) => run();
        return b;
    }
}