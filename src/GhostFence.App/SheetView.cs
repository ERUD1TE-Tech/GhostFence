using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using GhostFence.Client;
using GhostFence.Safety;

namespace GhostFence.App;

/// <summary>
/// The evidence sheet under an alert's Details: the full path first, then the facts, why it scored, and what to check.
/// Everything comes from the monitor's sheet; nothing is judged here. Text is selectable, every control has a name, and the path is never shortened.
/// </summary>
internal static class SheetView
{
    /// <param name="State">"ready" (switch on and a key saved), "off" or "nokey".</param>
    internal sealed record Reputation(string State, Func<string, Task<Reading<HybridResultInfo>>> Lookup, Func<string, Task<HybridResultInfo?>> Stored);

    public static StackPanel Build(FrameworkElement scope, SheetInfo s, Reputation? reputation = null)
    {
        var root = new StackPanel();
        var quiet = (Style)scope.FindResource("Quiet");
        var mono = (FontFamily)scope.FindResource("Mono");

        TextBox Text(string value, string name, bool monospace = false)
        {
            var box = new TextBox { Text = Display.Detail(value, 32767), IsReadOnly = true, BorderThickness = default, Padding = default, Background = Brushes.Transparent, TextWrapping = TextWrapping.Wrap };
            box.SetResourceReference(Control.ForegroundProperty, "Text");
            if (monospace) { box.FontFamily = mono; box.FontSize = 12.5; }
            AutomationProperties.SetName(box, name);
            return box;
        }
        Button Tool(string label, string name, Action run)
        {
            var b = new Button { Content = label, Margin = new Thickness(0, 0, 8, 0) };
            AutomationProperties.SetName(b, name);
            b.Click += (_, _) => { try { run(); } catch (Exception e) when (e is Win32Exception or COMException or InvalidOperationException) { } };
            return b;
        }
        // Online file check: a quiet button, only when the switch is on and a key is saved; otherwise one plain line. Clicking sends the SHA-256 and nothing else (through the Host).
        StackPanel CheckReputation(string sha, string name)
        {
            var panel = new StackPanel { Margin = new Thickness(0, 8, 0, 0) };
            if (reputation!.State != "ready")
            {
                panel.Children.Add(new TextBlock { Text = reputation.State == "off" ? "Turn on Online file check in Settings" : "Add a Hybrid Analysis key in Settings to check reputation", Style = quiet, TextWrapping = TextWrapping.Wrap });
                return panel;
            }
            var result = new TextBlock { Style = quiet, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 6, 0, 0), Visibility = Visibility.Collapsed, Focusable = true };
            AutomationProperties.SetLiveSetting(result, AutomationLiveSetting.Polite);
            AutomationProperties.SetName(result, "Reputation result for " + name);
            var links = new WrapPanel { Margin = new Thickness(0, 6, 0, 0), Visibility = Visibility.Collapsed };
            var url = HybridView.ReportUrl(sha);
            links.Children.Add(Tool("Open full report", "Open full Hybrid Analysis report for " + name, () => Process.Start(new ProcessStartInfo(url) { UseShellExecute = true })));
            links.Children.Add(Tool("Copy report link", "Copy Hybrid Analysis report link for " + name, () => Clipboard.SetText(url)));
            var check = new Button { Content = "Check reputation", Margin = new Thickness(0, 0, 8, 0), HorizontalAlignment = HorizontalAlignment.Left };
            AutomationProperties.SetName(check, "Check reputation of " + name);
            AutomationProperties.SetHelpText(check, "Looks the file up on Hybrid Analysis. Only its SHA-256 fingerprint is sent, not its name, location or contents.");
            void Show(Reading<HybridResultInfo> r)
            {
                result.Text = Display.Detail(HybridView.Sentence(r), 600);
                result.Visibility = Visibility.Visible;
                var answered = r is { State: ReadingState.Known, Value.Status: "found" or "no_report" };
                links.Visibility = answered ? Visibility.Visible : Visibility.Collapsed;
                if (answered) check.Content = "Check again";
            }
            check.Click += async (_, _) =>
            {
                check.IsEnabled = false;
                (result.Text, result.Visibility) = ("Checking…", Visibility.Visible);
                Show(await reputation.Lookup(sha));   // every click is a live check
                check.IsEnabled = true;
            };
            _ = ShowStored();
            async Task ShowStored()   // opening Details shows the last stored answer and when it was checked; no network call
            {
                if (await reputation.Stored(sha) is { } st && check.IsEnabled && result.Visibility != Visibility.Visible) Show(Reading<HybridResultInfo>.Known(st, DateTime.UtcNow));
            }            panel.Children.Add(check);
            panel.Children.Add(result);
            panel.Children.Add(links);
            return panel;
        }
        TextBlock Heading(string text)
        {
            var h = new TextBlock { Text = text, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 14, 0, 4) };
            AutomationProperties.SetHeadingLevel(h, AutomationHeadingLevel.Level2);
            return h;
        }
        Grid Bullets(IEnumerable<string> lines, bool numbered)
        {
            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(22) });
            g.ColumnDefinitions.Add(new ColumnDefinition());
            var n = 0;
            foreach (var line in lines)
            {
                g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                var mark = new TextBlock { Text = numbered ? $"{++n}." : "•", Margin = new Thickness(0, 0, 0, 3) };
                var text = new TextBlock { Text = Display.Detail(line, 400), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 3) };
                Grid.SetRow(mark, g.RowDefinitions.Count - 1);
                Grid.SetRow(text, g.RowDefinitions.Count - 1);
                Grid.SetColumn(text, 1);
                g.Children.Add(mark);
                g.Children.Add(text);
            }
            return g;
        }

        foreach (var item in s.Items)
        {
            var name = Display.Compact(item.Title, 60);
            var block = new StackPanel { Margin = new Thickness(0, 0, 0, 12) };
            if (item.Path is null || s.Items.Count > 1)
                block.Children.Add(new TextBlock { Text = Display.Detail(item.Title, 200) + (item.Instances > 1 ? $"  ×{item.Instances}" : ""), FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 0, 0, 4) });
            if (item.Path is { } path)
            {
                block.Children.Add(Text(path, "Full path of " + name, monospace: true));
                var bar = new WrapPanel { Margin = new Thickness(0, 8, 0, 0) };
                bar.Children.Add(Tool("Copy path", "Copy path of " + name, () => Clipboard.SetText(path)));
                var why = LocalFile.WhyNot(path);
                if (why is null) bar.Children.Add(Tool("Open folder", "Open folder of " + name, () => Process.Start("explorer.exe", $"/select,\"{path}\"")));
                block.Children.Add(bar);
                if (why is not null) block.Children.Add(new TextBlock { Text = "Open folder is off: " + why + ".", Style = quiet, Margin = new Thickness(0, 4, 0, 0) });
            }
            if (reputation is not null && item.Rows.FirstOrDefault(r => r.Format == "hash" && HybridView.IsSha256(r.Value)) is { } hashRow) block.Children.Add(CheckReputation(hashRow.Value, name));
            if (item.Path is not null && item.Instances > 1 && s.Items.Count == 1)
                block.Children.Add(new TextBlock { Text = $"Named {item.Instances} times in this alert.", Style = quiet, Margin = new Thickness(0, 4, 0, 0) });

            var grid = new Grid { Margin = new Thickness(0, 10, 0, 0) };
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(130) });
            grid.ColumnDefinitions.Add(new ColumnDefinition());
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            foreach (var row in item.Rows)
            {
                grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
                var at = grid.RowDefinitions.Count - 1;
                var label = new TextBlock { Text = row.Label, Style = quiet, Margin = new Thickness(0, 0, 8, 6) };
                var value = Text(row.Format == "time" ? Look.Moment(row.Value) : row.Value, row.Label + " of " + name, row.Format is "mono" or "hash");
                value.Margin = new Thickness(0, 0, 0, 6);
                Grid.SetRow(label, at);
                Grid.SetRow(value, at);
                Grid.SetColumn(value, 1);
                grid.Children.Add(label);
                grid.Children.Add(value);
                if (row.Format == "hash")
                {
                    var copy = Tool("Copy", "Copy SHA-256 of " + name, () => Clipboard.SetText(row.Value));
                    copy.Margin = new Thickness(8, 0, 0, 4);
                    Grid.SetRow(copy, at);
                    Grid.SetColumn(copy, 2);
                    grid.Children.Add(copy);
                }
            }
            block.Children.Add(grid);
            root.Children.Add(block);
        }
        if (s.Omitted > 0) root.Children.Add(new TextBlock { Text = $"{s.Omitted} more targets are in this alert and are not shown here.", Style = quiet, Margin = new Thickness(0, 0, 0, 8) });

        root.Children.Add(Heading("Why it scored this way"));
        root.Children.Add(new TextBlock { Text = Display.Detail(s.Verdict, 100), FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 0, 4) });
        if (s.Drivers.Count > 0) root.Children.Add(Bullets(s.Drivers, numbered: false));
        if (s.Relief.Count > 0)
        {
            root.Children.Add(new TextBlock { Text = "Reasons for less concern", Style = quiet, Margin = new Thickness(0, 6, 0, 2) });
            root.Children.Add(Bullets(s.Relief, numbered: false));
        }
        if (s.Checks.Count > 0)
        {
            root.Children.Add(Heading("What to check"));
            root.Children.Add(Bullets(s.Checks, numbered: true));
        }
        if (s.Note is not null) root.Children.Add(new TextBlock { Text = Display.Detail(s.Note, 200), Style = quiet, Margin = new Thickness(0, 10, 0, 0) });
        var reference = Text(s.Reference, "Reference");
        reference.FontSize = 12;
        reference.Margin = new Thickness(0, 10, 0, 0);
        reference.SetResourceReference(Control.ForegroundProperty, "Text2");
        root.Children.Add(reference);
        return root;
    }
}
