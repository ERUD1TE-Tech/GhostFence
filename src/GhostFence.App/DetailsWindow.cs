using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using GhostFence.Client;
using GhostFence.Safety;

namespace GhostFence.App;

/// <summary>
/// Everything GhostFence can say about one Review item. The first part is what the monitor wrote down; the second is read from the
/// file itself on this computer. It only reads: it never runs, uploads or follows a link to the file, and it judges nothing.
/// Every string that came from a file goes through <see cref="Display.Detail"/> first.
/// </summary>
internal sealed class DetailsWindow : Window
{
    private const long HashLimit = 256L << 20;
    private readonly OpenItem _item;
    private readonly CancellationTokenSource _stop = new();
    private readonly StackPanel _body = new() { Margin = new Thickness(24, 20, 24, 24) };
    private readonly List<(string Label, string Value)> _facts = [];
    private TextBox? _hashBox;

    public DetailsWindow(OpenItem item)
    {
        _item = item;
        Title = "GhostFence";   // Look.Frame keeps the name out of the title bar; the taskbar still uses it
        Width = 700;
        Height = 760;
        MinWidth = 520;
        MinHeight = 400;
        Look.Frame(this);
        Look.KeepFocus(this);
        System.Windows.Automation.AutomationProperties.SetName(this, "Details: " + (Look.IsEvent(item.Category) ? Look.EventTitle(item.Reasons) : Look.Name(item.Target)));
        SetResourceReference(FontFamilyProperty, "Sans");
        System.Windows.Media.TextOptions.SetTextFormattingMode(this, System.Windows.Media.TextFormattingMode.Display);
        FontSize = 14;
        WindowStartupLocation = WindowStartupLocation.CenterOwner;
        SetResourceReference(BackgroundProperty, "Bg");
        SetResourceReference(ForegroundProperty, "Text");
        PreviewKeyDown += (_, e) => { if (e.Key == System.Windows.Input.Key.Escape) Close(); };
        Closed += (_, _) => { _stop.Cancel(); _stop.Dispose(); };

        var bar = new WrapPanel { Margin = new Thickness(24, 12, 24, 16), HorizontalAlignment = HorizontalAlignment.Right };
        var local = Look.IsLocalFile(item.Target);
        if (local)
        {
            bar.Children.Add(Tool("Windows properties", () => Process.Start(new ProcessStartInfo(item.Target) { Verb = "properties", UseShellExecute = true })));
        }
        bar.Children.Add(Tool("Copy details", Copy));
        bar.Children.Add(Tool("Close", Close));
        var dock = new DockPanel();
        DockPanel.SetDock(bar, Dock.Bottom);
        dock.Children.Add(bar);
        dock.Children.Add(new ScrollViewer { Content = _body, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        Content = dock;

        Header();
        if (!Look.IsEvent(item.Category)) PathBlock(item.Target);
        Recorded();
        if (local) ReadFile(item.Target);
        else if (LooksLikePath(item.Target)) Note("GhostFence did not open this: the file is not on one of this computer's own drives, or it is no longer there.");
        Loaded += async (_, _) => await Slow(item.Target, local);
    }

    // ---- what the monitor recorded ----------------------------------------------------------------------------------------------

    private void Header()
    {
        var head = new DockPanel { Margin = new Thickness(0, 0, 0, 4) };
        if (Look.IconOf(_item.Target) is { } image)
        {
            var pic = new Image { Source = image, Width = 40, Height = 40, Margin = new Thickness(0, 0, 14, 0), VerticalAlignment = VerticalAlignment.Top };
            DockPanel.SetDock(pic, Dock.Left);
            head.Children.Add(pic);
        }
        var text = new StackPanel();
        var isEvent = Look.IsEvent(_item.Category);
        text.Children.Add(new TextBlock { Text = isEvent ? Look.EventTitle(_item.Reasons) : Look.Name(_item.Target), FontFamily = (FontFamily)FindResource("Display"), FontSize = 22, FontWeight = FontWeights.SemiBold, TextTrimming = TextTrimming.CharacterEllipsis });
        var kind = new TextBlock { Text = $"{(isEvent ? "Windows event" : Look.Kind(_item.Class))} · first seen {Look.Moment(_item.Since)}", Margin = new Thickness(0, 2, 0, 0), TextWrapping = TextWrapping.Wrap };
        kind.SetResourceReference(TextBlock.ForegroundProperty, "Accent");
        text.Children.Add(kind);
        head.Children.Add(text);
        _body.Children.Add(head);
    }

    private void Recorded()
    {
        if (Look.IsEvent(_item.Category))
        {
            Section("What happened");
            Row("What happened", Look.EventTitle(_item.Reasons));
            Row("What it means", Look.EventMeaning(_item.Reasons));
            Row("When", Look.Moment(_item.Since));
            Row("Windows log", Look.EventLog(_item.Key));
            Row("Record number", _item.Key.Split(':')[^1], mono: true);
            return;
        }
        Section("What GhostFence recorded");
        Row("Kind", Look.Kind(_item.Class));
        Row("Type", Look.CategoryName(_item.Category));
        Row("Flagged", _item.Notable ? "Yes. GhostFence flagged it, so it is listed first." : "No. It is new, but GhostFence did not flag it.");
        Row("First seen", Look.Moment(_item.Since));
        var reasons = _item.Reasons.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        Row("Why it is listed", reasons.Length == 0 ? "No reason was written down." : string.Join('\n', reasons.Select(Look.Reason)));
        Row("Recorded as", Display.Detail(_item.Key, 600), mono: true);
    }

    /// <summary>The whole path, never shortened, with the two things a person does with it. Open folder follows the one shared rule (a file on this computer's own drives).</summary>
    private void PathBlock(string path)
    {
        _facts.Add(("Location", path));
        var box = new TextBox { Text = Display.Detail(path, 32767), IsReadOnly = true, BorderThickness = default, Padding = default, Background = Brushes.Transparent, TextWrapping = TextWrapping.Wrap, FontFamily = (FontFamily)FindResource("Mono"), FontSize = 12.5, Margin = new Thickness(0, 8, 0, 0) };
        box.SetResourceReference(ForegroundProperty, "Text");
        System.Windows.Automation.AutomationProperties.SetName(box, "Full path");
        _body.Children.Add(box);
        var bar = new WrapPanel { Margin = new Thickness(0, 8, 0, 0) };
        var copy = Tool("Copy path", () => Clipboard.SetText(path));
        copy.Margin = new Thickness(0, 0, 8, 0);
        System.Windows.Automation.AutomationProperties.SetName(copy, "Copy path");
        bar.Children.Add(copy);
        var why = LocalFile.WhyNot(path);
        if (why is null)
        {
            var open = Tool("Open folder", () => Process.Start("explorer.exe", $"/select,\"{path}\""));
            open.Margin = new Thickness(0);
            System.Windows.Automation.AutomationProperties.SetName(open, "Open folder");
            bar.Children.Add(open);
        }
        _body.Children.Add(bar);
        if (why is not null && LooksLikePath(path)) Note("Open folder is off: " + why + ".");
    }

    // ---- what the file itself says --------------------------------------------------------------------------------------------------

    private void ReadFile(string path)
    {
        Section("The file");
        var info = new FileInfo(path);
        try
        {
            // A link could lead anywhere, including a share that would be contacted by opening it; so a link is described, never opened.
            if (info.Attributes.HasFlag(FileAttributes.ReparsePoint)) { Row("Link", "This is a link to another place. GhostFence did not follow it."); return; }
            Row("Size", $"{info.Length:N0} bytes ({Size(info.Length)})");
            Row("Created", info.CreationTime.ToString("f"));
            Row("Last changed", info.LastWriteTime.ToString("f"));
            var marks = new[] { (FileAttributes.Hidden, "hidden"), (FileAttributes.System, "system"), (FileAttributes.ReadOnly, "read-only") }.Where(m => info.Attributes.HasFlag(m.Item1)).Select(m => m.Item2).ToArray();
            if (marks.Length > 0) Row("Marked as", string.Join(", ", marks));
            Identity(path);
            Signature(path);
            Download(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Note("Some of this file could not be read: " + Display.Detail(e.Message, 200)); }
        _hashBox = Row("SHA-256", "Working it out…", mono: true, record: false);
    }

    private void Identity(string path)
    {
        var v = FileVersionInfo.GetVersionInfo(path);
        void Add(string label, string? value) { if (!string.IsNullOrWhiteSpace(value)) Row(label, Display.Detail(value, 300)); }
        Add("Describes itself as", v.FileDescription);
        Add("Company", v.CompanyName);
        Add("Product", v.ProductName);
        Add("Version", v.FileVersion);
        if (!string.IsNullOrWhiteSpace(v.OriginalFilename))
            Row("Original file name", Display.Detail(v.OriginalFilename, 200) + (string.Equals(v.OriginalFilename, Path.GetFileName(path), StringComparison.OrdinalIgnoreCase) ? "" : $" (this file is named {Display.Detail(Path.GetFileName(path), 200)})"));
        Add("Copyright", v.LegalCopyright);
    }

    /// <summary>Who signed the file, read from the file. This does not check the certificate; GhostFence's own check is the "signed" or "not signed" word beside the name.</summary>
    private void Signature(string path)
    {
        try
        {
#pragma warning disable SYSLIB0057 // CreateFromSignedFile has no non-obsolete replacement (the engine's Signature.cs says the same)
            using var c = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
#pragma warning restore SYSLIB0057
            Row("Signed by", Display.Detail(c.GetNameInfo(X509NameType.SimpleName, false), 200));
            Row("Certificate from", Display.Detail(c.GetNameInfo(X509NameType.SimpleName, true), 200));
            Row("Certificate valid", $"{c.NotBefore:d} to {c.NotAfter:d}");
            Row("Certificate ID", c.Thumbprint, mono: true);
        }
        catch (CryptographicException) { Row("Signed by", "Nothing inside the file. Many Windows files are signed through a catalog instead."); }
    }

    /// <summary>Windows marks a file that came from the internet or another computer; the mark says where from.</summary>
    private void Download(string path)
    {
        string text;
        try
        {
            using var s = new FileStream(path + ":Zone.Identifier", FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var buffer = new byte[4096];
            text = Encoding.UTF8.GetString(buffer, 0, s.Read(buffer, 0, buffer.Length));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException) { Row("Downloaded", "Not marked as downloaded."); return; }

        string? Field(string name) => text.Split('\n').Select(l => l.Trim()).FirstOrDefault(l => l.StartsWith(name + "=", StringComparison.OrdinalIgnoreCase))?[(name.Length + 1)..];
        var zone = Field("ZoneId") switch { "0" => "this computer", "1" => "the local network", "2" => "a trusted site", "3" => "the internet", "4" => "a restricted site", { } z => "zone " + Display.Detail(z, 10), _ => "an unknown place" };
        Row("Downloaded", "Marked as coming from " + zone + ".");
        if (Field("HostUrl") is { Length: > 0 } host) Row("Downloaded from", Display.Detail(host, 500), mono: true);
        if (Field("ReferrerUrl") is { Length: > 0 } referrer) Row("Page it came from", Display.Detail(referrer, 500), mono: true);
    }

    /// <summary>The slow reads, off the window thread: the file's fingerprint and the programs running from it.</summary>
    private async Task Slow(string path, bool local)
    {
        var ct = _stop.Token;
        if (_hashBox is not null)
        {
            var hash = await Task.Run(() => Hash(path), ct).ContinueWith(t => t.IsCompletedSuccessfully ? t.Result : null, TaskScheduler.Default);
            if (!ct.IsCancellationRequested) _hashBox.Text = hash ?? "Not worked out (the file changed, is in use, or is too large).";
        }
        if (!local || ct.IsCancellationRequested) return;
        var running = await Task.Run(() => Running(path, ct), ct).ContinueWith(t => t.IsCompletedSuccessfully ? t.Result : null, TaskScheduler.Default);
        if (running is null || ct.IsCancellationRequested) return;
        Section("Running now");
        Row("Programs", running.Lines.Count == 0 ? "Nothing is running from this file." : string.Join('\n', running.Lines) + (running.Skipped > 0 ? $"\n{running.Skipped} other program(s) with this name could not be checked." : ""));
    }

    private static string? Hash(string path)
    {
        try
        {
            using var s = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return s.Length > HashLimit ? null : Convert.ToHexString(SHA256.HashData(s)).ToLowerInvariant();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }
    }

    private sealed record Found(List<string> Lines, int Skipped);

    private static Found Running(string path, CancellationToken ct)
    {
        List<string> lines = [];
        var skipped = 0;
        foreach (var p in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(path)))
        {
            using (p)
            {
                if (ct.IsCancellationRequested) break;
                try
                {
                    if (string.Equals(p.MainModule?.FileName, path, StringComparison.OrdinalIgnoreCase)) lines.Add($"Process {p.Id}, started {p.StartTime:f}");
                }
                catch (Exception e) when (e is Win32Exception or InvalidOperationException or NotSupportedException) { skipped++; }
            }
        }
        return new Found(lines, skipped);
    }

    // ---- layout -------------------------------------------------------------------------------------------------------------------

    private void Section(string title) => _body.Children.Add(new TextBlock { Text = title, FontFamily = (FontFamily)FindResource("Display"), FontSize = 16, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 20, 0, 8) });

    private void Note(string text) => _body.Children.Add(new TextBlock { Text = text, Style = (Style)FindResource("Quiet"), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 4, 0, 4) });

    /// <summary>A label and a value. The value can be selected and copied.</summary>
    private TextBox Row(string label, string value, bool mono = false, bool record = true)
    {
        if (record) _facts.Add((label, value));
        var grid = new Grid { Margin = new Thickness(0, 0, 0, 6) };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(150) });
        grid.ColumnDefinitions.Add(new ColumnDefinition());
        grid.Children.Add(new TextBlock { Text = label, Style = (Style)FindResource("Quiet") });
        var box = new TextBox { Text = value, IsReadOnly = true, BorderThickness = default, Padding = default, Background = Brushes.Transparent, TextWrapping = TextWrapping.Wrap };
        box.SetResourceReference(ForegroundProperty, "Text");
        if (mono) { box.FontFamily = (FontFamily)FindResource("Mono"); box.FontSize = 12.5; }
        Grid.SetColumn(box, 1);
        grid.Children.Add(box);
        _body.Children.Add(grid);
        return box;
    }

    private Button Tool(string label, Action run)
    {
        var b = new Button { Content = label, Margin = new Thickness(8, 0, 0, 0) };
        b.Click += (_, _) =>
        {
            try { run(); }
            catch (Exception e) when (e is Win32Exception or COMException or IOException or InvalidOperationException) { Note("That did not work: " + Display.Detail(e.Message, 200)); }
        };
        return b;
    }

    /// <summary>The same facts as plain text. Names and secret-looking values are masked by <see cref="Display.Redact"/>; the fingerprint is not a secret, so it is added afterwards.</summary>
    private void Copy()
    {
        var text = Display.Redact(Look.Name(_item.Target) + "\n" + string.Join('\n', _facts.Select(f => $"{f.Label}: {f.Value.Replace("\n", "; ")}")), Environment.UserName);
        if (_hashBox is { Text.Length: 64 } h) text += "\nSHA-256: " + h.Text;
        Clipboard.SetText(text);
    }

    private static string Size(long bytes) => bytes switch { < 1024 => $"{bytes} bytes", < 1 << 20 => $"{bytes / 1024.0:N1} KB", < 1 << 30 => $"{bytes / 1048576.0:N1} MB", _ => $"{bytes / 1073741824.0:N1} GB" };

    private static bool LooksLikePath(string s) => s.Length > 3 && (s[1] == ':' && s[2] == '\\' || s.StartsWith(@"\\"));
}
