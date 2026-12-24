using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using GhostFence.Client;

namespace GhostFence.App;

/// <summary>
/// The decision window (docs/ux/wording.md). Three equal choices, then a confirm step that shows what the service says it will do; nothing changes until
/// Confirm, and Cancel has the focus. All text about the items comes from the service's preview. The service refuses a window that is not elevated.
/// </summary>
internal sealed class DecideWindow : Window
{
    private readonly CtlClient _ctl;
    private readonly GhostFenceClient _read;
    private readonly string _target, _subject;
    private readonly bool _isAlert;
    private readonly Action _elevate;
    private readonly StackPanel _body = new() { Margin = new Thickness(24) };
    private string? _openNonce;

    public DecideWindow(CtlClient ctl, GhostFenceClient read, string target, bool isAlert, string subject, Action elevate)
    {
        (_ctl, _read, _target, _isAlert, _subject, _elevate) = (ctl, read, target, isAlert, subject, elevate);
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
        Content = new ScrollViewer { Content = _body, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        PreviewKeyDown += (_, e) => { if (e.Key == System.Windows.Input.Key.Escape) Close(); };
        Closed += async (_, _) =>
        {
            if (_openNonce is not { } n) return;
            try { await _ctl.CancelAsync(n, CancellationToken.None); }
            catch (Exception e) when (e is IOException or TimeoutException or ContractException or UnauthorizedAccessException or UntrustedServerException) { }
        };
        if (isAlert) Ask(); else Loaded += async (_, _) => await Preview("trust");
    }

    private void Ask()
    {
        Clear(GhostFence.Safety.Display.Compact(_subject, 80));   // the alert's own title; the phrase "Was this you?" is not used anywhere (owner, 2026-12-22)
        Add(Line("Choose what GhostFence should do."));
        Choice("Yes, that was me", "Trust these exact items. If they change later, GhostFence will tell you again.", async () => await Preview("trust"));
        Choice("No, I don't recognise this", "Nothing will be changed. Here is what you can do.", async () => await Guide());
        Choice("Not sure yet", "Keep it open and decide later.", () => { Close(); return Task.CompletedTask; });
        var hide = new Button { Content = "Hide until it gets worse", Margin = new Thickness(0, 12, 0, 0), HorizontalAlignment = HorizontalAlignment.Left };
        hide.Click += async (_, _) => await Preview("ack");
        Add(hide);
    }

    private async Task Guide()
    {
        IncidentDetail? d = null;
        try { d = await _read.CallAsync<IncidentDetail>("incidents.get", new { id = _target }, CancellationToken.None); }
        catch (Exception e) when (e is IOException or TimeoutException or ContractException or UnauthorizedAccessException or UntrustedServerException) { }
        var eventOnly = d is { Incident.Members: { Count: > 0 } ms } && ms.All(m => m.Category == "Event");
        Clear(eventOnly ? "If you did not do this" : "If you don't recognise this");
        string[] lines = !eventOnly
            ? ["Don't run it again.", "Check where it came from. Open folder shows where it is.",
               "Windows Security can scan a file. Right-click the file, then choose Scan with Microsoft Defender.",
               "GhostFence keeps this alert open and will tell you if it gets worse.", "Nothing was changed."]
            : _subject.Contains("erased", StringComparison.OrdinalIgnoreCase)
            ? ["Someone or something with administrator rights erased a Windows log. Think about who could have had access to this computer around that time.",
               "Change your Windows password and run a full Windows Security scan.",
               "GhostFence keeps this alert open and will tell you if it gets worse.", "Nothing was changed."]
            : _subject.Contains("record less", StringComparison.OrdinalIgnoreCase) || _subject.Contains("audit policy", StringComparison.OrdinalIgnoreCase)
            ? ["Something changed what Windows records. Did you, your IT person or a program you installed change security or audit settings around that time?",
               "If not, run a full Windows Security scan and check which programs you installed recently.",
               "GhostFence keeps this alert open and will tell you if it gets worse.", "Nothing was changed."]
            : ["Windows recorded something unusual. If you were not doing anything that could cause it, run a full Windows Security scan.",
               "GhostFence keeps this alert open and will tell you if it gets worse.", "Nothing was changed."];
        foreach (var line in lines) Add(Line(line));
        if (d is not null)
        {
            // Only a file on this computer's own drives: opening a share would contact whoever serves it.
            if (d.Incident.Members.Select(m => m.Target).FirstOrDefault(p => p.Length > 3 && p[1] == ':' && p[2] == '\\' && File.Exists(p)) is { } path)
                Action("Open folder", () => Process.Start("explorer.exe", $"/select,\"{path}\""));
        }
        Action("Close", Close);
    }

    private async Task Preview(string op, IReadOnlyList<string>? targets = null)
    {
        Clear("One moment…");
        DecisionPreview p;
        try { p = await _ctl.PreviewAsync(op, targets ?? [_target], CancellationToken.None); }
        catch (ContractException e) when (e.Reason == "nothing_to_do" && op == "trust" && _isAlert) { await Preview("ack"); return; }   // an event: there is nothing to trust, only to hide
        catch (Exception e) when (e is IOException or TimeoutException or ContractException or UnauthorizedAccessException or UntrustedServerException) { Failed(e); return; }
        _openNonce = p.Nonce;
        Clear(p.Title);
        Add(Line(p.Effect));
        foreach (var s in p.Subject)
        {
            var item = new StackPanel();
            item.Children.Add(Line(s.Where, bold: true));
            item.Children.Add(Line($"{(s.Publisher is "none" or "" ? "Not signed" : s.Publisher)} · {s.Signature} · {s.What}"));
            if (s.CommandLine is { Length: > 0 }) item.Children.Add(Line("Starts with: " + s.CommandLine));
            var card = new Border { Child = item, Padding = new Thickness(12), CornerRadius = new CornerRadius(8), Margin = new Thickness(0, 8, 0, 0) };
            card.SetResourceReference(Border.BackgroundProperty, "Surface");
            Add(card);
        }
        if (p.More > 0) Add(Line($"+{p.More} more"));
        Add(Line(p.Undo));
        var label = p.Op switch { "trust" => p.Items == 1 ? "Trust this item" : $"Trust these {p.Items} items", "untrust" => "Remove trust", "ack" => "Hide until it gets worse", _ => "Show again" };
        var yes = new Button { Content = label, Margin = new Thickness(0, 0, 8, 0), Style = (Style)Application.Current.Resources["Primary"] };
        yes.Click += async (_, _) => { yes.IsEnabled = false; await Confirm(p); };
        var no = new Button { Content = "Cancel" };
        System.Windows.Automation.AutomationProperties.SetHelpText(no, "Close this window. Nothing is changed.");
        no.Click += (_, _) => Close();
        var row = new WrapPanel { Margin = new Thickness(0, 16, 0, 0), HorizontalAlignment = HorizontalAlignment.Right };
        row.Children.Add(yes);
        row.Children.Add(no);
        Add(row);
        no.Focus();
    }

    private async Task Confirm(DecisionPreview p)
    {
        try
        {
            var done = await _ctl.ConfirmAsync(p.Nonce, p.StateHash, CancellationToken.None);
            _openNonce = null;
            Clear(p.Op switch { "trust" => $"Trusted {done.Changed} item(s).", "untrust" => "Trust removed. These items are back in review.", "ack" => "Hidden until it gets worse.", _ => "Shown again." });
            if (p.Op is "trust" or "ack") Action("Undo", async () => await Preview(done.Undo.Op, done.Undo.Targets));
            Action("Done", Close);
        }
        catch (TimeoutException)
        {
            _openNonce = null;
            Clear("GhostFence did not answer in time.");
            Add(Line("The result is not known. Check the list before trying again."));
            Action("Close", Close);
        }
        catch (Exception e) when (e is IOException or ContractException or UnauthorizedAccessException or UntrustedServerException) { _openNonce = null; Failed(e); }
    }

    private void Failed(Exception e)
    {
        var reason = (e as ContractException)?.Reason;
        // The service's decision pipe does not even open for a window without administrator rights: same answer, same way out.
        if (e is UnauthorizedAccessException && !Monitor.Elevated) reason = "not_elevated";
        Clear("Nothing was changed.");
        Add(Line(reason switch
        {
            "not_elevated" => "GhostFence only accepts decisions from a window running as administrator.",
            "drift" => "This changed while you were looking. Close and look again.",
            "expired" or "unknown_nonce" => "That took too long and the request ran out. Start again.",
            _ when e is ContractException { Code: "refused" or "not_found" } => e.Message,
            _ => "GhostFence could not do that. Check that it is running.",
        }));
        if (reason == "not_elevated") Action("Restart as administrator", () => { Close(); _elevate(); });
        Action("Close", Close);
    }

    private void Choice(string label, string under, Func<Task> run)
    {
        var text = new StackPanel();
        text.Children.Add(Line(label, bold: true));
        text.Children.Add(Line(under));
        var b = new Button { Content = text, HorizontalContentAlignment = HorizontalAlignment.Stretch, Padding = new Thickness(16, 8, 16, 4), Margin = new Thickness(0, 8, 0, 0) };
        b.Click += async (_, _) => await run();
        System.Windows.Automation.AutomationProperties.SetName(b, label);
        System.Windows.Automation.AutomationProperties.SetHelpText(b, under);
        Add(b);
    }

    private void Action(string label, Action run)
    {
        var b = new Button { Content = label, Margin = new Thickness(0, 12, 0, 0), HorizontalAlignment = HorizontalAlignment.Left };
        b.Click += (_, _) => run();
        Add(b);
    }

    private void Clear(string title)
    {
        _body.Children.Clear();
        System.Windows.Automation.AutomationProperties.SetName(this, "GhostFence decision: " + title);
        // The button that was pressed is gone; keep the keyboard inside the window (Preview puts it on Cancel itself, which wins).
        Dispatcher.BeginInvoke(() => { if (IsVisible && !_body.IsKeyboardFocusWithin) MoveFocus(new System.Windows.Input.TraversalRequest(System.Windows.Input.FocusNavigationDirection.First)); }, System.Windows.Threading.DispatcherPriority.Input);
        var t = Line(title, bold: true);
        t.FontSize = 24;
        t.FontFamily = (System.Windows.Media.FontFamily)Application.Current.Resources["Display"];
        t.Margin = new Thickness(0, 0, 0, 12);
        Add(t);
    }

    private void Add(UIElement e) => _body.Children.Add(e);

    private static TextBlock Line(string text, bool bold = false) =>
        new() { Text = text, FontWeight = bold ? FontWeights.SemiBold : FontWeights.Normal, Margin = new Thickness(0, 0, 0, 4), TextWrapping = TextWrapping.Wrap };
}
