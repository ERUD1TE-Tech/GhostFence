using System.Globalization;
using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using GhostFence.Client;
using GhostFence.Safety;

namespace GhostFence.App;

/// <summary>
/// The Settings page. It draws what the monitor returned from settings.get and sends a SettingsPatch (with the old values it saw) to settings.set; it
/// counts nothing and decides nothing. A change that lowers protection asks first, the way the decision window does.
/// </summary>
public partial class MainWindow
{
    private enum SState { Loading, Ready, Unreachable, Unsupported }

    private SettingsInfo? _settings;
    private SState _sState = SState.Loading;
    private string? _sNote, _sSig;           // one calm sentence about what just happened; the signature of what is drawn
    private bool _sNeedsAdmin, _sBusy, _sLoading;
    private TextBlock? _snoozeLeft;           // the only text that changes by itself: updated in place, never by redrawing the page
    private GhostFenceClient? _setClient;
    private int _exDays = 7;                  // Export for analysis: the chosen range, the sentence about the last try, and whether one is running
    private string? _exNote;
    private bool _exBusy;
    private LiveLogInfo? _liveLog;            // where today's live log is; asked for whenever the settings are read

    /// <summary>Changes go to the control pipe, which only an elevated or service-backed caller may use. A rehearsal has one pipe, the replay server's.</summary>
    private GhostFenceClient SetClient => _setClient ??= Rehearsal ? _client : new GhostFenceClient(Environment.GetEnvironmentVariable("GHOSTFENCE_CTL_PIPE") ?? "ghostfence-ctl", requireImage: true);

    // ---- loading and saving --------------------------------------------------------------------------------------------------------

    private Reading<SettingsInfo> _sRead = Reading<SettingsInfo>.Unknown();

    private async Task<bool> Fetch()
    {
        var r = await _client.GetSettings(_sRead, _stop.Token);
        _sRead = r;
        if (r.Value is not null) _settings = r.Value;   // when the monitor cannot be reached the last reading stays visible, but nothing on it can be changed
        _sState = r.State == ReadingState.Known ? SState.Ready : r.Reason is Why.Version or Why.Protocol ? SState.Unsupported : SState.Unreachable;
        if (r.State == ReadingState.Known) { _liveLog = await _client.GetLiveLog(_stop.Token) ?? _liveLog; _hyb = await _client.GetHybridStatus(_stop.Token) ?? _hyb; }
        return r.State == ReadingState.Known;
    }

    private async Task LoadSettings()
    {
        if (_sBusy || _sLoading) return;
        _sLoading = true;
        try
        {
            (_sNote, _sNeedsAdmin) = (null, false);
            if (_settings is null) { _sState = SState.Loading; RenderSettings(); }
            await Fetch();
            RenderSettings();
        }
        finally { _sLoading = false; }
    }

    private async Task Change(SettingsPatch patch)
    {
        if (_sBusy || _settings is null || _sState != SState.Ready) return;
        _sBusy = true;
        try
        {
            patch = patch with { Expected = ExpectedFor(patch) };
            (_sNote, _sNeedsAdmin) = (null, false);
            var r = await SetClient.SetSettings(patch, _sRead, null, _stop.Token);
            if (r is { State: ReadingState.Unavailable, Reason: "refused:confirm_required" })
            {
                // Lowering protection: the monitor says what the change would do, and nothing is committed until the person confirms it.
                var pre = await SetClient.PreviewSettings(patch, _stop.Token);
                if (pre is { State: ReadingState.Known, Value: { } p })
                {
                    if (!SettingsConfirm.Ask(this, Display.Compact(p.Title, 80), [Display.Detail(p.Effect, 400), Display.Detail(p.Undo, 300)], "Make this change")) { RenderSettings(true); return; }   // a switch already moved is put back
                    r = await SetClient.SetSettings(patch, _sRead, p, _stop.Token);
                }
                else { await Failed(pre.Reason, pre.State); RenderSettings(true); return; }
            }
            if (r.State == ReadingState.Known) { (_settings, _sRead, _sNote) = (r.Value, r, "Saved."); _liveLog = await _client.GetLiveLog(_stop.Token) ?? _liveLog; }
            else await Failed(r.Reason, r.State);
            RenderSettings(true);
        }
        finally { _sBusy = false; }
    }

    /// <summary>Says what is true after a change did not go through, and reads the settings again when the outcome is not known or has moved.</summary>
    private async Task Failed(string? reason, ReadingState state)
    {
        switch (reason)
        {
            case "refused:not_elevated": (_sNote, _sNeedsAdmin) = ("Changing settings needs administrator rights. Nothing was changed.", true); return;
            case "refused:conflict": _sNote = "Changed elsewhere. Showing the current settings."; break;
            case "refused:locked": _sNote = "That can't be changed."; break;
            case Why.Timeout: _sNote = "GhostFence did not answer in time. Showing the current settings."; break;   // the outcome is not known: read it again
            case Why.Protocol: _sNote = "GhostFence couldn't make that change. Nothing was changed."; break;
            case { } r when r.StartsWith("refused:", StringComparison.Ordinal): _sNote = "That took too long, or something changed meanwhile. Nothing was changed."; break;
            default:
                if (state == ReadingState.Denied && !Rehearsal && !Monitor.Elevated) (_sNote, _sNeedsAdmin) = ("Changing settings needs administrator rights. Nothing was changed.", true);
                else _sState = SState.Unreachable;
                return;
        }
        await Fetch();
    }

    /// <summary>The old value of every key the patch touches, as this window saw it: the monitor refuses the change if something else moved them meanwhile.</summary>
    private Dictionary<string, string> ExpectedFor(SettingsPatch p)
    {
        var s = _settings!;
        var e = new Dictionary<string, string>();
        if (p.AlertLevel is not null) e["alert_level"] = s.AlertLevel;
        foreach (var k in p.Features?.Keys ?? [])
            if (s.Features.FirstOrDefault(f => f.Key == k) is { } f) e[k] = FeatureOn(f) ? "on" : "off";
        if (p.SnoozeUntil is not null) e["snooze_until"] = s.SnoozeUntil ?? "";
        if (p.QuietHours is not null) e["quiet_hours"] = s.QuietHours ?? "";
        if (p.Digest is not null) e["digest"] = s.Digest;
        return e;
    }

    // ---- words for what the monitor sent ---------------------------------------------------------------------------------------------

    private static string Cap(string s) => s.Length == 0 ? s : char.ToUpperInvariant(s[0]) + s[1..];
    private static string Norm(string state) => state.Trim().ToLowerInvariant().Replace(' ', '_');
    private static bool FeatureOn(FeatureInfo f) => Norm(f.State) is not ("off" or "off_by_you" or "unavailable" or "not_available");

    /// <summary>The monitor says "on" or "off" and, for a locked row, why. The four words of the design come from that, and from "needs admin" if the monitor ever says so.</summary>
    private static string StatusWord(FeatureInfo f) => Norm(f.State) switch
    {
        _ when f.Locked && !FeatureOn(f) => "Not available",
        "watching" or "on" or "ok" => "Watching",
        "off" or "off_by_you" => "Off by you",
        "needs_admin" => "Needs admin",
        "unavailable" or "not_available" => "Not available",
        _ => Display.Compact(f.State, 24),   // an unfamiliar state is shown as written rather than guessed at
    };
    private static bool Active(string? iso, out DateTime until) { until = default; return Local(iso) is { } t && (until = t) > DateTime.Now; }

    private static string Remaining(DateTime until)
    {
        var left = until - DateTime.Now;
        if (left.TotalMinutes < 1) return "less than a minute left";
        if (left.TotalMinutes < 120) return $"{(int)Math.Ceiling(left.TotalMinutes)} minutes left";
        return left.TotalHours < 48 ? $"{(int)left.TotalHours} hours left" : $"{(int)left.TotalDays} days left";
    }

    [GeneratedRegex(@"^(\d{2}:\d{2})-(\d{2}:\d{2})$")] private static partial Regex Range();

    private string Label(string what) => what switch
    {
        "alert_level" => "Alert level",
        "snooze_until" => "Pause",
        "quiet_hours" => "Quiet hours",
        "digest" => "Daily digest",
        _ when what.StartsWith("feature.", StringComparison.Ordinal) => Display.Compact(_settings?.Features.FirstOrDefault(f => f.Key == what)?.Label ?? Cap(what[8..].Replace('_', ' ')), 60),
        _ => Display.Compact(what, 60),
    };

    private static string Value(string what, string v) => what switch
    {
        "alert_level" => Cap(Display.Compact(v, 20)),
        "snooze_until" => v.Length == 0 ? "not paused" : $"paused until {Clock(v)}",
        "quiet_hours" => v.Length == 0 ? "off" : Range().Match(v) is { Success: true } m ? $"{m.Groups[1].Value} to {m.Groups[2].Value}" : Display.Compact(v, 30),
        "digest" => v == "off" ? "off" : Display.Compact(v, 10),
        _ when what.StartsWith("feature.", StringComparison.Ordinal) => v == "on" ? "on" : v == "off" ? "off" : Display.Compact(v, 20),
        _ => Display.Compact(v, 30),
    };

    private static bool TryTime(string text, out string hhmm)
    {
        hhmm = "";
        if (!DateTime.TryParseExact(text.Trim(), ["H:mm", "HH:mm"], CultureInfo.InvariantCulture, DateTimeStyles.None, out var t)) return false;
        hhmm = t.ToString("HH:mm", CultureInfo.InvariantCulture);
        return true;
    }

    // ---- drawing ---------------------------------------------------------------------------------------------------------------------

    private static FrameworkElement? FindTagged(DependencyObject root, string tag)
    {
        foreach (var child in LogicalTreeHelper.GetChildren(root).OfType<DependencyObject>())
        {
            if (child is FrameworkElement { Focusable: true, IsEnabled: true } fe && fe.Tag as string == tag) return fe;
            if (FindTagged(child, tag) is { } deeper) return deeper;
        }
        return null;
    }

    private void RenderSettings(bool force = false)
    {
        var sig = $"{_sState}|{_sNote}|{_sNeedsAdmin}|{_hyb?.KeySaved}|{_keyNote}|{_keyBusy}|{_exDays}|{_exNote}|{_exBusy}|{(_liveLog is null ? "" : JsonSerializer.Serialize(_liveLog))}|{(_settings is null ? "" : JsonSerializer.Serialize(_settings))}";
        if (sig == _sSig && !force) return;   // same data, same words: leave the page, its focus and its scroll position alone
        _sSig = sig;
        var focused = SettingsBody.IsKeyboardFocusWithin && Keyboard.FocusedElement is FrameworkElement { Tag: string t } ? t : null;
        SettingsBody.Children.Clear();
        _snoozeLeft = null;
        Notice();
        if (_settings is { } s)
        {
            var live = _sState == SState.Ready;   // when the monitor cannot be reached the last reading stays visible, but nothing on it can be changed
            Loudness(s, live);
            Watches(s, live);
            Pause(s, live);
            Digest(s, live);
            HybridKeySection(live);
            Export(live);
            Recent(s, live);
        }
        if (focused is not null)
            Dispatcher.BeginInvoke(() => { if (FindTagged(SettingsBody, focused) is { } again) again.Focus(); }, System.Windows.Threading.DispatcherPriority.Input);
    }

    private void SettingsTick()
    {
        if (PageSettings.Visibility != Visibility.Visible || _snoozeLeft is null || _settings is null) return;
        if (Active(_settings.SnoozeUntil, out var until)) { var text = Remaining(until); if (_snoozeLeft.Text != text) _snoozeLeft.Text = text; }
        else _ = LoadSettings();   // the pause ran out: ask the monitor what is true now
    }

    private Button Btn(string text, string name, string help, string tag, Action click, bool primary = false, bool enabled = true)
    {
        var b = new Button { Content = text, Tag = tag, Margin = new Thickness(0, 0, 8, 0), IsEnabled = enabled };
        if (primary) b.Style = (Style)FindResource("Primary");
        AutomationProperties.SetName(b, name);
        AutomationProperties.SetHelpText(b, help);
        b.Click += (_, _) => click();
        return b;
    }

    private StackPanel Section(string title, string sub)
    {
        var h = Heading(title, sub);
        h.Margin = new Thickness(0, 24, 0, 8);
        AutomationProperties.SetHeadingLevel(h.Children[0], AutomationHeadingLevel.Level2);
        return h;
    }

    private Border Panel(UIElement child) => new() { Style = (Style)FindResource("Card"), Child = child, Padding = new Thickness(18, 6, 18, 6) };

    private void Notice()
    {
        if (_settings?.Problems is { Count: > 0 })   // a stored value was damaged and the monitor fell back to its default: say so
        {
            var damaged = new CardBorder { Style = (Style)FindResource("Card"), Child = new TextBlock { Text = "Some saved settings were damaged, so GhostFence is using its standard choice for them. Check the settings below." }, Padding = new Thickness(18, 12, 18, 12) };
            AutomationProperties.SetName(damaged, "Some saved settings were damaged, so GhostFence is using its standard choice for them.");
            SettingsBody.Children.Add(damaged);
        }
        var (head, body) = _sState switch
        {
            SState.Loading => ("Loading settings…", ""),
            SState.Unreachable => ("Settings can't be changed right now", "GhostFence's monitor isn't answering. Nothing was changed."),
            SState.Unsupported => ("Settings aren't available yet", "This GhostFence monitor is older than the app. Update GhostFence to match."),
            _ => (_sNote ?? "", ""),
        };
        if (head.Length == 0) return;
        var text = new StackPanel();
        var line = new TextBlock { Text = head, FontWeight = _sState == SState.Ready ? FontWeights.Normal : FontWeights.SemiBold };
        AutomationProperties.SetLiveSetting(line, AutomationLiveSetting.Polite);
        text.Children.Add(line);
        if (body.Length > 0) text.Children.Add(Quiet(body));
        if (_sState == SState.Unreachable && _settings is not null) text.Children.Add(Quiet("Showing what GhostFence read last."));
        var row = new WrapPanel { Margin = new Thickness(0, 10, 0, 0) };
        if (_sState == SState.Unreachable) row.Children.Add(Btn("Retry", "Retry loading settings", "Asks the monitor for the settings again.", "retry", () => _ = LoadSettings(), primary: true));
        if (_sNeedsAdmin) row.Children.Add(Btn("Restart as administrator", "Restart GhostFence as administrator", "Asks Windows for permission, then reopens GhostFence.", "elevate", Elevate));
        if (row.Children.Count > 0) text.Children.Add(row);
        var card = new CardBorder { Style = (Style)FindResource("Card"), Child = text, Padding = new Thickness(18, 12, 18, 12) };
        AutomationProperties.SetName(card, head);
        SettingsBody.Children.Add(card);
    }

    // 1. How loud

    private void Loudness(SettingsInfo s, bool live)
    {
        SettingsBody.Children.Add(Section("How loud should GhostFence be?", "Pick how often it interrupts you with a pop-up."));
        var grid = new Grid();
        var w = s.WouldInterrupt7d;
        var levels = new[]
        {
            ("quiet", "Quiet", "Interrupts only for high and critical alerts. The rest waits in Now and Review.", w.Quiet),
            ("balanced", "Balanced", "Also interrupts for medium alerts that have strong evidence.", w.Balanced),
            ("thorough", "Thorough", "Interrupts you for every alert GhostFence raises, including the lower-priority ones.", w.Thorough),
        };
        for (var i = 0; i < levels.Length; i++)
        {
            var (key, name, line, count) = levels[i];
            grid.ColumnDefinitions.Add(new ColumnDefinition());
            var current = s.AlertLevel == key;
            var head = new DockPanel();
            if (current)
            {
                var mark = new TextBlock { FontSize = 13, FontWeight = FontWeights.SemiBold, VerticalAlignment = VerticalAlignment.Center, TextWrapping = TextWrapping.NoWrap };   // a check mark and the word: not the colour alone
                mark.SetResourceReference(TextBlock.ForegroundProperty, "Accent");
                mark.Inlines.Add(new System.Windows.Documents.Run("\uE73E") { FontFamily = (FontFamily)FindResource("Glyphs") });
                mark.Inlines.Add(new System.Windows.Documents.Run("  Current"));
                DockPanel.SetDock(mark, Dock.Right);
                AutomationProperties.SetName(mark, "Current setting");   // the check mark is a private-use glyph and must not be read out
                head.Children.Add(mark);
            }
            head.Children.Add(new TextBlock { Text = name, FontFamily = (FontFamily)FindResource("Display"), FontSize = 20, FontWeight = FontWeights.SemiBold });
            var body = new StackPanel();
            body.Children.Add(head);
            var one = new TextBlock { Text = line, Margin = new Thickness(0, 8, 0, 0) };
            body.Children.Add(one);
            var times = new TextBlock { Text = $"Last 7 days this would have interrupted you {count} {(count == 1 ? "time" : "times")}.", Style = (Style)FindResource("Quiet"), Margin = new Thickness(0, 12, 0, 0) };
            body.Children.Add(times);
            var b = new Button { Content = body, Tag = "level:" + key, HorizontalContentAlignment = HorizontalAlignment.Stretch, VerticalContentAlignment = VerticalAlignment.Top, Padding = new Thickness(12, 10, 12, 10), Margin = new Thickness(i == 0 ? 0 : 6, 0, i == 2 ? 0 : 6, 0), FontWeight = FontWeights.Normal, IsEnabled = live };
            if (current) { b.Style = (Style)FindResource("Primary"); b.FontWeight = FontWeights.Normal; AutomationProperties.SetItemStatus(b, "Selected"); }
            AutomationProperties.SetName(b, name);
            AutomationProperties.SetHelpText(b, $"{line} {times.Text}");
            b.Click += (_, _) => { if (!current) _ = Change(new SettingsPatch(AlertLevel: key)); };
            Grid.SetColumn(b, i);
            grid.Children.Add(b);
        }
        SettingsBody.Children.Add(grid);
        var fixedNote = Quiet("Critical alerts always interrupt.");
        fixedNote.Margin = new Thickness(0, 8, 0, 0);
        SettingsBody.Children.Add(fixedNote);
    }

    // 2. What it watches

    private static readonly GridLength[] FeatureColumns = [new(56), new(1, GridUnitType.Star), new(112)];

    private void Watches(SettingsInfo s, bool live)
    {
        SettingsBody.Children.Add(Section("What GhostFence watches", "Switch off what you don't need. What GhostFence already recorded is kept."));
        var rows = new StackPanel();
        foreach (var f in s.Features)
        {
            var label = Display.Compact(f.Label, 60);
            var word = StatusWord(f);
            var description = Display.Compact(f.Description, 200);
            var reason = f.Reason is { Length: > 0 } r ? Cap(Display.Compact(r, 200)) : "";
            var unavailable = Norm(f.State) is "unavailable" or "not_available";

            FrameworkElement lead;
            if (f.Locked)
            {
                lead = new TextBlock { Text = "\uE72E", FontFamily = (FontFamily)FindResource("Glyphs"), FontSize = 16, Margin = new Thickness(10, 3, 0, 0), VerticalAlignment = VerticalAlignment.Top };
                AutomationProperties.SetName(lead, "Locked");
            }
            else
            {
                var sw = new CheckBox { Style = (Style)FindResource("Switch"), IsChecked = FeatureOn(f), IsEnabled = live && !unavailable, Tag = "feature:" + f.Key, VerticalAlignment = VerticalAlignment.Top, Margin = new Thickness(0, 1, 0, 0) };
                AutomationProperties.SetName(sw, label);
                AutomationProperties.SetHelpText(sw, $"{description} {word}. {reason}".Trim());
                OnToggled(sw, () => Change(new SettingsPatch(Features: new Dictionary<string, string> { [f.Key] = sw.IsChecked == true ? "on" : "off" })));
                lead = sw;
            }
            var text = new StackPanel { Margin = new Thickness(0, 0, 12, 0) };
            text.Children.Add(Cell(label, bold: true));
            var d = Cell(description, quiet: true);
            (d.TextWrapping, d.TextTrimming) = (TextWrapping.Wrap, TextTrimming.None);
            text.Children.Add(d);
            if (reason.Length > 0)
            {
                var rr = Cell(reason, quiet: true);
                (rr.TextWrapping, rr.TextTrimming) = (TextWrapping.Wrap, TextTrimming.None);
                text.Children.Add(rr);
            }
            rows.Children.Add(Rule(TableRow(FeatureColumns, lead, text, Cell(word, right: true, bold: word == "Needs admin"))));
        }
        SettingsBody.Children.Add(Panel(rows));
    }

    // 3. Pause and quiet hours

    private void Pause(SettingsInfo s, bool live)
    {
        SettingsBody.Children.Add(Section("Pause and quiet hours", "A pause stops pop-ups, not watching. Critical alerts still interrupt, and everything is still recorded."));
        var rows = new StackPanel();

        var paused = Active(s.SnoozeUntil, out var until);
        var left = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        var buttons = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
        if (paused)
        {
            left.Children.Add(Cell($"Paused until {Clock(s.SnoozeUntil)}", bold: true));
            _snoozeLeft = Cell(Remaining(until), quiet: true);
            left.Children.Add(_snoozeLeft);
            buttons.Children.Add(Btn("Resume", "Resume pop-ups", "Ends the pause now. GhostFence interrupts you again as your alert level says.", "resume", () => _ = Change(new SettingsPatch(SnoozeUntil: "")), enabled: live));
        }
        else
        {
            left.Children.Add(Cell("Pause pop-ups", bold: true));
            left.Children.Add(Cell("For how long?", quiet: true));
            foreach (var (label, end) in new (string, Func<DateTime>)[]
            {
                ("1 hour", () => DateTime.Now.AddHours(1)),
                ("Today", () => DateTime.Today.AddDays(1)),
                ("1 week", () => DateTime.Now.AddDays(7)),
            })
                buttons.Children.Add(Btn(label, "Pause pop-ups for " + label.ToLowerInvariant(), "Asks you to confirm. GhostFence keeps watching.", "pause:" + label, () => _ = Change(new SettingsPatch(SnoozeUntil: end().ToUniversalTime().ToString("o", CultureInfo.InvariantCulture))), enabled: live));
        }
        var pauseRow = new Grid { Margin = new Thickness(0, 6, 0, 6) };
        pauseRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        pauseRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        pauseRow.Children.Add(left);
        Grid.SetColumn(buttons, 1);
        pauseRow.Children.Add(buttons);
        rows.Children.Add(Rule(pauseRow));

        var quiet = s.QuietHours is { Length: > 0 };
        var qh = new StackPanel();
        SwitchRow(qh, "Quiet hours", "In this time of day only Critical alerts interrupt.", "quiet-hours", quiet, live,
            on => new SettingsPatch(QuietHours: on ? "22:00-07:00" : ""));
        if (quiet)
        {
            var row = new WrapPanel { Margin = new Thickness(56, 8, 0, 4) };
            if (Range().Match(s.QuietHours!) is { Success: true } m)
            {
                row.Children.Add(Small("From"));
                row.Children.Add(TimeBox("quiet-from", "Quiet hours start", m.Groups[1].Value, live, v => new SettingsPatch(QuietHours: $"{v}-{m.Groups[2].Value}")));
                row.Children.Add(Small("to"));
                row.Children.Add(TimeBox("quiet-to", "Quiet hours end", m.Groups[2].Value, live, v => new SettingsPatch(QuietHours: $"{m.Groups[1].Value}-{v}")));
            }
            else row.Children.Add(Small($"Set to {Display.Compact(s.QuietHours!, 40)}."));
            qh.Children.Add(row);
        }
        rows.Children.Add(qh);
        SettingsBody.Children.Add(Panel(rows));
    }

    private TextBlock Small(string text) => new() { Text = text, Style = (Style)FindResource("Quiet"), VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 8, 0) };

    /// <summary>Checked and Unchecked, not Click: a screen reader flips a switch through its toggle pattern, which never raises Click. The switch is drawn new on every redraw, so nothing fires while drawing.</summary>
    private static void OnToggled(CheckBox sw, Func<Task> change) { sw.Checked += (_, _) => _ = change(); sw.Unchecked += (_, _) => _ = change(); }

    /// <summary>A switch with its label and one line, in the layout of the "What GhostFence watches" rows.</summary>
    private CheckBox SwitchRow(Panel into, string label, string description, string tag, bool on, bool live, Func<bool, SettingsPatch> patch)
    {
        var sw = new CheckBox { Style = (Style)FindResource("Switch"), IsChecked = on, IsEnabled = live, Tag = tag, VerticalAlignment = VerticalAlignment.Top, Margin = new Thickness(0, 1, 0, 0) };
        AutomationProperties.SetName(sw, label);
        AutomationProperties.SetHelpText(sw, description);
        OnToggled(sw, () => Change(patch(sw.IsChecked == true)));
        var text = new StackPanel();
        text.Children.Add(Cell(label, bold: true));
        var d = Cell(description, quiet: true);
        (d.TextWrapping, d.TextTrimming) = (TextWrapping.Wrap, TextTrimming.None);
        text.Children.Add(d);
        into.Children.Add(TableRow([new GridLength(56), new GridLength(1, GridUnitType.Star)], sw, text));
        return sw;
    }

    /// <summary>A time as hours and minutes. Enter or leaving the box saves it, Escape undoes it, Up and Down move it by half an hour. Text that is not a time puts the old one back and says so.</summary>
    private TextBox TimeBox(string tag, string name, string stored, bool live, Func<string, SettingsPatch> patch)
    {
        var box = new TextBox { Text = stored, Style = (Style)FindResource("Field"), Width = 84, MaxLength = 5, Tag = tag, IsEnabled = live, HorizontalContentAlignment = HorizontalAlignment.Center, Margin = new Thickness(0, 0, 8, 0) };
        AutomationProperties.SetName(box, name);
        AutomationProperties.SetHelpText(box, "A time as hours and minutes, for example 22:30. Enter saves it, Escape undoes it, Up and Down change it by half an hour.");
        void Commit(string text)
        {
            if (_sBusy) return;
            if (!TryTime(text, out var v)) { box.Text = stored; _sNote = "Use a time like 22:30."; RenderSettings(true); return; }
            if (v != stored) _ = Change(patch(v));
            else box.Text = stored;
        }
        box.KeyDown += (_, e) =>
        {
            switch (e.Key)
            {
                case Key.Enter: Commit(box.Text); e.Handled = true; break;
                case Key.Escape: box.Text = stored; box.CaretIndex = box.Text.Length; e.Handled = true; break;
                case Key.Up or Key.Down when TryTime(box.Text, out var now):
                    var t = DateTime.ParseExact(now, "HH:mm", CultureInfo.InvariantCulture).AddMinutes(e.Key == Key.Up ? 30 : -30);
                    Commit(t.ToString("HH:mm", CultureInfo.InvariantCulture));
                    e.Handled = true;
                    break;
            }
        };
        box.LostKeyboardFocus += (_, _) => { if (box.Text != stored) Commit(box.Text); };
        return box;
    }

    // 4. Digest

    private void Digest(SettingsInfo s, bool live)
    {
        SettingsBody.Children.Add(Section("Daily digest", "One summary a day, at the time you choose, in place of pop-ups for anything that isn't critical."));
        var rows = new StackPanel();
        var on = s.Digest != "off" && s.Digest.Length > 0;
        SwitchRow(rows, "Send a daily digest", "Critical alerts still interrupt you at once.", "digest", on, live, v => new SettingsPatch(Digest: v ? "18:00" : "off"));
        if (on)
        {
            var row = new WrapPanel { Margin = new Thickness(56, 8, 0, 4) };
            row.Children.Add(Small("Send it at"));
            row.Children.Add(TimeBox("digest-time", "Digest time", s.Digest, live, v => new SettingsPatch(Digest: v)));
            rows.Children.Add(row);
        }
        SettingsBody.Children.Add(Panel(rows));
    }

    // 4a. Online file check: the Hybrid Analysis key. It goes to the monitor once, over the control pipe, and is never shown again; only "Key saved" or "No key" is.

    private HybridStatusInfo? _hyb;
    private string? _keyNote;
    private bool _keyBusy;

    private void HybridKeySection(bool live)
    {
        SettingsBody.Children.Add(Section("Online file check", "Look up a file's reputation on Hybrid Analysis when you press Check reputation in an alert's Details. Only the file's SHA-256 fingerprint is sent, never its name, location or contents. Switch it on under \"What GhostFence watches\"."));
        var rows = new StackPanel();
        var saved = _hyb?.KeySaved == true;
        rows.Children.Add(new TextBlock { Text = _hyb is null ? "Key state unknown" : saved ? "Key saved" : "No key", FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 10, 0, 6), Focusable = true });
        var box = new PasswordBox { MaxLength = 200, Width = 340, HorizontalAlignment = HorizontalAlignment.Left, Padding = new Thickness(8, 6, 8, 6), Tag = "hybrid-key", IsEnabled = live && !_keyBusy, Margin = new Thickness(0, 0, 0, 8) };
        AutomationProperties.SetName(box, "Hybrid Analysis API key");
        AutomationProperties.SetHelpText(box, "Paste your key, then choose Save key. It is stored encrypted on this computer and is never shown again.");
        rows.Children.Add(box);
        var bar = new WrapPanel { Margin = new Thickness(0, 0, 0, 10) };
        bar.Children.Add(Btn(saved ? "Replace key" : "Save key", saved ? "Replace the Hybrid Analysis key" : "Save the Hybrid Analysis key", "Stores the pasted key encrypted on this computer.", "hybrid-save", () => _ = SaveKey(box), primary: true, enabled: live && !_keyBusy));
        if (saved) bar.Children.Add(Btn("Remove key", "Remove the Hybrid Analysis key", "Deletes the saved key from this computer.", "hybrid-remove", () => _ = RemoveKey(), enabled: live && !_keyBusy));
        if (_keyNote is not null)
        {
            var note = new TextBlock { Text = _keyNote, Style = (Style)FindResource("Quiet"), VerticalAlignment = VerticalAlignment.Center, TextWrapping = TextWrapping.Wrap, Focusable = true };
            AutomationProperties.SetLiveSetting(note, AutomationLiveSetting.Polite);
            bar.Children.Add(note);
        }
        rows.Children.Add(bar);
        SettingsBody.Children.Add(Panel(rows));
    }

    private async Task SaveKey(PasswordBox box)
    {
        if (_keyBusy) return;
        if (box.Password.Trim().Length == 0) { _keyNote = "Paste your key first."; RenderSettings(true); return; }
        _keyBusy = true;
        var r = await SetClient.SetHybridKey(box.Password, _stop.Token);
        box.Clear();
        await KeyDone(r.State == ReadingState.Known, r, "Key saved.", "The key could not be saved. Nothing was changed.");
    }

    private async Task RemoveKey()
    {
        if (_keyBusy) return;
        _keyBusy = true;
        var r = await SetClient.ClearHybridKey(_stop.Token);
        await KeyDone(r.State == ReadingState.Known, r, "Key removed.", "The key could not be removed. Nothing was changed.");
    }

    private async Task KeyDone(bool ok, Reading<HybridKeyState> r, string done, string failed)
    {
        _keyNote = ok ? done : r.Reason == "refused:not_elevated" || r.State == ReadingState.Denied ? "This needs administrator rights. Nothing was changed." : failed;
        if (ok) _hyb = await _client.GetHybridStatus(_stop.Token) ?? _hyb;
        _keyBusy = false;
        RenderSettings(true);
    }

    // 4b. Export for analysis: the Host writes the files; this page only asks, then opens the folder it names.

    private void Export(bool live)
    {
        SettingsBody.Children.Add(Section("Export for analysis", "Save a report of what GhostFence found, to read yourself or to give to an AI assistant. Names, addresses and secrets are hidden as far as possible. Look through the files before you share them."));
        var rows = new StackPanel();
        LiveLogBlock(rows);
        var pick = new WrapPanel { Margin = new Thickness(0, 10, 0, 6) };
        pick.Children.Add(Small("Period"));
        foreach (var (days, label) in new[] { (1, "Last day"), (7, "Last 7 days"), (30, "Last 30 days") })
        {
            var rb = new RadioButton { Content = label, GroupName = "export-days", IsChecked = _exDays == days, Tag = "export-days:" + days, Margin = new Thickness(0, 0, 14, 0), IsEnabled = live && !_exBusy };
            AutomationProperties.SetName(rb, "Export period: " + label.ToLowerInvariant());
            var d = days;
            rb.Checked += (_, _) => { if (_exDays != d) { _exDays = d; _exNote = null; RenderSettings(); } };
            pick.Children.Add(rb);
        }
        rows.Children.Add(pick);
        var bar = new WrapPanel { Margin = new Thickness(0, 4, 0, 10) };
        bar.Children.Add(Btn(_exBusy ? "Working..." : "Export", "Export a findings report", "Writes a report for the chosen period and opens its folder. Nothing leaves this computer.", "export", () => _ = ExportReport(), primary: true, enabled: live && !_exBusy));
        if (_exNote is not null)
        {
            var note = new TextBlock { Text = _exNote, Style = (Style)FindResource("Quiet"), VerticalAlignment = VerticalAlignment.Center, TextWrapping = TextWrapping.Wrap, Focusable = true };
            AutomationProperties.SetLiveSetting(note, AutomationLiveSetting.Polite);
            bar.Children.Add(note);
        }
        rows.Children.Add(bar);
        SettingsBody.Children.Add(Panel(rows));
    }

    /// <summary>The live findings log: one calm sentence, the whole path of today's file (wrapped, never cut), and two buttons. The Host writes it; this page only shows where.</summary>
    private void LiveLogBlock(StackPanel rows)
    {
        if (_liveLog is not { } l) return;
        var last = Local(l.LastEntryAt);
        var sentence = !l.Enabled ? "The live findings log is off. You can switch it on under \"What GhostFence watches\"."
            : l.State == "problem" ? "GhostFence could not write the live log just now. It keeps watching, and tries again."
            : last is null ? "The live findings log is on. Nothing has been written today yet."
            : $"Writing to today's log, last entry {last.Value.ToString("HH:mm", CultureInfo.CurrentCulture)}.";
        var note = new TextBlock { Text = sentence, Style = (Style)FindResource("Quiet"), TextWrapping = TextWrapping.Wrap, Focusable = true, Margin = new Thickness(0, 10, 0, 6) };
        AutomationProperties.SetLiveSetting(note, AutomationLiveSetting.Polite);
        rows.Children.Add(note);
        var path = new TextBox { Text = l.Path, IsReadOnly = true, TextWrapping = TextWrapping.Wrap, Style = (Style)FindResource("Field"), Tag = "livelog-path", Margin = new Thickness(0, 0, 0, 6) };
        AutomationProperties.SetName(path, "Today's live log file");
        rows.Children.Add(path);
        var bar = new WrapPanel { Margin = new Thickness(0, 2, 0, 6) };
        bar.Children.Add(Btn("Copy path", "Copy the path of today's live log", "Puts the full path on the clipboard.", "livelog-copy", () =>
        {
            try { Clipboard.SetText(l.Path); _exNote = "Path copied."; } catch (System.Runtime.InteropServices.COMException) { _exNote = "The path could not be copied. Select it and press Ctrl+C."; }
            RenderSettings(true);
        }));
        bar.Children.Add(Btn("Open folder", "Open the live log folder", "Opens the folder that holds the daily log files.", "livelog-open", () =>
        {
            if (!Directory.Exists(l.Folder)) { _exNote = "The folder does not exist yet. It appears with the first entry."; RenderSettings(true); return; }
            try { Process.Start("explorer.exe", $"\"{l.Folder}\""); } catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException) { _exNote = "The folder could not be opened."; RenderSettings(true); }
        }));
        rows.Children.Add(bar);
    }

    private async Task ExportReport()
    {
        if (_exBusy) return;
        (_exBusy, _exNote) = (true, "Working on it. This can take a few seconds.");
        RenderSettings();
        var r = await _client.ExportReport(_exDays, _stop.Token);
        _exBusy = false;
        if (r is { State: ReadingState.Known, Value: { } v })
        {
            _exNote = $"Done. The files are in {v.Folder}.{(v.Truncated ? " Some detail was left out to keep them small." : "")}";
            if (Directory.Exists(v.Folder)) { try { Process.Start("explorer.exe", $"\"{v.Folder}\""); } catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException) { _exNote += " The folder could not be opened."; } }
        }
        else
            _exNote = "Could not export: " + (r.Reason switch
            {
                "export:busy" => "another export is already running. Try again in a moment.",
                "export:timeout" => "it took too long and was stopped.",
                "export:write_failed" => "the files could not be saved.",
                Why.Denied => "this account is not allowed to ask for it.",
                Why.Down => "GhostFence is not running.",
                _ => "GhostFence did not answer as expected.",
            });
        RenderSettings();
    }

    // 5. History

    private static readonly GridLength[] HistoryColumns = [new(130), new(1, GridUnitType.Star), GridLength.Auto];

    private void Recent(SettingsInfo s, bool live)
    {
        SettingsBody.Children.Add(Section("History", "The latest changes to these settings, newest first."));
        var rows = new StackPanel();
        var list = s.History.OrderByDescending(h => Local(h.At) ?? DateTime.MinValue).Take(8).ToList();
        if (list.Count == 0) rows.Children.Add(new TextBlock { Text = "No changes yet.", Style = (Style)FindResource("Quiet"), Margin = new Thickness(0, 10, 0, 10) });
        var first = new HashSet<string>();
        foreach (var h in list)
        {
            var latest = first.Add(h.What);   // newest first: only the latest change of a setting can be put back
            var when = Local(h.At) is { } t ? t.ToString(t.Date == DateTime.Today ? "t" : "MMM d, t") : "";
            var sentence = $"{Label(h.What)} changed from {Value(h.What, h.Old)} to {Value(h.What, h.New)}.";
            var text = Cell(sentence);
            (text.TextWrapping, text.TextTrimming) = (TextWrapping.Wrap, TextTrimming.None);
            text.Margin = new Thickness(0, 0, 12, 0);
            var patch = PutBack(h);
            var back = Btn("Put back", "Put back: " + sentence, latest ? "Sets it back to the earlier value. Asks you to confirm if that lowers protection." : "A newer change replaced this one, so only the newest change of each setting can be put back.", "back:" + h.At + h.What,
                () => { if (patch is not null) _ = Change(patch); }, enabled: live && latest && patch is not null);
            back.Margin = new Thickness(0);
            rows.Children.Add(Rule(TableRow(HistoryColumns, Cell(when, quiet: true), text, back)));
        }
        SettingsBody.Children.Add(Panel(rows));
    }

    /// <summary>The patch that sets one recorded change back; null when the change is of a kind this page does not know how to send.</summary>
    private static SettingsPatch? PutBack(SettingsChange h) => h.What switch
    {
        "alert_level" => new SettingsPatch(AlertLevel: h.Old),
        "snooze_until" => new SettingsPatch(SnoozeUntil: Active(h.Old, out _) ? h.Old : ""),   // an old pause that has already ended is not worth restoring
        "quiet_hours" => new SettingsPatch(QuietHours: h.Old),
        "digest" => new SettingsPatch(Digest: h.Old),
        _ when h.What.StartsWith("feature.", StringComparison.Ordinal) && h.Old is "on" or "off" => new SettingsPatch(Features: new Dictionary<string, string> { [h.What] = h.Old }),
        _ => null,
    };
}
