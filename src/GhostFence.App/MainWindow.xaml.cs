using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Threading;
using GhostFence.Client;
using GhostFence.Safety;
using Path = System.IO.Path;

namespace GhostFence.App;

internal sealed record OpenItem(string Key, string Class, string Category, string Target, string Reasons, string Since, bool Notable);
internal sealed record Member(string Key, string Category, string Target);
internal sealed record IncidentBody(List<Member> Members);
internal sealed record IncidentDetail(IncidentBody Incident, string Narrative, SheetInfo? Sheet = null);

/// <summary>A card that a screen reader can see as one named group (a plain Border has no automation peer, so its name would never be read).</summary>
internal sealed class CardBorder : Border
{
    protected override System.Windows.Automation.Peers.AutomationPeer OnCreateAutomationPeer() => new CardPeer(this);

    private sealed class CardPeer(CardBorder owner) : System.Windows.Automation.Peers.FrameworkElementAutomationPeer(owner)
    {
        protected override System.Windows.Automation.Peers.AutomationControlType GetAutomationControlTypeCore() => System.Windows.Automation.Peers.AutomationControlType.Group;
        protected override string GetClassNameCore() => "Card";
    }
}

/// <summary>One window, one loop: status from the monitor, then the lists it names. It shows what the backend said and judges nothing (docs/ux/wording.md).</summary>
public partial class MainWindow : Window
{
    // The pipe can be pointed at the replay server to look at states without waiting for them; then nothing is announced or remembered.
    private static readonly string Pipe = Environment.GetEnvironmentVariable("GHOSTFENCE_PIPE") ?? "ghostfence";
    private static readonly bool Rehearsal = Pipe != "ghostfence";

    private readonly GhostFenceClient _client = new(Pipe);
    private readonly CtlClient _ctl = new(Environment.GetEnvironmentVariable("GHOSTFENCE_CTL_PIPE") ?? "ghostfence-ctl");
    private readonly CancellationTokenSource _stop = new();
    private readonly Tray _tray;
    private readonly string _seenFile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "GhostFence", "ui-alert-seq.txt");
    private readonly DispatcherTimer _tick = new() { Interval = TimeSpan.FromSeconds(5) };
    private readonly DispatcherTimer _live = new() { Interval = TimeSpan.FromSeconds(2) };
    private bool _stale;   // lists were not redrawn because the window was hidden
    private bool _quitting, _toldAboutTray;
    private Reading<StatusInfo> _last = Reading<StatusInfo>.Unknown();

    public MainWindow()
    {
        InitializeComponent();
        Look.Frame(this);
        Filters();
        _tray = new Tray(Bring, () => Exit(false), () => Exit(true),
            page => { Bring(); (page switch { "Review" => NavReview, "Seen" => NavSeen, "Record" => NavRecord, _ => NavNow }).IsChecked = true; });
        Closing += OnClosing;
        PreviewKeyDown += (_, e) =>   // Ctrl+1..5 switch the five pages
        {
            if (Keyboard.Modifiers != ModifierKeys.Control) return;
            var nav = e.Key switch { Key.D1 or Key.NumPad1 => NavNow, Key.D2 or Key.NumPad2 => NavReview, Key.D3 or Key.NumPad3 => NavSeen, Key.D4 or Key.NumPad4 => NavRecord, Key.D5 or Key.NumPad5 => NavSettings, _ => null };
            if (nav is null) return;
            nav.IsChecked = true;
            nav.Focus();
            e.Handled = true;
        };
        StartButton.Click += (_, _) => StartMonitor();
        WatchToggle.Click += (_, _) => { var open = WatchTable.Visibility != Visibility.Visible; WatchTable.Visibility = open ? Visibility.Visible : Visibility.Collapsed; WatchToggle.Content = open ? "Hide details" : "Show details"; Watching(); };
        OlderButton.Click += async (_, _) => await Guarded(LoadOlder);
        ElevateButton.Click += (_, _) => Elevate();
        UndoButton.Click += async (_, _) => { if (_noteAction is { } act) await act(); };
        _undoTimer.Tick += (_, _) => { _undoTimer.Stop(); _undo = null; _noteAction = null; Undone.Visibility = Visibility.Collapsed; };   // runs only while the note is showing
        foreach (var (nav, page) in new (RadioButton, UIElement)[] { (NavNow, PageNowHost), (NavReview, PageReview), (NavSeen, PageSeen), (NavRecord, PageRecord), (NavSettings, PageSettings) })
            nav.Checked += (_, _) =>
            {
                foreach (var p in new UIElement[] { PageNowHost, PageReview, PageSeen, PageRecord, PageSettings }) p.Visibility = p == page ? Visibility.Visible : Visibility.Collapsed;
                if (page == PageSettings) _ = LoadSettings();
            };
        _tick.Tick += (_, _) => { if (_last.State != ReadingState.Known) Header(_last); Watching(); SettingsTick(); };   // a Known header only changes with a refresh, which redraws it
        var meter = new Meter();
        _live.Tick += (_, _) => MeterText.Text = meter.Read() is { } m ? $"CPU {m.Cpu:0.0}%   ·   Memory {m.Mb:0} MB" : "";
        // Nothing is drawn while hidden in the tray, so neither timer runs then and the list work waits until the window is shown again.
        IsVisibleChanged += (_, _) =>
        {
            if (!IsVisible) { _tick.Stop(); _live.Stop(); return; }
            _tick.Start(); _live.Start();
            Header(_last); Watching();
            if (_stale) _ = Guarded(Refresh);
            if (PageSettings.Visibility == Visibility.Visible) _ = LoadSettings();   // what the page showed may be old after a stay in the tray
        };
        Closed += (_, _) => meter.Dispose();
        MinBtn.Click += (_, _) => WindowState = WindowState.Minimized;
        MaxBtn.Click += (_, _) => WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
        CloseBtn.Click += (_, _) => Close();   // OnClosing decides: hide to the tray, or quit
        StateChanged += (_, _) =>
        {
            MaxBtn.Content = WindowState == WindowState.Maximized ? "\uE923" : "\uE922";
            MaxBtn.ToolTip = WindowState == WindowState.Maximized ? "Restore" : "Maximize";
            AutomationProperties.SetName(MaxBtn, WindowState == WindowState.Maximized ? "Restore window" : "Maximize window");
            Shell.Margin = WindowState == WindowState.Maximized ? new Thickness(7, 7, 7, 0) : new Thickness(0);
        };
   // a maximised window overhangs the screen by its resize border
    }

    public void Bring()
    {
        Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();
    }

    public async void Start()
    {
        StartMonitor();
        await foreach (var reading in _client.WatchAsync(_stop.Token))
        {
            _last = reading;
            Header(reading);
            if (!await Guarded(Refresh)) { _alertsLoaded = false; Header(reading); }   // a failed read must not leave an old "nothing" on screen
        }
    }

    private void StartMonitor()
    {
        try { Monitor.EnsureRunning(); }
        catch (Win32Exception e) { SubLine.Text = "The monitor could not be started: " + e.Message; }
    }

    internal void Elevate()
    {
        _quitting = true;
        if (Monitor.RestartElevated()) { _tray.Dispose(); Application.Current.Shutdown(); return; }
        _quitting = false;
        SubLine.Text = "The Windows prompt was closed. Nothing was changed.";
    }

    private void Exit(bool stopMonitor)
    {
        if (stopMonitor && !Monitor.Stop())
        {
            MessageBox.Show("The monitor was started as administrator, so it can only be stopped from GhostFence running as administrator.", "GhostFence");
            return;
        }
        _quitting = true;
        _stop.Cancel();
        _tray.Dispose();
        Application.Current.Shutdown();
    }

    private void OnClosing(object? sender, CancelEventArgs e)
    {
        if (_quitting) return;
        e.Cancel = true;   // closing the window keeps watching; quitting is in the tray menu
        Hide();
        if (_toldAboutTray) return;
        _toldAboutTray = true;
        _tray.Notify("GhostFence is still watching", "Right-click its icon to quit.", Bring);
    }

    /// <summary>A list that cannot be fetched keeps what it showed; the header already says what is wrong with the connection.</summary>
    private async Task<bool> Guarded(Func<Task> work)
    {
        try { await work(); return true; }
        catch (Exception e) when (e is IOException or TimeoutException or ContractException or UnauthorizedAccessException or UntrustedServerException) { return false; }
    }

    private static bool Full(StatusInfo s) => s.Coverage.All(c => c.State is "ok" or "off");   // "off" is a choice the person made, not a source that cannot be read

    // ---- header and monitor card ------------------------------------------------------------------------------------------

    private int _alertCount, _flagged;
    private bool _alertsLoaded;                    // true only while the last attempt to read the alert list succeeded
    private Page<OpenItem> _open = new([], 0, false);
    private HashSet<string> _inAlert = [];         // items already shown as an alert are not listed again under Review

    /// <summary>Only Critical and High earn the one warm colour the theme has (its red); Medium stays in the ordinary edge. They differ by the chip's shape and word, not by a second hue.</summary>
    private static string? Tone(string severity) => severity.ToLowerInvariant() is "critical" or "high" ? "Alert" : null;

    private void Header(Reading<StatusInfo> r)
    {
        var full = r.Value is { } v && Full(v);
        var (state, help) = r.State switch
        {
            ReadingState.Known => ("Watching", ""),
            ReadingState.Stale when r.Reason == Why.NoReport => ("Starting…", "The first look around takes a moment."),
            ReadingState.Stale => ($"Not heard from the monitor since {Clock(r.Value?.Monitor.UpdatedAt)}", "It may have stopped."),
            ReadingState.Denied => ("Not watching", "This account isn't allowed to talk to GhostFence. An administrator can allow it."),
            ReadingState.Unavailable when r.Reason == Why.Version => ("Not watching", "GhostFence's app is older than its monitor. Update the app to match."),
            ReadingState.Unavailable when r.Reason == Why.Untrusted => ("Not watching", "The program answering is not the installed monitor. Nothing was sent to it."),
            ReadingState.Unavailable when Monitor.Running => ("Starting…", "The first look around takes a moment."),
            ReadingState.Unavailable => ("Not watching", "GhostFence isn't running, so nothing is being watched."),
            _ => ("Connecting…", ""),
        };

        if (r.State == ReadingState.Known)
        {
            (Headline.Text, SubLine.Text) = _alertCount switch
            {
                1 => ("1 alert needs a look", "Choose what GhostFence should do about it."),
                > 1 => ($"{_alertCount} alerts need a look", "Choose what GhostFence should do about each."),
                _ => (NowText.Headline, NowText.Idle(_alertsLoaded, full, r.Value?.Gaps is { Recent: > 0 })),   // the owner chose the wording (2026-12-22); it shows only when it is known to be true
            };
        }
        else (Headline.Text, SubLine.Text) = (state, help);
        MonitorLine.Text = state;
        MonitorDot.SetResourceReference(Shape.FillProperty, r.State == ReadingState.Known ? "Pos" : "Alert");
        var host = r.Value?.Health.FirstOrDefault(h => h.Name == "host")?.Detail ?? "";
        MonitorDetail.Text = Regex.Match(host, @"up since ([0-9\- :]+)Z") is { Success: true } up
            && DateTime.TryParse(up.Groups[1].Value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var since)
            ? $"On since {Clock(since.ToUniversalTime().ToString("o"))}".Replace(' ', '\u00A0') : "";   // no spaces to break at: it stays on one line

        StartButton.Visibility = !Monitor.Service && !Monitor.Running && r.State == ReadingState.Unavailable && r.Reason == Why.Down ? Visibility.Visible : Visibility.Collapsed;
        // With the service, this window's rights change nothing about what is seen; decisions ask for them when they need them.
        ElevateButton.Visibility = !Monitor.Service && !Monitor.Elevated && r.Value is not null && !full ? Visibility.Visible : Visibility.Collapsed;
        if (r.State is not (ReadingState.Known or ReadingState.Stale)) _tray.Set(0, true, "GhostFence: not fully watching. " + help);
    }

    // ---- everything the monitor lists ----------------------------------------------------------------------------------------

    private async Task Refresh()
    {
        if (_last is not { Value: { } s, State: ReadingState.Known or ReadingState.Stale }) return;
        var alerts = await _client.AlertsAsync(false, _stop.Token);
        var show = IsVisible;   // hidden in the tray: the alert count and notice below still run, the lists wait for the window
        if (show)
        {
            var open = await _client.CallAsync<Page<OpenItem>>("findings.open", new { }, _stop.Token);   // only what the monitor flagged
            var members = new HashSet<string>();
            var cards = new List<(AlertCard A, IncidentDetail? D)>();
            var live = new HashSet<string>(alerts.Items.Select(a => a.Id));
            foreach (var gone in _incidents.Keys.Where(k => !live.Contains(k)).ToList()) _incidents.Remove(gone);
            _expanded.IntersectWith(live);
            foreach (var a in alerts.Items)
            {
                var d = await Incident(a);
                cards.Add((a, d));
                foreach (var m in d?.Incident.Members ?? []) members.Add(m.Key);
            }
            // The cards are redrawn only when an alert or its age text changed, so an open Details, the scroll position and the selection stay put.
            var sig = string.Join('\n', cards.Select(c => $"{Version(c.A)}|{Age(c.A.LastSeen)}|{c.D is null}"));
            if (sig != _alertsSig)
            {
                _alertsSig = sig;
                Alerts.Children.Clear();
                foreach (var (a, d) in cards) Alerts.Children.Add(Card(a, d));
            }
            (_open, _inAlert) = (open, members);
        }
        _alertCount = alerts.Total;
        _alertsLoaded = true;
        _status = s;
        Header(_last);
        if (show)
        {
            Watching();
            Review();
            NavNow.Content = alerts.Total > 0 ? $"Now  ·  {alerts.Total}" : "Now";
            NavReview.Content = _flagged > 0 ? $"Review  ·  {_flagged}" : "Review";
        }

        var limited = _last.State != ReadingState.Known;   // the slash means the monitor itself is not answering, not that a corner is dim
        var tip = alerts.Total switch
        {
            0 => limited ? "GhostFence: not fully watching"
                : !Full(s) ? "GhostFence: monitoring active. Some sources can't be read yet."
                : s.Gaps is { Recent: > 0 } ? "GhostFence: monitoring active. Some events may have been missed."
                : "GhostFence: monitoring active. Nothing to alert.",
            1 => "GhostFence: 1 alert needs a look",
            var n => $"GhostFence: {n} alerts need a look",
        };
        _tray.Set(alerts.Total, limited, tip);
        _stale = !show;
        if (show) { await History(); await Seen(); }
        if (!Rehearsal) await Notify();
    }

    // One incident.get per alert and revision of that alert, not one per refresh.
    private readonly Dictionary<string, (string Version, IncidentDetail Detail)> _incidents = [];
    private readonly HashSet<string> _expanded = [];   // alerts whose Details are open: they stay open when the card is redrawn
    private string? _alertsSig, _reviewSig, _seenSig, _activitySig;

    private static string Version(AlertCard a) => $"{a.Id}|{a.Severity}|{a.Status}|{a.Members}|{a.LastSeen}|{a.Evidence}|{a.Why}|{a.Title}|{a.PartialCoverage}";

    private async Task<IncidentDetail?> Incident(AlertCard a)
    {
        var v = Version(a);
        if (_incidents.TryGetValue(a.Id, out var hit) && hit.Version == v) return hit.Detail;
        IncidentDetail? d = null;
        await Guarded(async () => d = await _client.CallAsync<IncidentDetail>("incidents.get", new { id = a.Id }, _stop.Token));
        if (d is not null) _incidents[a.Id] = (v, d);
        return d;
    }

    private async Task Notify()
    {
        long seen = 0;
        try { if (File.Exists(_seenFile)) long.TryParse(await File.ReadAllTextAsync(_seenFile), out seen); } catch (IOException) { }
        var pending = await _client.PendingAlertsAsync(seen, _stop.Token);
        if (pending.Items.Count == 0) return;
        if (pending.Items is [var one])
            _tray.Notify(Look.Brief(one.Title, 60), Look.Brief(one.Why, 190) + $"\n{one.Severity} · Evidence: {one.Evidence}", Bring);   // a Windows balloon holds 255 characters of text
        else _tray.Notify("GhostFence", $"{pending.Total} alerts while you were away", Bring);
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_seenFile)!);
            await File.WriteAllTextAsync(_seenFile, pending.Items.Max(a => a.AlertSeq ?? 0).ToString(CultureInfo.InvariantCulture));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    // ---- the console: what is being watched, and what happened -------------------------------------------------------------------

    private int _filter;                       // which activity to show: 0 what was flagged, 1 your decisions, 2 everything the monitor wrote down
    private StatusInfo? _status;
    private readonly SortedDictionary<long, LedgerRow> _rows = new();   // every ledger row loaded so far, by sequence number
    private bool _olderExists;

    private static readonly GridLength[] WatchColumns = [new(1, GridUnitType.Star), new(80), new(130), new(80)];
    private static readonly GridLength[] ActivityColumns = [new(120), new(120), new(1, GridUnitType.Star)];

    /// <summary>A number sits flush right in its column; <paramref name="gap"/> keeps it clear of the text column that follows.</summary>
    private TextBlock Cell(string text, bool quiet = false, bool right = false, bool bold = false, string? colour = null, bool gap = false)
    {
        var t = new TextBlock { Text = text, TextAlignment = right ? TextAlignment.Right : TextAlignment.Left, TextTrimming = TextTrimming.CharacterEllipsis, TextWrapping = TextWrapping.NoWrap, VerticalAlignment = VerticalAlignment.Top, Margin = new Thickness(0, 0, gap ? 32 : 0, 0) };
        if (quiet) t.Style = (Style)FindResource("Quiet");
        if (bold) t.FontWeight = FontWeights.SemiBold;
        if (colour is not null) t.SetResourceReference(TextBlock.ForegroundProperty, colour);
        return t;
    }

    /// <summary>A very faint hairline under a row (the theme edge colour is already translucent).</summary>
    private static Border Rule(UIElement row)
    {
        var b = new Border { Child = row, BorderThickness = new Thickness(0, 0, 0, 1) };
        b.SetResourceReference(Border.BorderBrushProperty, "Edge");
        return b;
    }

    private static Grid TableRow(GridLength[] columns, params UIElement[] cells)
    {
        var row = new Grid { Margin = new Thickness(0, 6, 0, 6) };
        foreach (var c in columns) row.ColumnDefinitions.Add(new ColumnDefinition { Width = c });
        for (var i = 0; i < cells.Length; i++) { Grid.SetColumn(cells[i], i); row.Children.Add(cells[i]); }
        return row;
    }

    /// <summary>What GhostFence looks at, with no setup: the four lists it compares against its first snapshot, and the places it listens to as things happen.</summary>
    private StatusInfo? _wStatus;
    private Page<OpenItem>? _wOpen;
    private long _wMinute;
    private bool _wBuilt;

    private void Watching()
    {
        if (_status is not { } s) { WatchTable.Children.Clear(); return; }
        // Redrawn only when what it shows can have changed: new data, the age text (minutes), or the table being opened.
        var minute = DateTime.Now.Ticks / TimeSpan.TicksPerMinute;
        var table = WatchTable.Visibility == Visibility.Visible;
        if (ReferenceEquals(s, _wStatus) && ReferenceEquals(_open, _wOpen) && minute == _wMinute && table == _wBuilt) return;
        (_wStatus, _wOpen, _wMinute, _wBuilt) = (s, _open, minute, table);
        string Count(string sensor) => s.Coverage.FirstOrDefault(x => x.Sensor == sensor)?.Items?.ToString("N0") ?? "–";
        WatchSummary.Text = $"Watching {Count("sensor:process")} programs · {Count("sensor:service")} services · {Count("sensor:task")} tasks · {Count("sensor:autorun")} startup entries · And all Windows logs";
        if (!table) return;   // collapsed: the one-line summary is all that shows
        WatchTable.Children.Clear();
        WatchTable.Children.Add(Rule(TableRow(WatchColumns, Cell("Source", quiet: true), Cell("Items", quiet: true, right: true, gap: true), Cell("Last checked", quiet: true), Cell("Flagged", quiet: true, right: true))));

        foreach (var (name, looks, sensor, categories) in new[]
        {
            ("Programs", "Every program that starts", "sensor:process", new[] { "Executable" }),
            ("Services", "Windows services", "sensor:service", new[] { "Service" }),
            ("Scheduled tasks", "Tasks set to run later", "sensor:task", new[] { "ScheduledTask" }),
            ("Startup entries", "Run keys and startup folders", "sensor:autorun", new[] { "Autorun", "Startup" }),
            ("Listening ports", "Programs waiting for connections", "sensor:listeners", new[] { "Listener" }),
        })
        {
            var c = s.Coverage.FirstOrDefault(x => x.Sensor == sensor);
            var source = new StackPanel();
            source.Children.Add(Cell(name, bold: true));
            source.Children.Add(Cell(looks, quiet: true));
            if (c?.State is not "ok")
                source.Children.Add(Cell(c?.State switch { "partial" => $"{c.Hidden} hidden", "error" => "not visible", "stale" => "may be stuck", "off" => "switched off by you", _ => "no report yet" }, quiet: true, colour: "Text"));
            var flagged = _open.Items.Count(i => categories.Contains(i.Category));
            WatchTable.Children.Add(Rule(TableRow(WatchColumns, source, Cell(c?.Items?.ToString("N0") ?? "–", right: true, gap: true), Cell(c?.UpdatedAt is { } u ? Age(u) : "not yet"),
                Cell(flagged.ToString(), right: true, bold: flagged > 0, colour: flagged > 0 ? "Accent" : null))));
        }

        // Windows logs and registry keys are listened to as things happen, so there is no "last checked".
        void Listening(string name, List<HealthInfo> rows, string looks)
        {
            var source = new StackPanel();
            source.Children.Add(Cell(name, bold: true));
            var detail = Cell(looks, quiet: true);
            detail.ToolTip = Display.Detail(looks, 600);
            source.Children.Add(detail);
            if (rows.Count(h => h.Status == "error") is > 0 and var bad) source.Children.Add(Cell($"{bad} not reading", quiet: true, colour: "Text"));
            WatchTable.Children.Add(Rule(TableRow(WatchColumns, source, Cell(rows.Count(h => h.Status == "ok").ToString(), right: true, gap: true), Cell("as it happens"), Cell("–", right: true))));
        }
        var logs = s.Health.Where(h => h.Name.StartsWith("events:", StringComparison.Ordinal)).ToList();
        var places = s.Health.Where(h => h.Name.StartsWith("registry:", StringComparison.Ordinal) || h.Name.StartsWith("dir:", StringComparison.Ordinal)).ToList();
        if (logs.Count > 0) Listening("Windows logs", logs, string.Join(", ", logs.Where(h => h.Status == "ok").Select(h => Look.Channel(h.Name))));
        if (places.Count > 0) Listening("Registry keys and folders", places, "Run keys, Winlogon, services, the Startup and Tasks folders");
    }

    private void Filters()
    {
        FilterBar.Children.Clear();
        foreach (var (label, index) in new[] { ("Flagged", 0), ("Your decisions", 1), ("Everything", 2) })
        {
            var b = new Button { Content = label, Margin = new Thickness(0, 0, 8, 0) };
            AutomationProperties.SetHelpText(b, $"Show {label.ToLowerInvariant()} in the activity list.");
            if (_filter == index) { b.Style = (Style)FindResource("Primary"); AutomationProperties.SetItemStatus(b, "Selected"); }   // the chosen view is the one solid button here; a screen reader is told too
            b.Click += (_, _) => { _filter = index; Filters(); FilterBar.Children[index].Focus(); ShowActivity(); };   // the row was rebuilt: the keyboard stays on the choice just made
            FilterBar.Children.Add(b);
        }
    }

    // ---- alerts and review ----------------------------------------------------------------------------------------------------

    /// <summary>What the Details sheet may offer for the online file check; a lookup goes to the Host over the control pipe, which sends only the SHA-256.</summary>
    private SheetView.Reputation? Reputation() => _hyb is { } h
        ? new SheetView.Reputation(!h.OnlineCheck ? "off" : h.KeySaved ? "ready" : "nokey", sha => SetClient.HybridLookup(sha, _stop.Token), sha => _client.GetHybridResult(sha, _stop.Token)) : null;

    /// <summary>One row per alert, the way a Review row reads: what happened, which program, why, and the question. The backend's narrative opens under Details.</summary>
    private Border Card(AlertCard a, IncidentDetail? d)
    {
        var first = d?.Incident.Members.FirstOrDefault();
        var more = (d?.Incident.Members.Select(m => m.Target).Distinct(StringComparer.OrdinalIgnoreCase).Count() ?? 0) - 1;   // other targets, not other entries for the same one

        var buttons = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Top, Margin = new Thickness(16, 0, 0, 0) };
        var ack = new Button { Content = "Acknowledge", Margin = new Thickness(0, 0, 8, 0) };   // two buttons on the alert itself, no window first (owner, 2026-12-25)
        ack.Click += async (_, _) => await Quick(a.Id, "trust", a.Title);
        var defer = new Button { Content = "Defer", Margin = new Thickness(0, 0, 8, 0) };
        defer.Click += async (_, _) => await Quick(a.Id, "ack", a.Title);
        var details = new StackPanel { Margin = new Thickness(0, 12, 0, 0) };
        var open = new Button { Content = "Details" };
        var title = Display.Compact(a.Title, 120);
        AutomationProperties.SetName(ack, "Acknowledge alert: " + title);
        AutomationProperties.SetHelpText(ack, "Yes, this was expected. Trusts these exact items; GhostFence tells you again if they change. You can undo it.");
        AutomationProperties.SetName(defer, "Defer alert: " + title);
        AutomationProperties.SetHelpText(defer, "Not now. Hides this alert until it gets worse. You can undo it.");
        AutomationProperties.SetName(open, "Details of alert: " + title);
        AutomationProperties.SetHelpText(open, "Shows or hides the explanation under this alert.");
        void Fill(IncidentDetail full)
        {
            if (full.Sheet is { } sheet) details.Children.Add(SheetView.Build(this, sheet, Reputation()));
            else foreach (var line in full.Narrative.Split('\n')) details.Children.Add(Quiet(Display.Detail(line.TrimEnd('\r'), 400)));   // an older monitor sends no sheet
            _expanded.Add(a.Id);
        }
        open.Click += async (_, _) =>
        {
            if (details.Children.Count > 0) { details.Children.Clear(); _expanded.Remove(a.Id); return; }
            await Guarded(async () =>
            {
                _hyb = await _client.GetHybridStatus(_stop.Token) ?? _hyb;   // so the sheet knows whether to offer the online check
                Fill(await _client.CallAsync<IncidentDetail>("incidents.get", new { id = a.Id }, _stop.Token));
            });
        };
        if (d is not null && _expanded.Contains(a.Id)) Fill(d);
        buttons.Children.Add(ack);
        buttons.Children.Add(defer);
        buttons.Children.Add(open);
        DockPanel.SetDock(buttons, Dock.Right);

        var head = new DockPanel();
        var chip = Severity(a.Severity);
        DockPanel.SetDock(chip, Dock.Left);
        head.Children.Add(chip);
        head.Children.Add(new TextBlock { Text = title, FontFamily = (FontFamily)FindResource("Display"), FontSize = 18, FontWeight = FontWeights.SemiBold, TextTrimming = TextTrimming.CharacterEllipsis });
        var text = new StackPanel();
        text.Children.Add(head);
        if (first is not null && first.Category != "Event")   // an event has no file: its key is a record number, and the title already says what happened
        {
            var which = new TextBlock { TextWrapping = TextWrapping.NoWrap, TextTrimming = TextTrimming.CharacterEllipsis, Margin = new Thickness(0, 6, 0, 0), ToolTip = Display.Detail(first.Target, 32767) };   // the header line is shortened; the tooltip and the Details sheet carry the whole path
            which.Inlines.Add(new Run(Look.Name(first.Target)) { FontWeight = FontWeights.SemiBold });
            var where = new Run("   " + Display.Compact(first.Target, 44) + (more > 0 ? $"   +{more} more" : "")) { FontFamily = (FontFamily)FindResource("Mono"), FontSize = 12 };
            where.SetResourceReference(TextElement.ForegroundProperty, "Text2");
            which.Inlines.Add(where);
            text.Children.Add(which);
        }
        var why = Line(Display.Compact(a.Why, 300));
        why.Margin = new Thickness(0, 4, 0, 2);
        text.Children.Add(why);
        text.Children.Add(Quiet($"Evidence: {a.Evidence} · {Age(a.LastSeen)}" + (a.PartialCoverage ? " · GhostFence could only see part of this." : "")));

        var row = new DockPanel();
        row.Children.Add(buttons);
        if (first is not null)
        {
            var icon = Pictogram(first.Target, first.Category);
            icon.VerticalAlignment = VerticalAlignment.Top;
            icon.Margin = new Thickness(0, 2, 14, 0);
            DockPanel.SetDock(icon, Dock.Left);
            row.Children.Add(icon);
        }
        row.Children.Add(text);
        var body = new StackPanel();
        body.Children.Add(row);
        body.Children.Add(details);

        // Critical and High earn the red edge; Medium keeps the ordinary one.
        var card = new CardBorder { Style = (Style)FindResource("Card"), Child = body, Padding = new Thickness(16, 12, 16, 12) };
        if (Tone(a.Severity) is { } tone) { card.BorderThickness = new Thickness(1.5); card.SetResourceReference(Border.BorderBrushProperty, tone); }
        AutomationProperties.SetName(card, $"{a.Severity} alert: {title}. {Display.Compact(a.Why, 300)} Evidence: {a.Evidence}.");   // the severity is a word here, not only the red edge
        return card;
    }

    /// <summary>Review lists what the monitor flagged and no alert already covers. What it judged ordinary (a Windows component that ran for the first time) is not listed anywhere you have to look.</summary>
    private void Review()
    {
        // A Windows event is a one-off fact with nothing to trust or remove, so it leaves this list after a week; Record keeps it.
        var flagged = _open.Items.Where(i => i.Notable && !_inAlert.Contains(i.Key) && !(Look.IsEvent(i.Category) && Look.OlderThan(i.Since, TimeSpan.FromDays(7)))).ToList();
        _flagged = flagged.Count;
        ReviewSub.Text = flagged.Count == 0 ? "Nothing to review." : "These did not raise an alert. Look at them when you have a minute.";
        var sig = string.Join('\n', flagged.Take(60).Select(i => $"{i}|{Age(i.Since)}")) + "|" + flagged.Count;
        if (sig == _reviewSig) return;   // unchanged: keep the rows (and the scroll position) as they are
        _reviewSig = sig;
        ReviewList.Children.Clear();
        foreach (var i in flagged.Take(60)) ReviewList.Children.Add(ReviewRow(i));
        if (flagged.Count > 60) ReviewList.Children.Add(Quiet($"+{flagged.Count - 60} more"));
    }

    private FrameworkElement Pictogram(string target, string category)
    {
        FrameworkElement p = Look.IconOf(target) is { } image
            ? new Image { Source = image, Width = 32, Height = 32 }
            : new TextBlock { Text = category switch { "Service" => "\uE713", "ScheduledTask" => "\uE823", "Autorun" or "Startup" => "\uE7E8", "Event" => "\uE7BA", _ => "\uE8A5" }, FontFamily = (FontFamily)FindResource("Glyphs"), FontSize = 24, Width = 32 };
        AutomationProperties.SetName(p, (category == "Event" ? "Windows event" : Look.CategoryName(category)) + " icon");   // a glyph would be read as a stray character
        return p;
    }

    private Border ReviewRow(OpenItem i)
    {
        var row = new DockPanel();
        var subject = Look.IsEvent(i.Category) ? Look.EventTitle(i.Reasons) : Look.Name(i.Target);

        var buttons = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(16, 0, 0, 0) };
        if (Look.IsLocalFile(i.Target))
        {
            var folder = new Button { Content = "Open folder", Margin = new Thickness(0, 0, 8, 0) };
            folder.Click += (_, _) => Process.Start("explorer.exe", $"/select,\"{i.Target}\"");
            AutomationProperties.SetName(folder, "Open folder of " + subject);
            buttons.Children.Add(folder);
        }
        var more = new Button { Content = "Details", Margin = new Thickness(0, 0, 8, 0) };
        AutomationProperties.SetName(more, "Details of " + subject);
        AutomationProperties.SetHelpText(more, "Opens a window with everything GhostFence recorded about it.");
        more.Click += (_, _) => new DetailsWindow(i) { Owner = this }.Show();
        buttons.Children.Add(more);
        if (!Look.IsEvent(i.Category))   // an event is something that happened, not a file or setting to trust
        {
            var trust = new Button { Content = "Trust" };
            trust.Click += async (_, _) => await Quick(i.Key, "trust", i.Target, "Trusted");
            AutomationProperties.SetName(trust, "Trust " + subject);
            AutomationProperties.SetHelpText(trust, "Trusts this exact item. GhostFence tells you again if it changes. You can undo it.");
            buttons.Children.Add(trust);
        }
        DockPanel.SetDock(buttons, Dock.Right);
        row.Children.Add(buttons);

        var icon = Pictogram(i.Target, i.Category);
        icon.Margin = new Thickness(0, 0, 14, 0);
        icon.VerticalAlignment = VerticalAlignment.Center;
        DockPanel.SetDock(icon, Dock.Left);
        row.Children.Add(icon);

        var text = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        var isEvent = Look.IsEvent(i.Category);
        var name = new TextBlock { Text = isEvent ? Look.EventTitle(i.Reasons) : Look.Name(i.Target), FontSize = 15, FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.NoWrap, TextTrimming = TextTrimming.CharacterEllipsis };
        text.Children.Add(name);
        if (isEvent) text.Children.Add(new TextBlock { Text = Look.Brief(Look.EventMeaning(i.Reasons), 150), TextWrapping = TextWrapping.Wrap, Foreground = (Brush)FindResource("Text2") });
        else
        {
            var path = Quiet(Look.Middle(Display.Compact(i.Target, 400), 70));
            (path.FontFamily, path.FontSize, path.ToolTip) = ((FontFamily)FindResource("Mono"), 12, Display.Detail(i.Target, 400));
            text.Children.Add(path);
        }
        var kind = Quiet($"{(isEvent ? "Windows event" : Look.Kind(i.Class))} · first seen {Age(i.Since)}");
        kind.SetResourceReference(TextBlock.ForegroundProperty, "Accent");
        text.Children.Add(kind);
        row.Children.Add(text);

        var card = new CardBorder { Style = (Style)FindResource("Card"), Child = row, Padding = new Thickness(16, 12, 16, 10) };
        AutomationProperties.SetName(card, $"Review item: {subject}. {(isEvent ? "Windows event" : Look.Kind(i.Class))}, first seen {Age(i.Since)}.");
        return card;
    }

    private readonly DispatcherTimer _undoTimer = new() { Interval = TimeSpan.FromSeconds(15) };
    private (string Op, IReadOnlyList<string> Targets)? _undo;

    /// <summary>One click on an alert. Acknowledge trusts the exact items (an event has nothing to trust, so it is hidden until it gets worse); Defer hides it until it gets worse.
    /// The service still previews, binds the confirm to the state it showed and refuses a window that is not elevated; anything unexpected opens the full decision window, which says why.</summary>
    private async Task Quick(string target, string op, string subject, string trusted = "Acknowledged")
    {
        try
        {
            DecisionPreview p;
            try { p = await _ctl.PreviewAsync(op, [target], _stop.Token); }
            catch (ContractException e) when (e.Reason == "nothing_to_do" && op == "trust") { op = "ack"; p = await _ctl.PreviewAsync(op, [target], _stop.Token); }
            var done = await _ctl.ConfirmAsync(p.Nonce, p.StateHash, _stop.Token);
            _undo = (done.Undo.Op, done.Undo.Targets);
            Note((op == "trust" ? trusted + ": " : "Deferred: ") + Display.Compact(subject, 80) + (op == "trust" ? ". GhostFence will tell you again if it changes." : ". It comes back if it gets worse."), "Undo", UndoLast);
            await Guarded(Refresh);
        }
        catch (OperationCanceledException) { }
        catch (Exception e) when (e is IOException or TimeoutException or ContractException or UnauthorizedAccessException or UntrustedServerException)
        {
            // Nothing was confirmed. No window opens: the reason shows in the note, with the one thing that fixes it.
            var reason = (e as ContractException)?.Reason;
            if (e is UnauthorizedAccessException && !Monitor.Elevated) reason = "not_elevated";
            if (reason == "not_elevated") Note("Nothing was changed. GhostFence only accepts decisions from a window running as administrator.", "Restart as administrator", () => { Elevate(); return Task.CompletedTask; });
            else Note(reason switch
            {
                "drift" => "Nothing was changed. This alert changed while you were looking; look at it again.",
                "expired" or "unknown_nonce" => "Nothing was changed. That took too long; try again.",
                _ when e is TimeoutException => "GhostFence did not answer in time. The result is not known; check the list before trying again.",
                _ when e is ContractException { Code: "refused" or "not_found" } => "Nothing was changed. " + e.Message,
                _ => "Nothing was changed. GhostFence could not do that right now. Check that it is running.",
            }, null, null);
        }
    }

    private Func<Task>? _noteAction;

    /// <summary>The one-line note above the alerts: what just happened, and at most one button (Undo, or the way to fix a refusal). It goes away by itself.</summary>
    private void Note(string text, string? button, Func<Task>? action)
    {
        UndoText.Text = text;
        UndoButton.Content = button ?? "";
        UndoButton.Visibility = button is null ? Visibility.Collapsed : Visibility.Visible;
        _noteAction = action;
        Undone.Visibility = Visibility.Visible;
        _undoTimer.Stop();
        _undoTimer.Start();
    }

    private async Task UndoLast()
    {
        if (_undo is not var (op, targets)) return;
        _undo = null;
        Undone.Visibility = Visibility.Collapsed;
        _undoTimer.Stop();
        try
        {
            var p = await _ctl.PreviewAsync(op, targets, _stop.Token);
            await _ctl.ConfirmAsync(p.Nonce, p.StateHash, _stop.Token);
            await Guarded(Refresh);
        }
        catch (OperationCanceledException) { }
        catch (Exception e) when (e is IOException or TimeoutException or ContractException or UnauthorizedAccessException or UntrustedServerException)
        {
            Note("That could not be undone. Open Activity to put it back.", null, null);
        }
    }

    // ---- record ----------------------------------------------------------------------------------------------------------------

    private async Task History()
    {
        var page = await _client.RecordAsync(null, _stop.Token);
        foreach (var r in page.Items) _rows[r.Seq] = r;
        if (_rows.Count == page.Items.Count) _olderExists = page.Truncated;   // first load; later refreshes only add newer rows
        ShowActivity();
    }

    // ---- seen: recorded, not alerted ----------------------------------------------------------------------------------------------

    private bool _seenUsualOpen, _seenLogsOpen;
    private SeenPage? _seenPage;

    private async Task Seen()
    {
        _seenPage = await _client.SeenAsync(_stop.Token);
        ShowSeen();
    }

    /// <summary>New things first, one row each with how often and when; the usual background (happens often, or for days) is folded under one line.</summary>
    private void ShowSeen()
    {
        var sig = $"{_seenUsualOpen}{_seenLogsOpen}{DateTime.Today.Ticks}|" + string.Join('\n', (_seenPage?.Items ?? []).Select(x => $"{x.Title}|{x.Label}|{x.What}|{x.Count}|{x.LastTs}|{x.Usual}"));
        if (sig == _seenSig) return;   // unchanged: keep the rows and their scroll bars as they are
        _seenSig = sig;
        SeenList.Children.Clear();
        var all = _seenPage?.Items ?? [];
        if (all.Count == 0 && !(_seenPage?.Items.Count > 0)) { SeenList.Children.Add(Quiet("Nothing recorded yet. Failed sign-ins, sign-ins from your own network and other small things will appear here.")); return; }
        var logs = all.Where(x => x.Label.Contains(" log, event ")).ToList();   // the broad Windows-log record: kept, but folded away so it never buries what matters
        all = [.. all.Except(logs)];
        var fresh = all.Where(x => !x.Usual).ToList();
        var usual = all.Where(x => x.Usual).ToList();

        SeenList.Children.Add(Heading(fresh.Count == 0 ? "Nothing new" : "Newly noticed", fresh.Count == 0 ? "Everything recorded is routine activity, below." : "Not many times so far. Press Details to see what each one is."));
        if (fresh.Count > 0) SeenList.Children.Add(new ScrollViewer { Content = SeenCard(fresh), MaxHeight = 520, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });   // roomy, with its own scroll bar once it fills

        var toggle = new Button { Content = _seenUsualOpen ? "Hide routine activity" : $"Show routine activity ({usual.Sum(x => x.Count):N0} events in {usual.Count} kinds)", HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 18, 0, 8) };
        toggle.Tag = "usual";
        toggle.Click += (_, _) => { _seenUsualOpen = !_seenUsualOpen; ShowSeen(); SeenList.Children.OfType<Button>().FirstOrDefault(x => (string?)x.Tag == "usual")?.Focus(); };   // the list was rebuilt: the keyboard stays on the toggle
        if (usual.Count > 0)
        {
            SeenList.Children.Add(Heading("Routine activity", "Happens often or has been going on for days, such as your own tools starting programs."));
            SeenList.Children.Add(toggle);
            if (_seenUsualOpen) SeenList.Children.Add(SeenCard(usual));
        }
        if (logs.Count > 0)
        {
            var more = new Button { Content = _seenLogsOpen ? "Hide Windows log records" : $"Show Windows log records ({logs.Sum(x => x.Count):N0} events in {logs.Count} kinds)", HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 18, 0, 8) };
            more.Tag = "logs";
            more.Click += (_, _) => { _seenLogsOpen = !_seenLogsOpen; ShowSeen(); SeenList.Children.OfType<Button>().FirstOrDefault(x => (string?)x.Tag == "logs")?.Focus(); };
            SeenList.Children.Add(Heading("Windows log records", "Plain records from the other Windows logs GhostFence reads. Kept for reference; none of them is an alert."));
            SeenList.Children.Add(more);
            if (_seenLogsOpen) SeenList.Children.Add(SeenCard(logs));
        }
    }

    private StackPanel Heading(string title, string sub)
    {
        var h = new StackPanel { Margin = new Thickness(0, 10, 0, 6) };
        h.Children.Add(new TextBlock { Text = title, FontFamily = (FontFamily)FindResource("Display"), FontSize = 18, FontWeight = FontWeights.SemiBold });
        h.Children.Add(Quiet(sub));
        return h;
    }

    private static readonly GridLength[] SeenColumns = [new(1, GridUnitType.Star), new(130), new(96)];

    private Border SeenCard(List<SeenGroup> groups)
    {
        var rows = new StackPanel();
        foreach (var x in groups)
        {
            var text = new StackPanel();
            text.Children.Add(Cell(x.Title, bold: true));
            var what = Cell(x.What, quiet: true);
            what.TextTrimming = TextTrimming.CharacterEllipsis;
            what.ToolTip = Display.Detail(x.Detail ?? x.What, 600);   // the full command or address is one hover away, not on screen
            text.Children.Add(what);
            var when = Local(x.LastTs)?.ToString(Local(x.LastTs)?.Date == DateTime.Today ? "t" : "MMM d, t") ?? "";
            var count = new StackPanel();
            count.Children.Add(Cell(x.Count == 1 ? "once" : $"{x.Count:N0} times", right: true));
            count.Children.Add(Cell(x.Count == 1 ? when : $"last {when}", quiet: true, right: true));
            var details = new Button { Content = "Details", HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(12, 0, 0, 0) };
            AutomationProperties.SetName(details, "Details of minor event: " + x.Title);
            AutomationProperties.SetHelpText(details, $"Opens what GhostFence recorded; it happened {(x.Count == 1 ? "once" : $"{x.Count:N0} times")}.");
            var group = x;
            details.Click += (_, _) => new MinorEventWindow(group) { Owner = this }.ShowDialog();
            rows.Children.Add(TableRow(SeenColumns, text, count, details));
        }
        return new Border { Style = (Style)FindResource("Card"), Child = rows, Padding = new Thickness(18, 6, 18, 6) };
    }
    private async Task LoadOlder()
    {
        OlderButton.IsEnabled = false;
        try
        {
            var page = await _client.RecordAsync(_rows.Keys.First(), _stop.Token);
            foreach (var r in page.Items) _rows[r.Seq] = r;
            _olderExists = page.Truncated;
        }
        finally { OlderButton.IsEnabled = true; }
        ShowActivity();
    }

    /// <summary>The Activity page: every loaded record that passes the chosen filter, newest first, one card per day. "Show older" fetches the next page back.</summary>
    private void ShowActivity()
    {
        var flagged = _open.Items.Select(i => i.Key).ToHashSet();
        var rows = _rows.Values.Reverse().Where(r => _filter switch { 2 => true, 1 => Look.IsDecision(r.Payload), _ => !Look.IsQuietFinding(r.Payload, flagged) && !Look.IsHousekeeping(r.Payload) }).ToList();
        var sig = $"{_filter}|{_olderExists}|{DateTime.Today.Ticks}|{string.Join(',', flagged.Order())}|{string.Join(',', rows.Select(r => r.Seq))}";
        if (sig == _activitySig) return;   // same rows, same filter: leave the page alone
        _activitySig = sig;
        HistoryList.Children.Clear();
        if (rows.Count == 0)
            HistoryList.Children.Add(Quiet(_filter == 1 ? "You have not decided anything yet." : _olderExists ? "Nothing here in the newest records. Show older activity below." : "Nothing recorded yet."));
        foreach (var day in rows.GroupBy(x => Local(x.Ts)?.Date))
        {
            HistoryList.Children.Add(new TextBlock { Text = day.Key == DateTime.Today ? "Today" : day.Key?.ToString("D") ?? "Undated", FontFamily = (FontFamily)FindResource("Display"), FontSize = 18, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 10, 0, 8) });
            var entries = new StackPanel();
            foreach (var row in day) entries.Children.Add(Entry(row));
            HistoryList.Children.Add(new Border { Style = (Style)FindResource("Card"), Child = entries, Padding = new Thickness(18, 6, 18, 6) });
        }
        OlderButton.Visibility = _olderExists ? Visibility.Visible : Visibility.Collapsed;
    }

    private Grid Entry(LedgerRow row)
    {
        var what = Cell(Look.Sentence(row.Payload));
        what.TextWrapping = TextWrapping.Wrap;
        what.ToolTip = Display.Detail(row.Payload, 400);
        var source = Cell(Look.Source(row.Payload), colour: Look.Source(row.Payload) == "Alert" ? "Alert" : null);
        return TableRow(ActivityColumns, Cell(Local(row.Ts)?.ToString("t") ?? "", quiet: true), source, what);
    }

    // ---- small pieces -------------------------------------------------------------------------------------------------------------

    private Border Severity(string severity)
    {
        var word = new TextBlock { Text = severity.ToUpperInvariant(), FontSize = 11, FontWeight = FontWeights.SemiBold };
        var chip = new Border { Child = word, CornerRadius = new CornerRadius(5), Padding = new Thickness(8, 2, 8, 2), Margin = new Thickness(0, 0, 10, 0), VerticalAlignment = VerticalAlignment.Center };
        switch (severity.ToLowerInvariant())
        {
            case "critical":
                chip.SetResourceReference(Border.BackgroundProperty, "Alert");
                word.SetResourceReference(TextBlock.ForegroundProperty, "Rail");   // "Bg" is a picture in the dark theme
                break;
            case "high":
                chip.BorderThickness = new Thickness(1.5);
                chip.SetResourceReference(Border.BorderBrushProperty, "Alert");
                word.SetResourceReference(TextBlock.ForegroundProperty, "Alert");
                break;
            default:
                word.SetResourceReference(TextBlock.ForegroundProperty, "Text2");
                break;
        }
        return chip;
    }

    private static TextBlock Line(string text) => new() { Text = text, Margin = new Thickness(0, 0, 0, 4) };

    private TextBlock Quiet(string text) => new() { Text = text, Style = (Style)FindResource("Quiet"), Margin = new Thickness(0, 0, 0, 2) };

    private static DateTime? Local(string? iso) =>
        DateTime.TryParse(iso, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var t) ? t.ToLocalTime() : null;

    private static string Clock(string? iso) => Local(iso) is { } t ? (t.Date == DateTime.Today ? t.ToString("t") : t.ToString("g")) : "an unknown time";

    private static string Age(string iso) => Local(iso) is { } t ? Ago(t) : "";

    private static string Ago(DateTime t)
    {
        var span = DateTime.Now - t;
        return span.TotalSeconds < 60 ? "just now" : span.TotalMinutes < 60 ? $"{(int)span.TotalMinutes} min ago" : span.TotalHours < 24 ? $"{(int)span.TotalHours} h ago" : t.ToString("d");
    }
}
