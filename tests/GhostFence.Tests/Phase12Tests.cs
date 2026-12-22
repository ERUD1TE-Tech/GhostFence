using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using GhostFence.Client;
using GhostFence.Engine;
using GhostFence.Replay;

namespace GhostFence.Tests;

/// <summary>F2: display safety. Every attacker-controlled string passes through <see cref="Display"/>; these are its properties.</summary>
public sealed class DisplaySafetyTests
{
    private static readonly string[] Items =
    [
        @"C:\Users\bob\Downloads\invoice.pdf" + "\u202E" + "exe",                    // right-to-left override inside an extension
        @"C:\Users\bob\AppData\" + new string('a', 400) + ".exe",                    // 400-character path
        "line one\nline two\r\n\tindent.exe",                                        // newlines and tabs
        "name\0.exe",                                                                // NUL
        "lone\uD800high.exe", "lone\uDC00low.exe", "\uD800",                         // lone surrogates
        "zero\u200Bwidth\uFEFF.dll",                                                 // zero-width space and BOM
        "emoji\U0001F600file.txt",                                                   // a valid surrogate pair
        "\u2066isolate\u2069.exe", "\u202Aembed\u202C.exe",                          // bidi isolates and embeddings
        "nb\u00A0sp\u2003ace.exe", "ls\u2028ps\u2029.exe",                           // unusual spaces, line and paragraph separators
        "tag\U000E0041chars.exe", "private\uE000use.exe",                            // tag characters, private use
        ".ext", "noextension", "a.verylongextension", "dots...", "back\\slash\\",     // odd shapes
        new string('\u202E', 5000),                                                  // only overrides
        @"C:\Program Files\Vendor\Tool\tool.exe",                                    // ordinary input must survive
    ];

    public static TheoryData<int> Corpus => [.. Enumerable.Range(0, Items.Length)];

    private static bool IsSafe(string s)
    {
        for (var i = 0; i < s.Length; i++)
        {
            var cp = (int)s[i];
            if (char.IsHighSurrogate(s[i]) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1])) { cp = char.ConvertToUtf32(s[i], s[i + 1]); i++; }
            else if (char.IsSurrogate(s[i])) return false;
            var c = CharUnicodeInfo.GetUnicodeCategory(cp);
            if (c is UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.PrivateUse or UnicodeCategory.OtherNotAssigned
                or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator) return false;
            if (c == UnicodeCategory.SpaceSeparator && cp != ' ') return false;
        }
        return true;
    }

    [Theory, MemberData(nameof(Corpus))]
    public void Compact_output_is_safe_capped_and_keeps_the_extension(int index)
    {
        var input = Items[index];
        var full = Display.Compact(input, 100_000);
        var ext = Regex.Match(full, @"\.[A-Za-z0-9]{1,6}$");
        foreach (var max in new[] { 12, 20, 40, 80 })
        {
            var s = Display.Compact(input, max);
            Assert.True(IsSafe(s), $"unsafe output for cap {max}");
            Assert.True(s.Length <= Math.Max(max, Display.MinCap), $"length {s.Length} over cap {max}");
            if (ext.Success) Assert.EndsWith(ext.Value, s);
        }
    }

    [Theory, MemberData(nameof(Corpus))]
    public void Detail_output_is_safe_and_shows_what_was_removed(int index)
    {
        var input = Items[index];
        var s = Display.Detail(input);
        Assert.True(IsSafe(s));
        if (input.Contains('\u202E') && input.Length < 1000) Assert.Contains("<U+202E>", s);
        if (input.Contains('\0')) Assert.Contains("<U+0000>", s);
    }

    [Fact]
    public void The_override_attack_is_visible_in_detail_and_gone_in_compact()
    {
        const string name = "invoice.pdf\u202Eexe";
        Assert.Equal("invoice.pdfexe", Display.Compact(name));
        Assert.Equal("invoice.pdf<U+202E>exe", Display.Detail(name));
    }

    [Fact]
    public void Null_empty_and_ordinary_text_are_handled()
    {
        Assert.Equal("", Display.Compact(null));
        Assert.Equal("", Display.Detail(""));
        Assert.Equal(@"C:\Program Files\Vendor\tool.exe", Display.Compact(@"C:\Program Files\Vendor\tool.exe"));
        Assert.Equal("a b", Display.Compact("  a \n\t b  "));
    }

    [Fact]
    public void Random_text_never_throws_and_always_comes_out_safe()
    {
        var rng = new Random(12345);
        for (var n = 0; n < 3000; n++)
        {
            var sb = new StringBuilder();
            for (var i = rng.Next(0, 300); i > 0; i--)
                sb.Append(rng.Next(4) == 0 ? (char)rng.Next(0, 0x10000) : "abc.\\:/ \u202E\u200B\n"[rng.Next(11)]);
            var s = sb.ToString();
            var cap = rng.Next(0, 120);
            var c = Display.Compact(s, cap);
            Assert.True(IsSafe(c) && c.Length <= Math.Max(cap, Display.MinCap), "compact");
            Assert.True(IsSafe(Display.Detail(s, cap)), "detail");
        }
    }

    [Fact]
    public void Redaction_hides_the_user_name_secrets_and_long_tokens_but_not_ordinary_paths()
    {
        var r = Display.Redact(@"C:\Users\Bob\x.exe --password hunter2 --token=abc123 -key  k9 --keyboard us", "bob");
        Assert.Contains(@"C:\Users\%USERNAME%\x.exe", r);
        Assert.Contains("--password [redacted]", r);
        Assert.Contains("--token=[redacted]", r);
        Assert.DoesNotContain("hunter2", r);
        Assert.DoesNotContain("abc123", r);
        Assert.DoesNotContain("k9", r);
        Assert.Contains("--keyboard us", r);                                          // a longer word is not a secret switch
        var q = Display.Redact("""tool.exe --password "my secret phrase" /token:'two words' -pwd=plain next""", null);
        Assert.DoesNotContain("secret", q);                                           // a quoted value with spaces is redacted whole
        Assert.DoesNotContain("phrase", q);
        Assert.DoesNotContain("words", q);
        Assert.DoesNotContain("plain", q);
        Assert.EndsWith(" next", q);
        Assert.Contains("[redacted]", Display.Redact("run " + new string('A', 40), null));
        Assert.Equal(@"C:\Program Files\Vendor\tool.exe", Display.Redact(@"C:\Program Files\Vendor\tool.exe", "bob"));
        Assert.Equal("", Display.Redact(null, "bob"));
    }
}

/// <summary>F2: the client against the Replay server (every state of the failure matrix) and against the real pipe server.</summary>
public sealed class ClientTests
{
    private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);
    private static string PipeName() => "gf-test-" + Guid.NewGuid().ToString("N");

    private sealed class ReplayRun : IAsyncDisposable
    {
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _run;
        public GhostFenceClient Client { get; }
        public ReplayServer Server { get; }

        public ReplayRun(string scenario)
        {
            var pipe = PipeName();
            Server = new ReplayServer(pipe, Scenario.Load(Path.Combine(AppContext.BaseDirectory, "scenarios", scenario + ".json")));
            _run = Server.RunAsync(_cts.Token);
            Client = new GhostFenceClient(pipe);
        }

        public async ValueTask DisposeAsync() { _cts.Cancel(); try { await _run.WaitAsync(TimeSpan.FromSeconds(5)); } catch (Exception e) when (e is TimeoutException or OperationCanceledException) { } _cts.Dispose(); }
    }

    private static CancellationToken Ct(int seconds = 15) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task All_clear_reads_as_known_with_one_row_per_sensor()
    {
        await using var r = new ReplayRun("all-clear");
        var s = await r.Client.StatusAsync(null, Ct());
        Assert.Equal(ReadingState.Known, s.State);
        Assert.Equal("running", s.Value!.Monitor.State);
        Assert.Equal(4, s.Value.Coverage.Count);
        Assert.Equal(0, s.Value.ReviewItems);
        Assert.Equal(8, s.Value.Schema);
    }

    [Fact]
    public async Task A_new_revision_wakes_a_waiter_and_the_card_appears()
    {
        await using var r = new ReplayRun("one-alert");
        var wait = r.Client.WaitAsync(10, 10_000, Ct());
        await Task.Delay(150);
        Assert.False(wait.IsCompleted);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        r.Server.Jump(1);
        var w = await wait;
        Assert.True(w.Changed);
        Assert.Equal(11, w.Revision);
        Assert.InRange(sw.ElapsedMilliseconds, 0, 2000);
        var cards = await r.Client.AlertsAsync(false, Ct());
        var card = Assert.Single(cards.Items);
        Assert.Equal("High", card.Severity);
        Assert.Equal("partial", card.Evidence);
        Assert.Equal(1, card.AlertSeq);
    }

    [Fact]
    public async Task A_wait_with_nothing_new_returns_unchanged_after_the_timeout()
    {
        await using var r = new ReplayRun("all-clear");
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var w = await r.Client.WaitAsync(10, 300, Ct());
        Assert.False(w.Changed);
        Assert.InRange(sw.ElapsedMilliseconds, 250, 3000);
    }

    [Fact]
    public async Task A_stale_monitor_is_never_reported_as_known()
    {
        await using var r = new ReplayRun("stale");
        var s = await r.Client.StatusAsync(null, Ct());
        Assert.Equal((ReadingState.Stale, Why.Stale), (s.State, s.Reason));
        Assert.NotNull(s.Value);
    }

    [Fact]
    public async Task A_protocol_mismatch_is_unavailable_with_the_version_reason()
    {
        await using var r = new ReplayRun("version-mismatch");
        var s = await r.Client.StatusAsync(null, Ct());
        Assert.Equal((ReadingState.Unavailable, Why.Version), (s.State, s.Reason));
    }

    [Fact]
    public async Task Partial_coverage_keeps_the_numbers_the_backend_gave()
    {
        await using var r = new ReplayRun("partial-coverage");
        var s = (await r.Client.StatusAsync(null, Ct())).Value!;
        var p = s.Coverage.Single(c => c.Sensor == "sensor:process");
        Assert.Equal(("partial", 117L, 174L), (p.State, p.Items, p.Hidden));
        Assert.Equal("error", s.Coverage.Single(c => c.Sensor == "sensor:task").State);
    }

    [Fact]
    public async Task Hostile_strings_arrive_intact_and_the_display_layer_makes_them_safe()
    {
        await using var r = new ReplayRun("hostile-strings");
        var card = Assert.Single((await r.Client.AlertsAsync(false, Ct())).Items);
        Assert.Contains("\u202E", card.Title);                                       // the client does not edit what the monitor said
        var line = Display.Compact(card.Title, 60);
        Assert.True(line.Length <= 60 && !line.Contains('\u202E') && !line.Contains('\0'));
        Assert.Contains("<U+202E>", Display.Detail(card.Title));
        Assert.DoesNotContain('\n', Display.Compact(card.Why));
    }

    [Fact]
    public async Task Many_alerts_list_completely()
    {
        await using var r = new ReplayRun("many-alerts");
        Assert.Equal(60, (await r.Client.AlertsAsync(false, Ct())).Items.Count);
    }

    [Fact]
    public async Task A_slow_reply_still_arrives_but_an_impatient_caller_gets_a_timeout_reading()
    {
        await using var r = new ReplayRun("slow-reply");
        var sw = System.Diagnostics.Stopwatch.StartNew();
        Assert.Equal(ReadingState.Known, (await r.Client.StatusAsync(null, Ct())).State);
        Assert.True(sw.ElapsedMilliseconds >= 250);
        var e = await Assert.ThrowsAsync<TimeoutException>(() => r.Client.CallAsync<StatusInfo>("status", null, Ct(), replyTimeoutMs: 100));
        Assert.Equal(Why.Timeout, GhostFenceClient.Failed<StatusInfo>(e).Reason);
    }

    [Fact]
    public async Task A_connection_dropped_mid_request_is_unavailable_and_keeps_the_last_known_data()
    {
        await using var good = new ReplayRun("all-clear");
        var known = await good.Client.StatusAsync(null, Ct());
        await using var bad = new ReplayRun("disconnect");
        var s = await bad.Client.StatusAsync(known, Ct());
        Assert.Equal((ReadingState.Unavailable, Why.Lost), (s.State, s.Reason));
        Assert.Same(known.Value, s.Value);                                           // shown as last known, stamped, not as fresh
    }

    [Fact]
    public async Task A_missing_monitor_is_down_not_empty()
    {
        var s = await new GhostFenceClient(PipeName()).StatusAsync(null, Ct());
        Assert.Equal((ReadingState.Unavailable, Why.Down), (s.State, s.Reason));
        Assert.Null(s.Value);
    }

    [Fact]
    public async Task Access_denied_is_its_own_state()
    {
        var c = new GhostFenceClient(_ => throw new UnauthorizedAccessException());
        var s = await c.StatusAsync(null, Ct());
        Assert.Equal((ReadingState.Denied, Why.Denied), (s.State, s.Reason));
    }

    [Fact]
    public async Task The_watch_loop_yields_the_first_status_then_the_next_revision()
    {
        await using var r = new ReplayRun("one-alert");
        var seen = new List<long>();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await foreach (var reading in r.Client.WatchAsync(cts.Token))
        {
            Assert.Equal(ReadingState.Known, reading.State);
            seen.Add(reading.Value!.Revision);
            if (seen.Count == 1) r.Server.Jump(1);
            else break;
        }
        Assert.Equal([10L, 11L], seen);
    }

    [Fact]
    public async Task The_watch_loop_backs_off_while_the_monitor_is_down_and_never_spins()
    {
        var delays = new List<TimeSpan>();
        var c = new GhostFenceClient(_ => throw new FileNotFoundException());
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var states = new List<(ReadingState, string?)>();
        await foreach (var reading in c.WatchAsync(cts.Token, d => { delays.Add(d); return Task.CompletedTask; }))
        {
            states.Add((reading.State, reading.Reason));
            if (states.Count == 4) break;
        }
        Assert.All(states, s => Assert.Equal((ReadingState.Unavailable, Why.Down), s));
        Assert.Equal(3, delays.Count);
        for (var i = 0; i < delays.Count; i++) Assert.InRange(delays[i].TotalSeconds, Math.Pow(2, i), Math.Pow(2, i) * 1.25);
    }

    [Fact]
    public void Backoff_grows_to_a_cap_with_bounded_jitter()
    {
        var rng = new Random(1);
        var prev = 0.0;
        for (var f = 1; f <= 12; f++)
        {
            var s = GhostFenceClient.Backoff(f, rng).TotalSeconds;
            Assert.InRange(s, 1, 37.5);
            if (f <= 5) Assert.True(s > prev * 0.99);
            prev = s;
        }
    }

    // ---- the real server: the Client's models must read exactly what the monitor writes ----

    private static void SeedFinding(Store s) =>
        Findings.Reconcile(s, [new Finding("run:hkcu\\x\\y", Category.Autorun, FindingClass.NewUnsigned, true,
            ["new_entity", "persistence", "unsigned", "user_writable_path"],
            new Observation("test", Category.Autorun, "seen", "run:hkcu\\x\\y", T0) { ExecutablePath = @"C:\Users\bob\x.exe", Hash = "H", SignatureStatus = "Unsigned" })], [], T0);

    [Fact]
    public async Task The_client_reads_the_real_server_end_to_end()
    {
        var path = Path.Combine(Path.GetTempPath(), $"gf-client-{Guid.NewGuid():N}.db");
        using var t = new TempStore(path);
        SeedFinding(t.Store);
        Incidents.Refresh(t.Store, T0.AddMinutes(1));
        Ledger.Append(t.Store, "entry", T0.AddMinutes(2));
        var pipe = PipeName();
        using var cts = new CancellationTokenSource();
        var server = new IpcServer(path, pipe, restricted: false).RunAsync(cts.Token);
        var c = new GhostFenceClient(pipe);

        var status = await c.StatusAsync(null, Ct());
        Assert.Equal((ReadingState.Stale, Why.NoReport), (status.State, status.Reason));    // no monitor row yet: never "known"
        Assert.Equal(10, status.Value!.Schema);
        Assert.Equal(1, status.Value.AlertSeq);
        Assert.Equal(1, status.Value.OpenIncidents);
        Assert.Equal(Correlator.SensorNames.Count(), status.Value.Coverage.Count);
        Assert.All(status.Value.Coverage, x => Assert.Equal("unknown", x.State));    // nothing reported yet: unknown, never "ok"
        Assert.Equal("unknown", status.Value.Monitor.State);

        var card = Assert.Single((await c.AlertsAsync(false, Ct())).Items);
        Assert.Contains(card.Evidence, new[] { "strong", "partial", "thin" });
        Assert.False(string.IsNullOrWhiteSpace(card.Why));
        Assert.Equal(1, card.AlertSeq);
        Assert.Single((await c.PendingAlertsAsync(0, Ct())).Items);
        Assert.Empty((await c.PendingAlertsAsync(1, Ct())).Items);
        Assert.NotEmpty((await c.RecordAsync(null, Ct())).Items);

        Assert.True((await c.WaitAsync(0, 5_000, Ct())).Changed);
        Assert.False((await c.WaitAsync(status.Value.Revision, 300, Ct())).Changed);
        var bad = await Assert.ThrowsAsync<ContractException>(() => c.CallAsync<Page<AlertCard>>("nope", null, Ct()));
        Assert.Equal("unknown_method", bad.Code);

        cts.Cancel();
        await server.WaitAsync(TimeSpan.FromSeconds(5));
    }
}
