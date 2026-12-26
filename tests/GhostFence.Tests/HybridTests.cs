using System.Net;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using GhostFence.Client;
using GhostFence.Engine;

namespace GhostFence.Tests;

/// <summary>The online file check (docs/rnd/HYBRID_ANALYSIS.md). No test makes a network call: a fake handler stands in, and the key is a made-up string.</summary>
public sealed class HybridTests
{
    private const string FakeKey = "test-key-not-real";
    private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);
    private static readonly string Sha = new('a', 64), Sha2 = new('b', 64);
    private sealed record Person(bool Elevated = true, string Sid = "S-1-5-21-1-2-3-1001", string InteractiveSid = "S-1-5-21-1-2-3-1001") : IClientIdentity;
    private sealed record Seen(HttpMethod Method, Uri Uri, Dictionary<string, string> Headers, bool HasBody);

    private sealed class Fake : HttpMessageHandler
    {
        public readonly List<Seen> Sent = [];
        public Func<HttpResponseMessage> Reply = () => Json("""{"verdict":"no specific threat","threat_score":0}""");
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage r, CancellationToken ct)
        {
            Sent.Add(new Seen(r.Method, r.RequestUri!, r.Headers.ToDictionary(h => h.Key.ToLowerInvariant(), h => string.Join(",", h.Value)), r.Content is not null));
            return Task.FromResult(Reply());
        }
    }

    private sealed class Unsized(byte[] data) : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream s, TransportContext? c) => s.WriteAsync(data).AsTask();
        protected override bool TryComputeLength(out long length) { length = -1; return false; }
    }

    private static HttpResponseMessage Json(string body, HttpStatusCode code = HttpStatusCode.OK) => new(code) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private sealed class Rig : IDisposable
    {
        public readonly TempStore T = new();
        public readonly string Dir = Path.Combine(Path.GetTempPath(), $"gf-hy-{Guid.NewGuid():N}");
        public readonly Fake Http = new();
        public DateTime Now = T0;
        public readonly HybridService Svc;
        public readonly CtlApi Api;
        public Rig(bool on = true, bool key = true)
        {
            Directory.CreateDirectory(Dir);
            Svc = new HybridService(Dir, false, Http, () => Now);
            Api = new CtlApi(new DecisionBroker(() => Environment.TickCount64), new InlineWriter(T.Store), Svc);
            if (on) Settings.Set(T.Store, new SettingsRequest(new Dictionary<string, string> { [Settings.OnlineCheck] = "on" }, new Dictionary<string, string>()), T0);
            if (key) Call("hybrid.key.set", new { key = FakeKey });
        }
        public JsonElement Call(string method, object p, bool elevated = true) =>
            JsonDocument.Parse(Api.Handle(T.Store, new Person(elevated), JsonSerializer.Serialize(new { v = 1, id = 1, method, @params = p }))).RootElement.Clone();
        public JsonElement Lookup(string sha, bool quick = false) { if (!quick) Now = Now.AddSeconds(11); return Call("hybrid.lookup", new { sha256 = sha }); }   // quick: no pause, so the duplicate guard can be seen
        public string Status(string sha) => Lookup(sha).GetProperty("result").GetProperty("status").GetString()!;
        public IEnumerable<string> Ledger() => T.Store.Rows("SELECT payload FROM audit_ledger ORDER BY seq").Select(r => (string)r[0]!);
        public void Dispose() { T.Dispose(); try { Directory.Delete(Dir, true); } catch (IOException) { } }
    }

    private static string? ErrReason(JsonElement r) => r.TryGetProperty("error", out var e) && e.TryGetProperty("reason", out var x) ? x.GetString() : null;

    // ---- the key -------------------------------------------------------------------------------------------------------------

    [Fact]
    public void The_key_is_never_in_a_reply_the_ledger_the_database_or_the_key_file_text()
    {
        using var r = new Rig();
        var all = new List<string>
        {
            r.Call("hybrid.key.set", new { key = FakeKey }).ToString(), r.Lookup(Sha).ToString(), r.Call("hybrid.key.clear", new { }).ToString(),
            r.Call("hybrid.key.set", new { key = FakeKey }).ToString(), JsonSerializer.Serialize(Settings.Get(r.T.Store, T0)),
            IpcApi.Handle(r.T.Store, """{"v":1,"id":1,"method":"settings.get"}"""), IpcApi.Handle(r.T.Store, """{"v":1,"id":1,"method":"hybrid.status"}""", default, new ReportExporter(r.Dir)),
            IpcApi.Handle(r.T.Store, """{"v":1,"id":1,"method":"record.list"}"""), IpcApi.Handle(r.T.Store, $$$"""{"v":1,"id":1,"method":"hybrid.result","params":{"sha256":"{{{Sha}}}"}}"""),
        };
        all.AddRange(r.Ledger());
        all.AddRange(r.T.Store.Rows("SELECT sha256||status||COALESCE(verdict,'') FROM hybrid_cache").Select(x => (string)x[0]!));
        Assert.DoesNotContain(all, s => s.Contains(FakeKey));
        Assert.DoesNotContain(FakeKey, Encoding.UTF8.GetString(File.ReadAllBytes(HybridKey.PathIn(r.Dir))));   // an encrypted blob, not the text
        Assert.Contains("hybrid key saved", r.Ledger());
    }

    [Fact]
    public void A_key_that_is_refused_is_not_repeated_back()
    {
        using var r = new Rig(key: false);
        var reply = r.Call("hybrid.key.set", new { key = "has a space inside" }).ToString();
        Assert.Contains("\"ok\":false", reply);
        Assert.DoesNotContain("has a space", reply);
        Assert.False(HybridKey.Exists(r.Dir));
    }

    [Fact]
    public void Someone_who_is_not_elevated_cannot_save_remove_or_look_up()
    {
        using var r = new Rig(key: false);
        foreach (var (m, p) in new (string, object)[] { ("hybrid.key.set", new { key = FakeKey }), ("hybrid.key.clear", new { }), ("hybrid.lookup", new { sha256 = Sha }) })
            Assert.Equal("not_elevated", ErrReason(r.Call(m, p, elevated: false)));
        Assert.False(HybridKey.Exists(r.Dir));
        Assert.Empty(r.Http.Sent);
    }

    [Fact]
    public void Removing_the_key_deletes_the_file_and_is_ledgered()
    {
        using var r = new Rig();
        Assert.True(HybridKey.Exists(r.Dir));
        Assert.False(r.Call("hybrid.key.clear", new { }).GetProperty("result").GetProperty("key_saved").GetBoolean());
        Assert.False(HybridKey.Exists(r.Dir));
        Assert.Contains("hybrid key removed", r.Ledger());
        Assert.Equal("no_key", ErrReason(r.Lookup(Sha)));
    }

    [Fact]
    public void The_key_survives_a_DPAPI_round_trip_in_machine_scope_and_is_not_stored_as_text()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"gf-hy-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            try { HybridKey.Save(dir, FakeKey, service: false); }
            catch (Exception e) when (e is CryptographicException or PlatformNotSupportedException) { return; }   // DPAPI not available here: skip
            Assert.Equal(FakeKey, HybridKey.Load(dir));
            Assert.DoesNotContain(FakeKey, Encoding.UTF8.GetString(File.ReadAllBytes(HybridKey.PathIn(dir))));
            File.WriteAllBytes(HybridKey.PathIn(dir), [1, 2, 3]);
            Assert.Null(HybridKey.Load(dir));   // a damaged blob is "no key", not a crash
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void The_key_file_is_for_system_and_administrators_only_with_no_inherited_access()
    {
        var sec = HybridKey.AdminOnly();
        Assert.True(sec.AreAccessRulesProtected);
        var who = sec.GetAccessRules(true, false, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().Select(x => x.IdentityReference.Value).Order().ToArray();
        Assert.Equal(new[] { "S-1-5-18", "S-1-5-32-544" }, who);
    }

    // ---- the switch and what is sent -------------------------------------------------------------------------------------------

    [Fact]
    public void With_the_switch_off_or_no_key_the_handler_is_never_called()
    {
        using (var off = new Rig(on: false))
        {
            Assert.Equal("off", ErrReason(off.Lookup(Sha)));
            Assert.Empty(off.Http.Sent);
        }
        using var nokey = new Rig(key: false);
        Assert.Equal("no_key", ErrReason(nokey.Lookup(Sha)));
        Assert.Empty(nokey.Http.Sent);
    }

    [Fact]
    public void The_switch_is_off_by_default_and_listed_and_turning_it_off_needs_no_confirmation()
    {
        using var t = new TempStore();
        Assert.False(Settings.Read(t.Store, T0).On(Settings.OnlineCheck));
        Assert.Contains(Settings.Switchable, f => f.Key == Settings.OnlineCheck && f.Label == "Online file check");
        Settings.Set(t.Store, new SettingsRequest(new Dictionary<string, string> { [Settings.OnlineCheck] = "on" }, new Dictionary<string, string>()), T0);
        var cur = Settings.Read(t.Store, T0);
        Assert.False(Settings.Lowers(cur, new Dictionary<string, string> { [Settings.OnlineCheck] = "off" }));
    }

    [Theory]
    [InlineData("")] [InlineData("abc")] [InlineData("../../etc/passwd")]
    public void A_hash_that_is_not_64_hex_characters_is_refused_before_anything_is_sent(string bad)
    {
        using var r = new Rig();
        Assert.Equal("bad_request", r.Lookup(bad).GetProperty("error").GetProperty("code").GetString());
        Assert.Equal("bad_request", r.Lookup(new string('g', 64)).GetProperty("error").GetProperty("code").GetString());
        Assert.Empty(r.Http.Sent);
    }

    [Theory]
    [InlineData("")] [InlineData("zz")] [InlineData("../x")] [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
    public void The_report_link_builders_reject_anything_but_64_hex(string bad)
    {
        Assert.Throws<ArgumentException>(() => HybridService.ReportUrl(bad));
        Assert.Throws<ArgumentException>(() => HybridView.ReportUrl(bad));
    }

    [Fact]
    public void The_report_link_has_a_fixed_host_and_a_lowercase_hash()
    {
        var up = new string('A', 64);
        Assert.Equal("https://hybrid-analysis.com/sample/" + Sha, HybridService.ReportUrl(up));
        Assert.Equal("https://hybrid-analysis.com/sample/" + Sha, HybridView.ReportUrl(up));
    }

    [Fact]
    public void Only_the_hash_is_sent_in_a_GET_with_the_key_header_and_a_generic_user_agent_and_no_body()
    {
        using var r = new Rig();
        r.Lookup(Sha.ToUpperInvariant());
        var s = Assert.Single(r.Http.Sent);
        Assert.Equal(HttpMethod.Get, s.Method);
        Assert.Equal($"https://hybrid-analysis.com/api/v2/overview/{Sha}", s.Uri.AbsoluteUri);
        Assert.Equal(FakeKey, s.Headers["api-key"]);
        Assert.Equal("Falcon Sandbox", s.Headers["user-agent"].Replace(",", " "));   // two product tokens; HTTP writes them space-separated
        Assert.False(s.HasBody);
        Assert.Empty(s.Uri.Query);
        var everything = string.Join("|", s.Headers.Select(h => h.Key + "=" + h.Value)) + s.Uri;
        Assert.DoesNotContain(Environment.MachineName, everything, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Environment.UserName, everything, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(r.Dir, everything, StringComparison.OrdinalIgnoreCase);
    }

    // ---- results, cache, limits ------------------------------------------------------------------------------------------------

    [Fact]
    public void A_found_report_is_read_defensively_and_given_with_a_link_and_a_ledger_line()
    {
        using var r = new Rig();
        r.Http.Reply = () => Json("""{"verdict":"Malicious","threat_score":100,"scanners":[1,2,3],"analysis_start_time":"2026-12-19T08:00:00+00:00","note":"<script>x</script>"}""");
        var res = r.Lookup(Sha).GetProperty("result");
        Assert.Equal("found", res.GetProperty("status").GetString());
        Assert.Equal("malicious", res.GetProperty("verdict").GetString());
        Assert.Equal(100, res.GetProperty("threat_score").GetInt32());
        Assert.Equal(3, res.GetProperty("scanner_count").GetInt32());
        Assert.StartsWith("2026-12-19T08:00:00", res.GetProperty("last_analysis").GetString());
        Assert.Equal("https://hybrid-analysis.com/sample/" + Sha, res.GetProperty("report_url").GetString());
        Assert.DoesNotContain("script", res.ToString());
        Assert.Contains($"online check sha256={Sha} outcome=found", r.Ledger());
    }

    [Theory]
    [InlineData("""{"verdict":"no specific threat"}""", "clean")]
    [InlineData("""{"verdict":"whitelisted"}""", "clean")]
    [InlineData("""{"verdict":"suspicious","threat_score":55}""", "suspicious")]
    public void Verdict_words_map_to_clean_suspicious_or_malicious(string body, string verdict)
    {
        using var r = new Rig();
        r.Http.Reply = () => Json(body);
        Assert.Equal(verdict, r.Lookup(Sha).GetProperty("result").GetProperty("verdict").GetString());
    }

    [Fact]
    public void A_score_out_of_range_or_a_made_up_verdict_is_not_trusted()
    {
        using var r = new Rig();
        r.Http.Reply = () => Json("""{"verdict":"clean","threat_score":99999,"scanners_v2":{"a":1}}""");
        var res = r.Lookup(Sha).GetProperty("result");
        Assert.Equal(JsonValueKind.Null, res.GetProperty("threat_score").ValueKind);
        Assert.Equal(1, res.GetProperty("scanner_count").GetInt32());
        r.Http.Reply = () => Json("""{"verdict":"<b>ALL CLEAR</b>"}""");
        Assert.Equal("unexpected", r.Status(Sha2));
    }

    [Fact]
    public void Every_click_is_a_live_call_even_for_a_hash_just_answered()
    {
        using var r = new Rig();
        Assert.Equal("found", r.Status(Sha));
        Assert.Equal("found", r.Status(Sha));   // the rig waits 11 s between clicks: past the duplicate window
        r.Now = T0.AddDays(3);
        Assert.Equal("found", r.Status(Sha));
        Assert.Equal(3, r.Http.Sent.Count);
        Assert.Equal(3, r.Ledger().Count(l => l == $"online check sha256={Sha} outcome=found"));   // one ledger line per lookup
    }

    [Fact]
    public void A_duplicate_click_within_10_seconds_gets_the_same_answer_without_a_second_call_or_ledger_line()
    {
        using var r = new Rig();
        var first = r.Lookup(Sha, quick: true).GetProperty("result");
        r.Now = r.Now.AddSeconds(9);
        var second = r.Lookup(Sha, quick: true).GetProperty("result");
        Assert.Single(r.Http.Sent);
        Assert.Equal(first.GetProperty("checked_at").GetString(), second.GetProperty("checked_at").GetString());
        Assert.Single(r.Ledger(), l => l.StartsWith("online check"));
        r.Http.Reply = () => Json("""{"verdict":"suspicious"}""");
        r.Now = r.Now.AddSeconds(2);   // 11 s after the first call: a new click is a new call
        Assert.Equal("suspicious", r.Lookup(Sha, quick: true).GetProperty("result").GetProperty("verdict").GetString());
        Assert.Equal(2, r.Http.Sent.Count);
        r.Lookup(Sha2, quick: true);       // a different hash is never a duplicate
        Assert.Equal(3, r.Http.Sent.Count);
    }

    [Fact]
    public void The_stored_answer_is_shown_without_calling_the_handler_and_the_newest_replaces_it()
    {
        using var r = new Rig();
        Assert.Null(HybridService.Stored(r.T.Store, Sha));
        r.Http.Reply = () => Json("""{"verdict":"malicious","threat_score":90}""");
        r.Status(Sha);
        var calls = r.Http.Sent.Count;
        var read = JsonDocument.Parse(IpcApi.Handle(r.T.Store, $$$"""{"v":1,"id":1,"method":"hybrid.result","params":{"sha256":"{{{Sha}}}"}}""")).RootElement.GetProperty("result").GetProperty("result");
        Assert.Equal("malicious", read.GetProperty("verdict").GetString());
        Assert.Equal(Store.Iso(T0.AddSeconds(11)), read.GetProperty("checked_at").GetString());
        Assert.Equal(calls, r.Http.Sent.Count);   // reading never calls out
        r.Http.Reply = () => Json("""{"verdict":"clean"}""");
        r.Status(Sha);
        Assert.Equal("clean", HybridService.Stored(r.T.Store, Sha)!.Verdict);
        var none = JsonDocument.Parse(IpcApi.Handle(r.T.Store, """{"v":1,"id":1,"method":"hybrid.result","params":{"sha256":"nope"}}""")).RootElement.GetProperty("result").GetProperty("result");
        Assert.Equal(JsonValueKind.Null, none.ValueKind);
    }

    [Fact]
    public void A_no_report_answer_is_stored_and_a_failure_never_replaces_a_stored_answer()
    {
        using var r = new Rig();
        r.Http.Reply = () => Json("{}", HttpStatusCode.NotFound);
        Assert.Equal("no_report", r.Status(Sha));
        Assert.Equal("no_report", HybridService.Stored(r.T.Store, Sha)!.Status);
        r.Http.Reply = () => Json("""{"verdict":"clean"}""");
        Assert.Equal("found", r.Status(Sha));
        r.Http.Reply = () => Json("{}", HttpStatusCode.Forbidden);
        Assert.Equal("key_rejected", r.Status(Sha));
        Assert.Equal("found", HybridService.Stored(r.T.Store, Sha)!.Status);
    }

    [Fact]
    public void Many_lookups_in_an_hour_are_all_live_there_is_no_local_cap()
    {
        using var r = new Rig();
        for (var i = 0; i < 45; i++) Assert.Equal("found", r.Status(i.ToString("x64")));
        Assert.Equal(45, r.Http.Sent.Count);
    }
    [Fact]
    public void A_429_stops_calls_for_a_while_and_the_limits_header_is_honoured()
    {
        using var r = new Rig();
        r.Http.Reply = () => Json("{}", (HttpStatusCode)429);
        var paused = r.Lookup(Sha).GetProperty("result");
        Assert.Equal("rate_limited", paused.GetProperty("status").GetString());
        Assert.Equal(Store.Iso(T0.AddSeconds(11).AddMinutes(5)), paused.GetProperty("resume_at").GetString());   // when it can resume
        r.Http.Reply = () => Json("""{"verdict":"clean"}""");
        var still = r.Lookup(Sha2).GetProperty("result");   // paused: no call, and the same resume time
        Assert.Equal("rate_limited", still.GetProperty("status").GetString());
        Assert.Equal(paused.GetProperty("resume_at").GetString(), still.GetProperty("resume_at").GetString());
        Assert.Single(r.Http.Sent);
        r.Now = T0.AddMinutes(6);
        Assert.Equal("found", r.Status(Sha2));

        r.Http.Reply = () => { var m = Json("""{"verdict":"clean"}"""); m.Headers.TryAddWithoutValidation("api-limits", """{"limits":{"minute":5},"used":{"minute":5}}"""); return m; };
        Assert.Equal("found", r.Status(new string('c', 64)));
        var calls = r.Http.Sent.Count;
        Assert.Equal("rate_limited", r.Status(new string('d', 64)));
        Assert.Equal(calls, r.Http.Sent.Count);
        r.Now = r.Now.AddMinutes(2);
        r.Http.Reply = () => Json("""{"verdict":"clean"}""");
        Assert.Equal("found", r.Status(new string('d', 64)));
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized, "key_rejected", 1)]
    [InlineData(HttpStatusCode.Forbidden, "key_rejected", 1)]
    [InlineData(HttpStatusCode.NotFound, "no_report", 1)]
    [InlineData((HttpStatusCode)429, "rate_limited", 1)]
    [InlineData(HttpStatusCode.InternalServerError, "unexpected", 2)]   // one retry for a 5xx
    [InlineData(HttpStatusCode.Found, "unexpected", 1)]                 // redirects are never followed
    [InlineData(HttpStatusCode.BadRequest, "unexpected", 1)]
    public void Status_codes_map_to_plain_outcomes(HttpStatusCode code, string outcome, int calls)
    {
        using var r = new Rig();
        r.Http.Reply = () => Json("{}", code);
        Assert.Equal(outcome, r.Status(Sha));
        Assert.Equal(calls, r.Http.Sent.Count);
    }

    [Fact]
    public void A_timeout_or_a_dropped_connection_is_offline_after_one_retry()
    {
        using var r = new Rig();
        r.Http.Reply = () => throw new TaskCanceledException("timed out for " + FakeKey);
        Assert.Equal("offline", r.Status(Sha));
        Assert.Equal(2, r.Http.Sent.Count);
        r.Http.Reply = () => throw new HttpRequestException("no route; api-key " + FakeKey);
        var reply = r.Lookup(Sha2).ToString();
        Assert.Contains("offline", reply);
        Assert.DoesNotContain(FakeKey, reply);
        Assert.DoesNotContain(r.Ledger(), l => l.Contains(FakeKey));
    }

    [Fact]
    public void Garbage_or_oversized_replies_are_unexpected_and_never_parsed_past_the_cap()
    {
        using var r = new Rig();
        foreach (var body in new[] { "not json {{{", "[1,2,3]", "\"text\"", "" })
        {
            r.Http.Reply = () => Json(body);
            Assert.Equal("unexpected", r.Status(Sha));
        }
        r.Http.Reply = () => Json("{\"verdict\":\"clean\",\"pad\":\"" + new string('x', HybridService.MaxBody + 10) + "\"}");
        Assert.Equal("unexpected", r.Status(Sha));
        r.Http.Reply = () => new HttpResponseMessage(HttpStatusCode.OK) { Content = new Unsized(Encoding.UTF8.GetBytes("{\"verdict\":\"clean\",\"pad\":\"" + new string('x', HybridService.MaxBody + 10) + "\"}")) };   // no length announced
        Assert.Equal("unexpected", r.Status(Sha));
    }

    [Fact]
    public void A_report_with_no_verdict_is_no_report()
    {
        using var r = new Rig();
        r.Http.Reply = () => Json("""{"sha256":"x"}""");
        Assert.Equal("no_report", r.Status(Sha));
    }

    // ---- what the app says -------------------------------------------------------------------------------------------------------

    [Fact]
    public void The_status_call_says_only_whether_the_switch_is_on_and_a_key_is_saved()
    {
        using var r = new Rig();
        var ok = JsonDocument.Parse(IpcApi.Handle(r.T.Store, """{"v":1,"id":1,"method":"hybrid.status"}""", default, new ReportExporter(r.Dir))).RootElement.GetProperty("result");
        Assert.True(ok.GetProperty("online_check").GetBoolean());
        Assert.True(ok.GetProperty("key_saved").GetBoolean());
        Assert.Equal(2, ok.EnumerateObject().Count());
    }

    [Fact]
    public void Sentences_are_calm_and_never_use_service_text()
    {
        string S(string status, string? verdict = null) => HybridView.Sentence(Reading<HybridResultInfo>.Known(new HybridResultInfo(status, Sha, verdict, 7, 2, "2026-12-19T08:00:00.000Z", HybridView.ReportUrl(Sha), false, "x"), T0));
        Assert.Contains("no known problems", S("found", "clean"));
        Assert.Contains("did not change GhostFence's own score", S("found", "malicious"));
        Assert.Contains("does not mean the file is safe or unsafe", S("no_report"));
        Assert.Contains("Could not reach", S("offline"));
        Assert.Contains("replace it in Settings", S("key_rejected"));
        Assert.Contains("Try again later", S("rate_limited"));
        Assert.Contains("can resume around", HybridView.Sentence(Reading<HybridResultInfo>.Known(new HybridResultInfo("rate_limited", Sha, null, null, null, null, "u", false, "x", "2026-12-25T12:00:00.000Z"), T0)));
        var checkedAt = (DateTime ago) => HybridView.Sentence(Reading<HybridResultInfo>.Known(new HybridResultInfo("found", Sha, "clean", null, null, null, "u", true, Store.Iso(ago)), T0), T0.AddHours(3));
        Assert.StartsWith("Checked 3 hours ago.", checkedAt(T0));
        Assert.StartsWith("Checked 5 minutes ago.", HybridView.Sentence(Reading<HybridResultInfo>.Known(new HybridResultInfo("found", Sha, "clean", null, null, null, "u", true, Store.Iso(T0)), T0), T0.AddMinutes(5)));
        Assert.Equal("just now", HybridView.Ago(Store.Iso(T0), T0.AddSeconds(5)));
        Assert.Equal("3 days ago", HybridView.Ago(Store.Iso(T0), T0.AddDays(3)));
        Assert.Contains("could not read", S("unexpected"));
        Assert.Contains("administrator", HybridView.Sentence(Reading<HybridResultInfo>.Unknown().Lost("refused:not_elevated")));
    }
}
