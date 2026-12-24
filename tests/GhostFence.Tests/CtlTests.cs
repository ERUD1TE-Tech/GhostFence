using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using GhostFence.Client;
using GhostFence.Engine;
using GhostFence.Replay;

namespace GhostFence.Tests;

internal static class Env
{
    public static bool Elevated() => new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
    public static string TempDb() => Path.Combine(Path.GetTempPath(), $"gf-ctl-{Guid.NewGuid():N}.db");
    public static string PipeName() => "gf-test-" + Guid.NewGuid().ToString("N");
}

/// <summary>Stands in for the Host loop: drains commands on its own thread, with its own connection (the only writer).</summary>
internal sealed class LoopThread : IDisposable
{
    private readonly Thread _t;
    private readonly ManualResetEventSlim _stop = new();
    public int ThreadId => _t.ManagedThreadId;

    public LoopThread(HintBus bus, string dbPath, int pollMs = 1)
    {
        _t = new Thread(() => { using var s = new Store(dbPath); while (!_stop.IsSet) { bus.RunCommands(s); _stop.Wait(pollMs); } }) { IsBackground = true };
        _t.Start();
    }

    public void Dispose() { _stop.Set(); _t.Join(); }
}

/// <summary>HintBus.Run (docs/DESIGN.md 9m, gate 5): the only way the control pipe writes, so SQLite keeps one writer.</summary>
public sealed class CommandQueueTests
{
    [Fact]
    public void A_command_runs_on_the_loop_thread_and_its_result_or_exception_comes_back()
    {
        var path = Env.TempDb();
        using var t = new TempStore(path);
        var bus = new HintBus();
        using var loop = new LoopThread(bus, path);
        Assert.Equal(loop.ThreadId, bus.Run(_ => Environment.CurrentManagedThreadId));
        Assert.Equal(42, bus.Run(s => (int)(long)s.Scalar("SELECT 42")!));
        var e = Assert.Throws<InvalidOperationException>(() => bus.Run<int>(_ => throw new InvalidOperationException("boom")));
        Assert.Equal("boom", e.Message);
    }

    [Fact]
    public async Task The_ninth_waiting_command_is_refused_at_once_and_closing_releases_the_rest()
    {
        var bus = new HintBus();
        string Try() { try { bus.Run(_ => 1, TimeSpan.FromSeconds(30)); return "ok"; } catch (DecisionError e) { return e.Reason; } }
        var waiting = Enumerable.Range(0, HintBus.MaxCommands).Select(_ => Task.Run(Try)).ToList();
        Assert.True(SpinWait.SpinUntil(() => bus.QueuedCommands == HintBus.MaxCommands, 10_000));
        var sw = Stopwatch.StartNew();
        Assert.Equal("busy", Assert.Throws<DecisionError>(() => bus.Run(_ => 1, TimeSpan.FromSeconds(30))).Reason);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2), "the full queue must refuse, not wait");
        bus.Close();                                                                  // the loop is stopping: nobody waits out a timeout
        Assert.All(await Task.WhenAll(waiting), r => Assert.Equal("busy", r));
        Assert.Equal("busy", Assert.Throws<DecisionError>(() => bus.Run(_ => 1)).Reason);   // and nothing new is accepted
    }

    [Fact]
    public void A_command_nobody_picks_up_in_time_is_cancelled_and_never_runs()
    {
        var bus = new HintBus();
        var ran = false;
        Assert.Equal("busy", Assert.Throws<DecisionError>(() => bus.Run(_ => { ran = true; return 1; }, TimeSpan.FromMilliseconds(100))).Reason);
        Assert.Equal(0, bus.QueuedCommands);
        using var t = new TempStore();
        Assert.Equal(0, bus.RunCommands(t.Store));                                    // a late loop finds nothing to do
        Assert.False(ran);
    }

    [Fact]
    public void A_command_that_has_started_is_awaited_past_the_callers_timeout_so_busy_always_means_nothing_happened()
    {
        var path = Env.TempDb();
        using var t = new TempStore(path);
        var bus = new HintBus();
        using var loop = new LoopThread(bus, path, pollMs: 0);
        bus.Run(_ => 0, TimeSpan.FromSeconds(30));   // wait until the loop thread is up: the 200 ms below must measure a started command, not thread start-up under load
        var committed = false;
        var result = bus.Run(_ => { Thread.Sleep(800); committed = true; return 7; }, TimeSpan.FromMilliseconds(200));
        Assert.Equal(7, result);
        Assert.True(committed);
    }

    [Fact]
    public async Task A_waiting_command_skips_the_hint_debounce()
    {
        var path = Env.TempDb();
        using var t = new TempStore(path);
        var bus = new HintBus();
        using var cts = new CancellationTokenSource();
        var loop = Task.Run(() =>
        {
            using var s = new Store(path);
            while (!cts.IsCancellationRequested)
            {
                try { bus.NextAsync(TimeSpan.FromSeconds(30), TimeSpan.FromMinutes(5), cts.Token).GetAwaiter().GetResult(); } catch (OperationCanceledException) { break; }
                bus.RunCommands(s);
            }
        });
        await Task.Delay(200);                                                         // the loop is waiting for a signal
        var sw = Stopwatch.StartNew();
        Assert.Equal(5, bus.Run(_ => 5));
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(3), $"took {sw.Elapsed}: a decision must not wait out a 30 s debounce");
        cts.Cancel();
        await loop.WaitAsync(TimeSpan.FromSeconds(5));
    }
}

public sealed class CtlApiTests
{
    private sealed record Person(bool Elevated = true, string Sid = "S-1-5-21-1-2-3-1001", string InteractiveSid = "S-1-5-21-1-2-3-1001") : IClientIdentity;

    private static (TempStore T, CtlApi Api, InlineWriter W) Rig()
    {
        var t = new TempStore();
        var w = new InlineWriter(t.Store);
        return (t, new CtlApi(new DecisionBroker(() => Environment.TickCount64), w), w);
    }

    private static JsonElement Call(CtlApi api, Store s, IClientIdentity who, string method, object? p = null, string? gate = null) =>
        JsonDocument.Parse(api.Handle(s, who, JsonSerializer.Serialize(new { v = 1, id = 7, method, @params = p ?? new { } }), gate)).RootElement.Clone();

    private static JsonElement Raw(CtlApi api, Store s, string line) => JsonDocument.Parse(api.Handle(s, new Person(), line)).RootElement.Clone();

    [Fact]
    public void A_preview_answers_with_the_documented_fields_in_snake_case()
    {
        var (t, api, _) = Rig(); using var _t = t;
        DecisionTests.OpenIncident(t.Store);
        var r = Call(api, t.Store, new Person(), "ctl.preview", new { op = "trust", targets = new[] { "autorun:x" } });
        Assert.True(r.GetProperty("ok").GetBoolean());
        Assert.Equal(7, r.GetProperty("id").GetInt32());
        var res = r.GetProperty("result");
        foreach (var name in new[] { "nonce", "expires_at", "state_hash", "op", "items", "title", "subject", "more", "effect", "undo" }) Assert.True(res.TryGetProperty(name, out _), name);
        Assert.Equal("trust", res.GetProperty("op").GetString());
        Assert.Equal(1, res.GetProperty("items").GetInt32());
        var subject = res.GetProperty("subject")[0];
        foreach (var name in new[] { "what", "where", "publisher", "signature", "first_seen", "why" }) Assert.True(subject.TryGetProperty(name, out _), name);
        Assert.Empty(Trust.List(t.Store));                                           // a preview changes nothing
    }

    [Fact]
    public void A_confirm_commits_and_returns_what_the_undo_needs()
    {
        var (t, api, _) = Rig(); using var _t = t;
        DecisionTests.OpenIncident(t.Store);
        var me = new Person();
        var pr = Call(api, t.Store, me, "ctl.preview", new { op = "trust", targets = new[] { "autorun:x" } }).GetProperty("result");
        var cr = Call(api, t.Store, me, "ctl.confirm", new { nonce = pr.GetProperty("nonce").GetString(), state_hash = pr.GetProperty("state_hash").GetString() });
        Assert.True(cr.GetProperty("ok").GetBoolean(), cr.ToString());
        var res = cr.GetProperty("result");
        Assert.Equal("done", res.GetProperty("outcome").GetString());
        Assert.Equal(1, res.GetProperty("changed").GetInt32());
        Assert.True(res.GetProperty("seq").GetInt64() > 0);
        Assert.Equal("untrust", res.GetProperty("undo").GetProperty("op").GetString());
        Assert.Equal(Trust.List(t.Store).Single().Id.ToString(), res.GetProperty("undo").GetProperty("targets")[0].GetString());

        // the undo is an ordinary untrust preview over those targets
        var undo = Call(api, t.Store, me, "ctl.preview", new { op = "untrust", targets = new[] { res.GetProperty("undo").GetProperty("targets")[0].GetString() } });
        Assert.True(undo.GetProperty("ok").GetBoolean(), undo.ToString());
    }

    [Fact]
    public void A_refusal_carries_its_reason_and_other_errors_do_not()
    {
        var (t, api, _) = Rig(); using var _t = t;
        DecisionTests.OpenIncident(t.Store);
        var drift = Call(api, t.Store, new Person(), "ctl.confirm", new { nonce = "nope", state_hash = "x" }).GetProperty("error");
        Assert.Equal("refused", drift.GetProperty("code").GetString());
        Assert.Equal("unknown_nonce", drift.GetProperty("reason").GetString());
        Assert.NotEqual("", drift.GetProperty("message").GetString());

        var notElevated = Call(api, t.Store, new Person(Elevated: false), "ctl.preview", new { op = "trust", targets = new[] { "autorun:x" } }).GetProperty("error");
        Assert.Equal("not_elevated", notElevated.GetProperty("reason").GetString());

        var bad = Call(api, t.Store, new Person(), "ctl.preview", new { op = "launch-missiles", targets = new[] { "x" } }).GetProperty("error");
        Assert.Equal("bad_request", bad.GetProperty("code").GetString());
        Assert.False(bad.TryGetProperty("reason", out _));
    }

    [Fact]
    public void A_client_the_service_does_not_accept_is_refused_before_anything_else_and_the_attempt_is_ledgered()
    {
        var (t, api, _) = Rig(); using var _t = t;
        DecisionTests.OpenIncident(t.Store);
        var e = Call(api, t.Store, new Person(), "ctl.preview", new { op = "trust", targets = new[] { "autorun:x" } }, gate: "path").GetProperty("error");
        Assert.Equal("refused", e.GetProperty("code").GetString());
        Assert.Equal("path", e.GetProperty("reason").GetString());
        Assert.Contains(Ledger.Tail(t.Store, null, 20), r => r.Payload.StartsWith("decision refused:path by=S-1-5-21-1-2-3-1001"));
        Assert.Empty(Trust.List(t.Store));
    }

    [Fact]
    public void Malformed_requests_get_an_error_object_never_an_exception()
    {
        var (t, api, _) = Rig(); using var _t = t;
        Assert.Equal("bad_request", Raw(api, t.Store, "not json").GetProperty("error").GetProperty("code").GetString());
        Assert.Equal("bad_request", Raw(api, t.Store, "[1,2]").GetProperty("error").GetProperty("code").GetString());
        Assert.Equal("unsupported_version", Raw(api, t.Store, """{"v":2,"method":"ctl.preview"}""").GetProperty("error").GetProperty("code").GetString());
        Assert.Equal("bad_request", Raw(api, t.Store, """{"v":1}""").GetProperty("error").GetProperty("code").GetString());
        Assert.Equal("unknown_method", Raw(api, t.Store, """{"v":1,"method":"ctl.destroy"}""").GetProperty("error").GetProperty("code").GetString());
        Assert.Equal("unknown_method", Raw(api, t.Store, """{"v":1,"method":"trust.add"}""").GetProperty("error").GetProperty("code").GetString());   // a read-pipe method is not a ctl method
        Assert.Equal("bad_request", Raw(api, t.Store, """{"v":1,"method":"ctl.preview","params":{"op":"trust"}}""").GetProperty("error").GetProperty("code").GetString());
        Assert.Equal("bad_request", Raw(api, t.Store, """{"v":1,"method":"ctl.preview","params":{"op":"trust","targets":[1,2]}}""").GetProperty("error").GetProperty("code").GetString());
        Assert.Equal("bad_request", Raw(api, t.Store, """{"v":1,"method":"ctl.preview","params":{"op":"trust","targets":"autorun:x"}}""").GetProperty("error").GetProperty("code").GetString());
    }

    [Fact]
    public void An_unexpected_failure_answers_internal_and_changes_nothing()
    {
        var (t, api, _) = Rig(); using var _t = t;
        DecisionTests.OpenIncident(t.Store);
        using var dead = new TempStore();
        var store = dead.Store;
        dead.Dispose();                                                              // a reader that throws on first use
        var e = Call(api, store, new Person(), "ctl.preview", new { op = "trust", targets = new[] { "autorun:x" } }).GetProperty("error");
        Assert.Equal("internal", e.GetProperty("code").GetString());
        Assert.Empty(Trust.List(t.Store));
    }

    [Fact]
    public void Cancel_answers_cancelled_for_anything_and_only_the_owner_can_actually_cancel()
    {
        var (t, api, _) = Rig(); using var _t = t;
        DecisionTests.OpenIncident(t.Store);
        var pr = Call(api, t.Store, new Person(), "ctl.preview", new { op = "trust", targets = new[] { "autorun:x" } }).GetProperty("result");
        var nonce = pr.GetProperty("nonce").GetString();
        Assert.Equal("cancelled", Call(api, t.Store, new Person(Sid: "S-1-5-21-9-9-9-1"), "ctl.cancel", new { nonce }).GetProperty("result").GetProperty("outcome").GetString());
        Assert.Equal("cancelled", Call(api, t.Store, new Person(), "ctl.cancel", new { nonce = "never-issued" }).GetProperty("result").GetProperty("outcome").GetString());
        // the other identity's cancel did nothing: the owner can still confirm
        var done = Call(api, t.Store, new Person(), "ctl.confirm", new { nonce, state_hash = pr.GetProperty("state_hash").GetString() });
        Assert.True(done.GetProperty("ok").GetBoolean(), done.ToString());
    }
}

public sealed class ClientGateTests
{
    private const string Host = @"C:\Program Files\GhostFence\ghostfence-host.exe";
    private static PipeIdentity Id(string? image) => new(true, "S-1", "S-1", image);

    [Fact]
    public void Service_path_rule_wants_a_program_from_the_hosts_own_admin_only_directory()
    {
        Assert.Null(PipeIdentity.PathGate(Id(@"C:\Program Files\GhostFence\ghostfence-ui.exe"), Host, _ => true));
        Assert.Null(PipeIdentity.PathGate(Id(@"c:\PROGRAM FILES\ghostfence\x.exe"), Host, _ => true));
        Assert.Equal("path", PipeIdentity.PathGate(Id(@"C:\Users\bob\ghostfence-ui.exe"), Host, _ => true));
        Assert.Equal("path", PipeIdentity.PathGate(Id(@"C:\Program Files\GhostFence\..\Evil\ui.exe"), Host, _ => true));
        Assert.Equal("path", PipeIdentity.PathGate(Id(@"C:\Program Files\GhostFence\sub\ui.exe"), Host, _ => true));
        Assert.Equal("path", PipeIdentity.PathGate(Id(null), Host, _ => true));
        Assert.Equal("path", PipeIdentity.PathGate(Id("ui.exe"), Host, _ => true));
        Assert.Equal("path", PipeIdentity.PathGate(Id(@"C:\Program Files\GhostFence\ghostfence-ui.exe"), Host, _ => false));
    }

    [Fact]
    public void A_client_checks_the_server_before_trusting_it_unless_it_is_itself_a_development_build()
    {
        const string me = @"C:\Program Files\GhostFence\ghostfence-ui.exe";
        Assert.Equal(ServerIdentity.Verdict.Verified, ServerIdentity.Judge(@"C:\Program Files\GhostFence\ghostfence-host.exe", me, _ => true));
        Assert.Equal(ServerIdentity.Verdict.Refused, ServerIdentity.Judge(null, me, _ => true));
        // A window without admin rights cannot look into the service: the pipe's owner answers instead, but never overrides a path it can see.
        var byOwner = ServerIdentity.Judge(null, me, _ => true, privilegedOwner: true);
        Assert.Equal(ServerIdentity.Verdict.VerifiedByOwnerOnly, byOwner);
        Assert.NotEqual(ServerIdentity.Verdict.Verified, byOwner);   // an unresolved image is not an authenticated server
        Assert.Equal(ServerIdentity.Verdict.Refused, ServerIdentity.Judge(@"C:\Users\bob\ghostfence-host.exe", me, _ => true, privilegedOwner: true));
        Assert.Equal(ServerIdentity.Verdict.Refused, ServerIdentity.Judge(@"C:\Users\bob\ghostfence-host.exe", me, _ => true));
        Assert.Equal(ServerIdentity.Verdict.Refused, ServerIdentity.Judge("ghostfence-host.exe", me, _ => true));
        Assert.Equal(ServerIdentity.Verdict.Refused, ServerIdentity.Judge(@"C:\Program Files\GhostFence\ghostfence-host.exe", me, p => p == me));
        Assert.Equal(ServerIdentity.Verdict.Skipped, ServerIdentity.Judge(@"C:\Users\bob\fake.exe", @"Z:\dev\GhostFence\ui.exe", _ => false));   // a checkout is not an install: developer mode, no pretence
    }
}

/// <summary>The real control pipe: a console-mode server (D15), a stand-in loop thread, the real client.</summary>
public sealed class CtlPipeTests
{
    private sealed class PipeRig : IAsyncDisposable
    {
        private readonly CancellationTokenSource _cts = new();
        private readonly List<Task> _servers = [];
        private readonly LoopThread _loop;
        public TempStore T { get; }
        public string Path { get; } = Env.TempDb();
        public string CtlPipe { get; } = Env.PipeName();
        public string ReadPipe { get; } = Env.PipeName();
        public CtlClient Client { get; }

        public PipeRig()
        {
            T = new TempStore(Path);
            var bus = new HintBus();
            _loop = new LoopThread(bus, Path);
            var api = new CtlApi(new DecisionBroker(() => Environment.TickCount64, "console"), bus);
            _servers.Add(new CtlServer(Path, CtlPipe, service: false, api).RunAsync(_cts.Token));
            _servers.Add(new IpcServer(Path, ReadPipe, restricted: false).RunAsync(_cts.Token));
            Client = new CtlClient(CtlPipe);
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            foreach (var s in _servers) try { await s.WaitAsync(TimeSpan.FromSeconds(5)); } catch (Exception e) when (e is TimeoutException or OperationCanceledException) { }
            _loop.Dispose();
            T.Dispose();
            _cts.Dispose();
        }
    }

    private static CancellationToken Ct(int seconds = 20) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task The_identity_comes_from_the_connected_token_an_ordinary_process_is_refused_and_an_elevated_one_decides()
    {
        await using var r = new PipeRig();
        DecisionTests.OpenIncident(r.T.Store);
        var mySid = WindowsIdentity.GetCurrent().User!.Value;
        if (!Env.Elevated())
        {
            var e = await Assert.ThrowsAsync<ContractException>(() => r.Client.PreviewAsync("trust", ["autorun:x"], Ct()));
            Assert.Equal("refused", e.Code);
            Assert.Equal("not_elevated", e.Reason);                                   // read from the real token via RunAsClient; nothing in the request claims it
            Assert.Contains(Ledger.Tail(r.T.Store, null, 20), row => row.Payload.StartsWith($"decision refused:not_elevated by={mySid}") && row.Payload.EndsWith("mode=console"));
            Assert.Empty(Trust.List(r.T.Store));
        }
        else
        {
            var p = await r.Client.PreviewAsync("trust", ["autorun:x"], Ct());
            var done = await r.Client.ConfirmAsync(p.Nonce, p.StateHash, Ct());
            Assert.Equal("done", done.Outcome);
            Assert.Single(Trust.List(r.T.Store));
            Assert.Contains(Ledger.Tail(r.T.Store, null, 20), row => row.Payload.Contains($" trust done ") && row.Payload.Contains($"by={mySid} ") && row.Payload.EndsWith("mode=console"));
        }
    }

    [Fact]
    public async Task A_restricted_control_pipe_refuses_an_ordinary_user()
    {
        if (Env.Elevated()) return;                                                  // an Administrator is allowed, so there is nothing to refuse
        var path = Env.TempDb();
        using var t = new TempStore(path);
        var bus = new HintBus();
        var api = new CtlApi(new DecisionBroker(() => Environment.TickCount64), bus);
        using var cts = new CancellationTokenSource();
        var pipe = Env.PipeName();
        var run = new CtlServer(path, pipe, service: true, api).RunAsync(cts.Token);
        await Task.Delay(200);
        using var c = new NamedPipeClientStream(".", pipe, PipeDirection.InOut);
        Assert.Throws<UnauthorizedAccessException>(() => c.Connect(2000));
        cts.Cancel();
        await run.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task A_second_control_server_cannot_take_over_the_pipe_name()
    {
        await using var r = new PipeRig();
        await Task.Delay(200);
        var api = new CtlApi(new DecisionBroker(() => Environment.TickCount64), new HintBus());
        using var cts = new CancellationTokenSource();
        var ex = await Assert.ThrowsAnyAsync<Exception>(() => new CtlServer(r.Path, r.CtlPipe, service: false, api).RunAsync(cts.Token));
        Assert.True(ex is IOException or UnauthorizedAccessException, ex.GetType().Name);
    }

    [Fact]
    public async Task A_request_over_sixteen_kilobytes_is_refused_and_the_connection_closed()
    {
        await using var r = new PipeRig();
        using var c = new NamedPipeClientStream(".", r.CtlPipe, PipeDirection.InOut);
        c.Connect(5000);
        var u = new UTF8Encoding(false);
        using var rd = new StreamReader(c, u, false, 4096, true);
        using var wr = new StreamWriter(c, u, 4096, true) { AutoFlush = true, NewLine = "\n" };
        try { await wr.WriteLineAsync(new string('x', CtlApi.MaxRequestChars + 100)); } catch (IOException) { }
        Assert.Contains("too_large", await rd.ReadLineAsync());
    }

    [Fact]
    public async Task A_flood_of_idle_control_connections_is_capped_and_the_read_pipe_keeps_answering()
    {
        await using var r = new PipeRig();
        var held = new List<NamedPipeClientStream>();
        try
        {
            for (var i = 0; i < 8; i++)
            {
                var c = new NamedPipeClientStream(".", r.CtlPipe, PipeDirection.InOut);
                try { c.Connect(1000); held.Add(c); } catch (Exception e) when (e is TimeoutException or IOException) { c.Dispose(); }
            }
            var status = await new GhostFenceClient(r.ReadPipe).StatusAsync(null, Ct());
            Assert.NotNull(status.Value);                                            // answered (Stale here only because this test database has no monitor heartbeat)
            Assert.Equal(4, status.Value.Coverage.Count);
        }
        finally { foreach (var c in held) c.Dispose(); }
    }

    [Fact]
    public async Task A_reply_over_one_megabyte_is_refused_and_one_just_under_it_is_read()
    {
        var pipe = Env.PipeName();
        var scenario = new Scenario
        {
            Name = "big",
            Steps = [new GhostFence.Replay.Step { Results = { ["big"] = System.Text.Json.Nodes.JsonValue.Create(new string('a', GhostFenceClient.MaxReplyChars + 10)), ["fits"] = System.Text.Json.Nodes.JsonValue.Create(new string('a', GhostFenceClient.MaxReplyChars - 1000)) } }],
        };
        using var cts = new CancellationTokenSource();
        var run = new ReplayServer(pipe, scenario).RunAsync(cts.Token);
        var client = new GhostFenceClient(pipe);
        var e = await Assert.ThrowsAsync<ContractException>(() => client.CallAsync<string>("big", null, Ct()));
        Assert.Equal(Why.Protocol, e.Code);
        Assert.Equal(GhostFenceClient.MaxReplyChars - 1000, (await client.CallAsync<string>("fits", null, Ct())).Length);
        cts.Cancel();
        await run.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public void The_weekly_review_lists_protected_unprotected_and_command_line_decisions_apart()
    {
        using var t = new TempStore();
        var s = t.Store;
        var w = new InlineWriter(s);
        var me = new Person();
        var now = DateTime.UtcNow;
        DecisionTests.Raise(s, "autorun:cli", "HC", @"C:\Users\bob\cli.exe");
        Trust.Add(s, "autorun:cli", "", now);                                         // from the command line: no proof of presence
        DecisionTests.OpenIncident(s);
        DecisionTests.Raise(s, "autorun:y", "HY", @"C:\Users\bob\y.exe");
        foreach (var (mode, key) in new[] { ("service", "autorun:x"), ("console", "autorun:y") })
        {
            var b = new DecisionBroker(() => Environment.TickCount64, mode);
            var p = b.Preview(me, "trust", [key], s, w);
            b.Confirm(me, p.Nonce, p.StateHash, w);
        }
        Assert.Throws<DecisionError>(() => new DecisionBroker(() => Environment.TickCount64).Preview(new Person(Elevated: false), "trust", ["autorun:x"], s, w));

        var report = Diag.Report(s, now.AddMinutes(1), 1);
        string Line(string prefix) => report.Split('\n').Single(l => l.TrimStart().StartsWith(prefix)).TrimEnd();
        Assert.EndsWith(" 1", Line("control pipe, service mode (protected):"));
        Assert.EndsWith(" 1", Line("control pipe, console mode (developer mode, NOT protected):"));
        Assert.EndsWith(" 1", Line("command line (NOT protected; derived):"));      // 3 state rows, 2 accounted for by decisions
        Assert.Contains("refused: not_elevated 1; cancelled 0, expired 0, superseded 0", Line("refused:"));
    }

    private sealed record Person(bool Elevated = true, string Sid = "S-1-5-21-1-2-3-1001", string InteractiveSid = "S-1-5-21-1-2-3-1001") : IClientIdentity;

    [Fact]
    public async Task A_replay_scenario_can_answer_a_decision_with_a_refusal_the_client_reads_as_a_reason()
    {
        var pipe = Env.PipeName();
        var scenario = new Scenario
        {
            Name = "decision-drift",
            Steps = [new GhostFence.Replay.Step { Errors = { ["ctl.confirm"] = new ReplayError { Code = "refused", Reason = "drift", Message = "This changed while you were looking." } } }],
        };
        using var cts = new CancellationTokenSource();
        var run = new ReplayServer(pipe, scenario).RunAsync(cts.Token);
        var e = await Assert.ThrowsAsync<ContractException>(() => new CtlClient(pipe).ConfirmAsync("n", "h", Ct()));
        Assert.Equal("refused", e.Code);
        Assert.Equal("drift", e.Reason);
        Assert.Equal("This changed while you were looking.", e.Message);
        cts.Cancel();
        await run.WaitAsync(TimeSpan.FromSeconds(5));
    }
}

/// <summary>F4c: who besides SYSTEM and Administrators may read status (config.json), and that this never reaches the control pipe.</summary>
public sealed class ReaderConfigTests
{
    private const string Alice = "S-1-5-21-1-2-3-1001";

    private static string Dir(string? json)
    {
        var d = Path.Combine(Path.GetTempPath(), "gf-cfg-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(d);
        if (json is not null) File.WriteAllText(Path.Combine(d, "config.json"), json);
        return d;
    }

    private static (HostConfig Config, List<string> Notes) Load(string? json)
    {
        var notes = new List<string>();
        var dir = Dir(json);
        try { return (HostConfig.Load(dir, (n, s, d) => notes.Add($"{n} {s} {d}")), notes); }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void A_missing_file_means_administrators_only_and_says_nothing()
    {
        var (c, notes) = Load(null);
        Assert.Empty(c.Readers);
        Assert.Empty(notes);
    }

    [Fact]
    public void Valid_account_sids_are_kept()
    {
        var (c, notes) = Load($$"""{"readers":["{{Alice}}","S-1-5-21-1-2-3-1002"]}""");
        Assert.Equal([Alice, "S-1-5-21-1-2-3-1002"], c.Readers);
        Assert.Equal("config ok 2 reader account(s)", Assert.Single(notes));
    }

    [Fact]
    public void Broad_malformed_and_duplicate_entries_are_dropped_and_the_drop_is_visible()
    {
        var (c, notes) = Load($$"""{"readers":["{{Alice}}","{{Alice}}","S-1-1-0","S-1-5-7","S-1-5-2","S-1-5-32-546","not a sid",42,null]}""");
        Assert.Equal([Alice], c.Readers);
        Assert.Contains("degraded", Assert.Single(notes));
        Assert.Contains("8 entry(ies) ignored", notes[0]);
    }

    [Fact]
    public void More_than_the_limit_is_cut_and_the_rest_reported()
    {
        var sids = string.Join(",", Enumerable.Range(1, HostConfig.MaxReaders + 3).Select(i => $"\"S-1-5-21-1-2-3-{1000 + i}\""));
        var (c, notes) = Load($$"""{"readers":[{{sids}}]}""");
        Assert.Equal(HostConfig.MaxReaders, c.Readers.Count);
        Assert.Contains("3 entry(ies) ignored", Assert.Single(notes));
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("[1,2,3]")]
    [InlineData("""{"readers":"S-1-5-21-1-2-3-1001"}""")]
    [InlineData("""{"readers":{"a":1}}""")]
    [InlineData("")]
    public void A_broken_or_unexpected_file_means_administrators_only(string json)
    {
        var (c, _) = Load(json);
        Assert.Empty(c.Readers);
    }

    [Fact]
    public void An_oversized_file_is_ignored_unread()
    {
        var (c, notes) = Load("{\"readers\":[\"" + Alice + "\"]," + new string(' ', HostConfig.MaxBytes) + "}");
        Assert.Empty(c.Readers);
        Assert.Contains("too large", Assert.Single(notes));
    }

    [Fact]
    public async Task A_listed_account_can_read_a_restricted_pipe_and_an_unlisted_one_cannot()
    {
        if (Env.Elevated()) return;                                                  // an Administrator is always allowed, so there is nothing to tell apart
        var path = Env.TempDb();
        using var t = new TempStore(path);
        var mySid = WindowsIdentity.GetCurrent().User!.Value;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        string listed = Env.PipeName(), unlisted = Env.PipeName();
        var a = new IpcServer(path, listed, restricted: true, readers: [mySid]).RunAsync(cts.Token);
        var b = new IpcServer(path, unlisted, restricted: true).RunAsync(cts.Token);
        await Task.Delay(200);
        var status = await new GhostFenceClient(listed).StatusAsync(null, cts.Token);
        Assert.NotNull(status.Value);                                                // the rights granted are enough for a real client
        // The same rights let a window ask who owns the pipe, which is how it recognises the service without admin rights. Its own pipe: a server
        // running as an ordinary account cannot open a second instance under these rules (the service, running as SYSTEM, can).
        var owned = Env.PipeName();
        var o = new IpcServer(path, owned, restricted: true, readers: [mySid]).RunAsync(cts.Token);
        await Task.Delay(200);
        using (var asked = new NamedPipeClientStream(".", owned, PipeDirection.InOut))
        {
            asked.Connect(2000);
            Assert.NotNull(asked.GetAccessControl().GetOwner(typeof(SecurityIdentifier)));
        }
        using var c = new NamedPipeClientStream(".", unlisted, PipeDirection.InOut);
        Assert.Throws<UnauthorizedAccessException>(() => c.Connect(2000));
        cts.Cancel();
        await Task.WhenAll(a.WaitAsync(TimeSpan.FromSeconds(5)).ContinueWith(_ => { }), b.WaitAsync(TimeSpan.FromSeconds(5)).ContinueWith(_ => { }));
    }
}
