using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using GhostFence.Engine;
using Microsoft.Data.Sqlite;

namespace GhostFence.Tests;

public sealed class IpcApiTests
{
    private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);

    private static JsonElement Call(Store s, string request) => JsonDocument.Parse(IpcApi.Handle(s, request)).RootElement.Clone();

    private static string Code(JsonElement r) => r.GetProperty("error").GetProperty("code").GetString()!;

    private static void SeedIncident(Store s)
    {
        var obs = new Observation("test", Category.Autorun, "seen", "run:hkcu\\x\\y", T0) { ExecutablePath = @"C:\Users\bob\x.exe", Hash = "H", SignatureStatus = "Unsigned" };
        Findings.Reconcile(s, [new Finding("run:hkcu\\x\\y", Category.Autorun, FindingClass.NewUnsigned, true,
            ["new_entity", "persistence", "unsigned", "user_writable_path"], obs)], [], T0);
        Incidents.Refresh(s, T0.AddMinutes(1));
    }

    [Fact]
    public void Errors_are_structured_and_echo_the_request_id()
    {
        using var t = new TempStore();
        var s = t.Store;
        Assert.Equal("bad_request", Code(Call(s, "not json")));
        Assert.Equal("bad_request", Code(Call(s, "[1,2]")));
        Assert.Equal("unsupported_version", Code(Call(s, """{"v":2,"method":"status"}""")));
        Assert.Equal("bad_request", Code(Call(s, """{"v":1}""")));
        var unk = Call(s, """{"v":1,"id":"abc-1","method":"nope"}""");
        Assert.Equal("unknown_method", Code(unk));
        Assert.Equal("abc-1", unk.GetProperty("id").GetString());
        Assert.False(unk.GetProperty("ok").GetBoolean());
        Assert.Equal("not_found", Code(Call(s, """{"v":1,"method":"incidents.get","params":{"id":"I-NOPE"}}""")));
        Assert.Equal("bad_request", Code(Call(s, """{"v":1,"method":"incidents.get"}""")));
    }

    [Fact]
    public void Read_methods_return_incidents_with_a_narrative_and_a_truthful_status()
    {
        using var t = new TempStore();
        var s = t.Store;
        SeedIncident(s);
        var id = Incidents.List(s)[0].Id;

        var st = Call(s, """{"v":1,"id":7,"method":"status"}""");
        Assert.True(st.GetProperty("ok").GetBoolean());
        Assert.Equal(7, st.GetProperty("id").GetInt32());
        Assert.Equal(1, st.GetProperty("result").GetProperty("open_incidents").GetInt32());

        var list = Call(s, """{"v":1,"method":"incidents.list"}""").GetProperty("result");
        Assert.Equal(1, list.GetProperty("total").GetInt32());
        Assert.False(list.GetProperty("truncated").GetBoolean());
        Assert.Equal(id, list.GetProperty("items")[0].GetProperty("id").GetString());

        var get = Call(s, "{\"v\":1,\"method\":\"incidents.get\",\"params\":{\"id\":\"" + id + "\"}}").GetProperty("result");
        Assert.Contains("anomaly, not a confirmed threat", get.GetProperty("narrative").GetString());

        Assert.True(Call(s, """{"v":1,"method":"ledger.verify"}""").GetProperty("result").GetProperty("intact").GetBoolean());
        Assert.Equal(1, Call(s, """{"v":1,"method":"findings.open"}""").GetProperty("result").GetProperty("total").GetInt32());
    }

    [Fact]
    public void Long_lists_are_capped_and_say_so()
    {
        var c = JsonSerializer.Serialize(IpcApi.Capped(Enumerable.Range(0, 5), max: 2), Json.Opts);
        using var d = JsonDocument.Parse(c);
        Assert.Equal(2, d.RootElement.GetProperty("items").GetArrayLength());
        Assert.Equal(5, d.RootElement.GetProperty("total").GetInt32());
        Assert.True(d.RootElement.GetProperty("truncated").GetBoolean());
    }

    [Fact]
    public void A_read_only_connection_cannot_write_so_the_api_cannot_change_state()
    {
        var path = Path.Combine(Path.GetTempPath(), $"gf-ro-{Guid.NewGuid():N}.db");
        using var t = new TempStore(path);
        SeedIncident(t.Store);
        using var ro = new Store(path, readOnly: true);
        Assert.Single(Incidents.List(ro));                                  // can read
        Assert.Throws<SqliteException>(() => ro.Exec("DELETE FROM incidents"));
        Assert.Throws<SqliteException>(() => ro.Exec("INSERT INTO event_cursor(channel,last_time) VALUES('x','y')"));
        Assert.Single(Incidents.List(t.Store));
    }
}

public sealed class IpcServerTests
{
    private static string Name() => "gf-test-" + Guid.NewGuid().ToString("N");

    private static (StreamReader R, StreamWriter W, NamedPipeClientStream C) Connect(string pipe)
    {
        var c = new NamedPipeClientStream(".", pipe, PipeDirection.InOut);
        c.Connect(5000);
        var u = new UTF8Encoding(false);
        return (new StreamReader(c, u, false, 4096, true), new StreamWriter(c, u, 4096, true) { AutoFlush = true, NewLine = "\n" }, c);
    }

    [Fact]
    public async Task Real_pipe_answers_several_requests_on_one_connection_and_stops_on_cancel()
    {
        var path = Path.Combine(Path.GetTempPath(), $"gf-ipc-{Guid.NewGuid():N}.db");
        using var t = new TempStore(path);
        var pipe = Name();
        using var cts = new CancellationTokenSource();
        var server = new IpcServer(path, pipe, restricted: false).RunAsync(cts.Token);

        var (r, w, c) = Connect(pipe);
        using (c) using (r) using (w)
        {
            await w.WriteLineAsync("""{"v":1,"id":1,"method":"status"}""");
            Assert.Contains("\"ok\":true", await r.ReadLineAsync());
            await w.WriteLineAsync("""{"v":1,"id":2,"method":"health"}""");
            var second = JsonDocument.Parse((await r.ReadLineAsync())!).RootElement;
            Assert.Equal(2, second.GetProperty("id").GetInt32());
        }

        cts.Cancel();
        await server.WaitAsync(TimeSpan.FromSeconds(5));                    // shuts down cleanly
    }

    [Fact]
    public async Task Oversized_request_is_refused_and_the_connection_closed()
    {
        var path = Path.Combine(Path.GetTempPath(), $"gf-ipc-{Guid.NewGuid():N}.db");
        using var t = new TempStore(path);
        var pipe = Name();
        using var cts = new CancellationTokenSource();
        var server = new IpcServer(path, pipe, restricted: false).RunAsync(cts.Token);

        var (r, w, c) = Connect(pipe);
        using (c) using (r) // the writer is not disposed: its final flush would hit the pipe the server already closed
        {
            try { await w.WriteLineAsync(new string('x', IpcApi.MaxRequestChars + 100)); } catch (IOException) { }
            var reply = await r.ReadLineAsync();
            Assert.Contains("too_large", reply);
            // Closed: a clean end-of-stream or a broken-pipe error both mean the server hung up.
            try { Assert.Null(await r.ReadLineAsync()); } catch (IOException) { }
        }
        cts.Cancel();
        await server.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task A_second_server_cannot_take_over_an_existing_pipe_name()
    {
        var path = Path.Combine(Path.GetTempPath(), $"gf-ipc-{Guid.NewGuid():N}.db");
        using var t = new TempStore(path);
        var pipe = Name();
        using var cts = new CancellationTokenSource();
        var first = new IpcServer(path, pipe, restricted: false).RunAsync(cts.Token);
        await Task.Delay(200);
        // Windows reports "name already owned" as access denied for an exclusive first instance.
        var ex = await Assert.ThrowsAnyAsync<Exception>(() => new IpcServer(path, pipe, restricted: false).RunAsync(cts.Token));
        Assert.True(ex is IOException or UnauthorizedAccessException, ex.GetType().Name);
        cts.Cancel();
        await first.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task Restricted_pipe_refuses_an_ordinary_user()
    {
        var elevated = new System.Security.Principal.WindowsPrincipal(System.Security.Principal.WindowsIdentity.GetCurrent())
            .IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        if (elevated) return;                                               // an Administrator is allowed, so there is nothing to refuse
        var path = Path.Combine(Path.GetTempPath(), $"gf-ipc-{Guid.NewGuid():N}.db");
        using var t = new TempStore(path);
        var pipe = Name();
        using var cts = new CancellationTokenSource();
        var server = new IpcServer(path, pipe, restricted: true).RunAsync(cts.Token);
        await Task.Delay(200);
        using var c = new NamedPipeClientStream(".", pipe, PipeDirection.InOut);
        Assert.Throws<UnauthorizedAccessException>(() => c.Connect(2000));
        cts.Cancel();
        await server.WaitAsync(TimeSpan.FromSeconds(5));
    }
}
