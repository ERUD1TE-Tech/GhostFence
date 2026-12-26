using GhostFence.Client;
using GhostFence.Replay;

namespace GhostFence.Tests;

/// <summary>The Settings screen's seam: the client types and calls against the replay server's stateful fake (settings.get / settings.set).</summary>
public sealed class SettingsUiTests
{
    private sealed class Run : IAsyncDisposable
    {
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _task;
        public GhostFenceClient Client { get; }

        public Run(string scenario)
        {
            var pipe = "gf-test-" + Guid.NewGuid().ToString("N");
            _task = new ReplayServer(pipe, Scenario.Load(Path.Combine(AppContext.BaseDirectory, "scenarios", scenario + ".json"))).RunAsync(_cts.Token);
            Client = new GhostFenceClient(pipe);
        }

        public async ValueTask DisposeAsync() { _cts.Cancel(); try { await _task.WaitAsync(TimeSpan.FromSeconds(5)); } catch (Exception e) when (e is TimeoutException or OperationCanceledException) { } _cts.Dispose(); }
    }

    private static CancellationToken Ct() => new CancellationTokenSource(TimeSpan.FromSeconds(15)).Token;
    private static Dictionary<string, string> Ex(string k, string v) => new() { [k] = v };

    [Fact]
    public async Task Get_returns_the_hosts_numbers_and_rows_untouched()
    {
        await using var r = new Run("settings");
        var g = await r.Client.GetSettings(null, Ct());
        Assert.Equal(ReadingState.Known, g.State);
        var s = g.Value!;
        Assert.Equal("balanced", s.AlertLevel);
        Assert.Equal(new WouldInterrupt(2, 5, 14), s.WouldInterrupt7d);   // the wire name is would_interrupt_7d
        Assert.Contains(s.Features, f => f.Locked && f.Reason is { Length: > 0 });
        Assert.Equal(2, s.History.Count);
    }

    [Fact]
    public async Task Raising_applies_at_once_and_a_stale_expected_value_is_refused()
    {
        await using var r = new Run("settings");
        var up = await r.Client.SetSettings(new SettingsPatch(AlertLevel: "thorough", Expected: Ex("alert_level", "balanced")), null, null, Ct());
        Assert.Equal("thorough", up.Value!.AlertLevel);
        Assert.Equal("alert_level", up.Value.History[0].What);
        var stale = await r.Client.SetSettings(new SettingsPatch(AlertLevel: "balanced", Expected: Ex("alert_level", "balanced")), up, null, Ct());
        Assert.Equal(ReadingState.Unavailable, stale.State);
        Assert.Equal("refused:conflict", stale.Reason);
        Assert.Equal("thorough", (await r.Client.GetSettings(null, Ct())).Value!.AlertLevel);   // nothing moved
    }

    [Fact]
    public async Task Lowering_needs_a_preview_then_the_confirmed_set()
    {
        await using var r = new Run("settings");
        var patch = new SettingsPatch(Features: Ex("feature.process_audit", "off"), Expected: Ex("feature.process_audit", "on"));
        var refused = await r.Client.SetSettings(patch, null, null, Ct());
        Assert.Equal("refused:confirm_required", refused.Reason);
        var pre = await r.Client.PreviewSettings(patch, Ct());
        Assert.Equal(ReadingState.Known, pre.State);
        Assert.NotEmpty(pre.Value!.Effect);
        var done = await r.Client.SetSettings(patch, null, pre.Value, Ct());
        Assert.Equal(ReadingState.Known, done.State);
        Assert.Equal("off", done.Value!.Features.Single(f => f.Key == "feature.process_audit").State);
        var again = await r.Client.SetSettings(patch, null, pre.Value, Ct());   // the nonce is used up
        Assert.Equal("refused:unknown_nonce", again.Reason);
    }

    [Fact]
    public async Task Snooze_clears_and_listening_ports_is_a_real_switch_that_confirms_before_it_lowers_protection()
    {
        await using var r = new Run("settings");
        var until = DateTime.UtcNow.AddHours(1).ToString("o");
        var snooze = new SettingsPatch(SnoozeUntil: until);
        var pre = await r.Client.PreviewSettings(snooze, Ct());
        Assert.Equal(until, (await r.Client.SetSettings(snooze, null, pre.Value, Ct())).Value!.SnoozeUntil);
        Assert.Null((await r.Client.SetSettings(new SettingsPatch(SnoozeUntil: ""), null, null, Ct())).Value!.SnoozeUntil);
        var off = new SettingsPatch(Features: Ex("feature.listening_ports", "off"), Expected: Ex("feature.listening_ports", "on"));
        Assert.Equal("refused:confirm_required", (await r.Client.SetSettings(off, null, null, Ct())).Reason);
        var done = await r.Client.SetSettings(off, null, (await r.Client.PreviewSettings(off, Ct())).Value, Ct());
        var row = done.Value!.Features.Single(f => f.Key == "feature.listening_ports");
        Assert.Equal(("off", false), (row.State, row.Locked));
        var back = await r.Client.SetSettings(new SettingsPatch(Features: Ex("feature.listening_ports", "on")), null, null, Ct());   // raising needs no confirmation
        Assert.Equal("on", back.Value!.Features.Single(f => f.Key == "feature.listening_ports").State);
    }

    [Fact]
    public async Task A_scenario_can_make_settings_unreachable_or_conflicting()
    {
        await using (var down = new Run("settings-down"))
            Assert.Equal(ReadingState.Unavailable, (await down.Client.GetSettings(null, Ct())).State);
        await using var conflict = new Run("settings-conflict");
        Assert.Equal("refused:conflict", (await conflict.Client.SetSettings(new SettingsPatch(Digest: "18:00"), null, null, Ct())).Reason);
        Assert.Equal("off", (await conflict.Client.GetSettings(null, Ct())).Value!.Digest);
    }
}