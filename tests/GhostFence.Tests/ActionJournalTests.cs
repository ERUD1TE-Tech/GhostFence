using GhostFence.Engine;
using Microsoft.Win32;

namespace GhostFence.Tests;

/// <summary>In-memory registry: nothing here touches the real registry.</summary>
internal sealed class FakeRegistry : IRegistry
{
    public readonly Dictionary<string, RegValue> Values = new(StringComparer.OrdinalIgnoreCase);
    public int Deletes, Sets;
    public Action? BeforeDelete, AfterDelete;
    private static string K(string h, string s, string n) => $"{h}\\{s}\\{n}";

    public RegValue? Get(string hive, string sub, string name) => Values.GetValueOrDefault(K(hive, sub, name));
    public void Set(string hive, string sub, string name, string data, RegistryValueKind kind) { Sets++; Values[K(hive, sub, name)] = new(name, kind, data); }
    public void Put(string hive, string sub, string name, string data, RegistryValueKind kind = RegistryValueKind.String) => Values[K(hive, sub, name)] = new(name, kind, data);

    public void Delete(string hive, string sub, string name)
    {
        BeforeDelete?.Invoke();
        Deletes++;
        Values.Remove(K(hive, sub, name));
        AfterDelete?.Invoke();
    }
}

public sealed class ActionJournalTests : IDisposable
{
    private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);
    private const string Sub = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    private readonly TempStore _t = new();
    private readonly FakeRegistry _reg = new();
    private readonly Responder _r;
    private readonly string _q = Path.Combine(Path.GetTempPath(), "gf-jq-" + Guid.NewGuid().ToString("N"));

    public ActionJournalTests() { _r = new Responder(_t.Store, _reg, _q); _reg.Put("HKCU", Sub, "Other", "other.exe"); }

    public void Dispose() { _t.Dispose(); if (Directory.Exists(_q)) Directory.Delete(_q, true); }

    private long Propose(string data = @"C:\Users\bob\x.exe /s", RegistryValueKind kind = RegistryValueKind.String, string name = "Updater")
    {
        _reg.Put("HKCU", Sub, name, data, kind);
        var m = new Member($@"run:hkcu\{Sub}\{name}".ToLowerInvariant(), "finding", "Autorun", "NewUnsigned", @"C:\Users\bob\x.exe", T0.ToString("O"), [], [], "Unsigned");
        var inc = new Incident("I-J", "High", 70, 0.7, "t", T0.ToString("O"), T0.ToString("O"), [m], [], [], [], [], [], false);
        return Assert.Single(_r.Propose(inc, T0)).Id;
    }

    private string Status(long id) => Responder.List(_t.Store).Single(a => a.Id == id).Status;
    private void Force(long id, string status) => _t.Store.Exec("UPDATE actions SET status=$s WHERE id=$i", null, ("$s", status), ("$i", id));

    [Fact]
    public void Happy_path_journals_intent_then_verifies_and_undoes_exactly()
    {
        var id = Propose(@"%APPDATA%\x.exe", RegistryValueKind.ExpandString);
        Assert.Equal("applied", _r.Approve(id, T0.AddMinutes(1)).Status);
        Assert.Null(_reg.Get("HKCU", Sub, "Updater"));
        Assert.Equal("undone", _r.Undo(id, T0.AddMinutes(2)).Status);
        Assert.Equal(new RegValue("Updater", RegistryValueKind.ExpandString, @"%APPDATA%\x.exe"), _reg.Get("HKCU", Sub, "Updater"));
        Assert.Null(Ledger.Verify(_t.Store));
    }

    [Fact]
    public void Crash_between_intent_and_mutation_is_reported_as_unchanged_only_because_it_was_checked()
    {
        var id = Propose();
        _reg.BeforeDelete = () => throw new InvalidOperationException("boom");
        var a = _r.Approve(id, T0.AddMinutes(1));
        Assert.Equal("failed", a.Status);
        Assert.Contains("Verified", a.Detail);
        Assert.NotNull(_reg.Get("HKCU", Sub, "Updater"));
    }

    [Fact]
    public void Crash_between_mutation_and_verify_finds_the_change_in_place()
    {
        var id = Propose();
        _reg.AfterDelete = () => throw new InvalidOperationException("boom");
        var a = _r.Approve(id, T0.AddMinutes(1));
        Assert.Equal("applied", a.Status);
        Assert.Null(_reg.Get("HKCU", Sub, "Updater"));
    }

    [Fact]
    public void Reconcile_settles_actions_left_in_flight_from_real_state()
    {
        var done = Propose();
        _reg.Values.Remove(@"HKCU\" + Sub + @"\Updater");            // mutation happened, process died before recording it
        Force(done, ActionJournal.Applying);
        Assert.Equal("applied", Assert.Single(_r.Reconcile(T0.AddMinutes(5))).Status);

        var untouched = Propose(name: "U2");                           // died after intent, before mutation
        Force(untouched, ActionJournal.Prepared);
        Assert.Equal("failed", Assert.Single(_r.Reconcile(T0.AddMinutes(6))).Status);

        var odd = Propose(name: "U3");                                 // someone changed it meanwhile: cannot tell
        _reg.Put("HKCU", Sub, "U3", "different.exe");
        Force(odd, ActionJournal.Applying);
        var r = Assert.Single(_r.Reconcile(T0.AddMinutes(7)));
        Assert.Equal("unknown", r.Status);
        Assert.DoesNotContain("nothing changed", r.Detail, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(_r.Reconcile(T0.AddMinutes(8)));                  // unknown is terminal: not re-guessed
    }

    [Fact]
    public void Reconcile_of_an_interrupted_undo_reports_what_is_really_there()
    {
        var id = Propose();
        _r.Approve(id, T0.AddMinutes(1));
        Force(id, ActionJournal.Undoing);                              // died during undo; entry still absent
        Assert.Equal("applied", Assert.Single(_r.Reconcile(T0.AddMinutes(2))).Status);
        Force(id, ActionJournal.Undoing);
        _reg.Put("HKCU", Sub, "Updater", @"C:\Users\bob\x.exe /s");   // the restore had landed
        Assert.Equal("undone", Assert.Single(_r.Reconcile(T0.AddMinutes(3))).Status);
    }

    [Theory]
    [InlineData("data")]
    [InlineData("kind")]
    [InlineData("gone")]
    public void Drift_before_apply_refuses_and_changes_nothing(string drift)
    {
        var id = Propose();
        if (drift == "data") _reg.Put("HKCU", Sub, "Updater", "evil.exe");
        if (drift == "kind") _reg.Put("HKCU", Sub, "Updater", @"C:\Users\bob\x.exe /s", RegistryValueKind.ExpandString);
        if (drift == "gone") _reg.Values.Remove(@"HKCU\" + Sub + @"\Updater");
        Assert.Equal("refused", _r.Approve(id, T0.AddMinutes(1)).Status);
        Assert.Equal(0, _reg.Deletes);
    }

    [Fact]
    public void Drift_before_undo_never_overwrites()
    {
        var id = Propose();
        _r.Approve(id, T0.AddMinutes(1));
        _reg.Put("HKCU", Sub, "Updater", "new-owner.exe");
        Assert.Equal("refused", _r.Undo(id, T0.AddMinutes(2)).Status);
        Assert.Equal(0, _reg.Sets);
        Assert.Equal("new-owner.exe", _reg.Get("HKCU", Sub, "Updater")!.Data);
    }

    [Fact]
    public void Duplicate_confirmation_is_harmless_and_unrelated_values_are_untouched()
    {
        var id = Propose();
        _r.Approve(id, T0.AddMinutes(1));
        Assert.Equal("applied", _r.Approve(id, T0.AddMinutes(2)).Status);
        Assert.Equal(1, _reg.Deletes);
        _r.Undo(id, T0.AddMinutes(3));
        Assert.Equal("undone", _r.Undo(id, T0.AddMinutes(4)).Status);
        Assert.Equal(1, _reg.Sets);
        Assert.Equal("other.exe", _reg.Get("HKCU", Sub, "Other")!.Data);
    }

    [Fact]
    public void File_action_left_applying_is_settled_from_the_files_and_other_files_stay()
    {
        var dir = Path.Combine(Path.GetTempPath(), "gf-jf-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var src = Path.Combine(dir, "a.lnk"); var bystander = Path.Combine(dir, "b.lnk");
            File.WriteAllText(src, "x"); File.WriteAllText(bystander, "y");
            var prior = System.Text.Json.JsonSerializer.Serialize(new { Path = src }, Json.Opts);
            var id = (long)_t.Store.Scalar("INSERT INTO actions(incident_id,kind,target,status,prior,preview,proposed_at) VALUES('I','quarantine_startup_file','startup:x','applying',$p,'p',$n) RETURNING id",
                null, ("$p", prior), ("$n", Store.Iso(T0)))!;
            var dest = Path.Combine(_q, id.ToString(), "a.lnk");
            Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
            File.Move(src, dest);                                      // the move happened, then the process died
            Assert.Equal("applied", Assert.Single(_r.Reconcile(T0.AddMinutes(1))).Status);
            Assert.True(File.Exists(bystander));
        }
        finally { Directory.Delete(dir, true); }
    }
}
