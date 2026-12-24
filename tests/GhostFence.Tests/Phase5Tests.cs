using GhostFence.Engine;
using Microsoft.Win32;

namespace GhostFence.Tests;

/// <summary>Registry tests run against a throwaway HKCU subtree; nothing here touches the real Run keys.</summary>
public sealed class ResponseTests : IDisposable
{
    private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);
    private const string RunSub = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    // A unique top-level key per instance: another test class deletes the shared "Software\GhostFenceTest" parent in parallel.
    private readonly string _scratch = @"Software\GhostFenceResp-" + Guid.NewGuid().ToString("N");
    private readonly RegistryKey _root;
    private readonly TempStore _t = new();
    private readonly string _quarantine = Path.Combine(Path.GetTempPath(), "gf-q-" + Guid.NewGuid().ToString("N"));
    private readonly Responder _r;

    public ResponseTests()
    {
        _root = Registry.CurrentUser.CreateSubKey(_scratch);
        _r = new Responder(_t.Store, _root, _root, _quarantine);
    }

    public void Dispose()
    {
        _root.Dispose();
        Registry.CurrentUser.DeleteSubKeyTree(_scratch, throwOnMissingSubKey: false);
        _t.Dispose();
        if (Directory.Exists(_quarantine)) Directory.Delete(_quarantine, true);
    }

    private void SetRun(string name, string data, RegistryValueKind kind = RegistryValueKind.String)
    {
        using var k = _root.CreateSubKey(RunSub);
        k.SetValue(name, data, kind);
    }

    private object? GetRun(string name)
    {
        using var k = _root.OpenSubKey(RunSub);
        return k?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
    }

    private static Member Run(string name, string? sig = "Unsigned", string target = @"C:\Users\bob\x.exe") =>
        new($@"run:hkcu\{RunSub}\{name}".ToLowerInvariant(), "finding", "Autorun", "NewUnsigned", target, T0.ToString("O"), [], [], sig);

    private static Incident Inc(params Member[] m) =>
        new("I-TEST", "High", 70, 0.7, "t", T0.ToString("O"), T0.ToString("O"), [.. m], [], [], [], [], [], false);

    [Fact]
    public void Proposing_changes_nothing_and_previews_exactly_what_would_happen()
    {
        SetRun("Updater", @"C:\Users\bob\x.exe /s");
        var a = Assert.Single(_r.Propose(Inc(Run("updater")), T0));
        Assert.Equal("proposed", a.Status);
        Assert.Contains("Updater", a.Preview);          // real casing recovered from the registry
        Assert.Contains(@"C:\Users\bob\x.exe /s", a.Preview);
        Assert.Equal(@"C:\Users\bob\x.exe /s", GetRun("Updater"));
        Assert.Empty(_r.Propose(Inc(Run("updater")), T0)); // no duplicate proposals for the same target
    }

    [Fact]
    public void Approve_removes_the_entry_verifies_it_and_undo_restores_it_exactly()
    {
        SetRun("Updater", @"%APPDATA%\x.exe", RegistryValueKind.ExpandString);
        var a = Assert.Single(_r.Propose(Inc(Run("updater")), T0));

        Assert.Equal("applied", _r.Approve(a.Id, T0.AddMinutes(1)).Status);
        Assert.Null(GetRun("Updater"));

        Assert.Equal("undone", _r.Undo(a.Id, T0.AddMinutes(2)).Status);
        Assert.Equal(@"%APPDATA%\x.exe", GetRun("Updater"));               // unexpanded data preserved
        using var k = _root.OpenSubKey(RunSub)!;
        Assert.Equal(RegistryValueKind.ExpandString, k.GetValueKind("Updater"));

        Assert.Null(Ledger.Verify(_t.Store));                              // proposed, applying(prior state), applied, undone
        Assert.Equal(1, (long)_t.Store.Scalar("SELECT COUNT(*) FROM audit_ledger WHERE payload LIKE 'action % applying%prior=%'")!);
    }

    [Fact]
    public void A_changed_entry_is_refused_not_overwritten()
    {
        SetRun("Updater", @"C:\Users\bob\x.exe");
        var a = Assert.Single(_r.Propose(Inc(Run("updater")), T0));
        SetRun("Updater", @"C:\Users\bob\y.exe");                          // state drifted after the proposal
        var done = _r.Approve(a.Id, T0.AddMinutes(1));
        Assert.Equal("refused", done.Status);
        Assert.Equal(@"C:\Users\bob\y.exe", GetRun("Updater"));
    }

    [Fact]
    public void Old_proposals_expire_and_approving_twice_does_nothing()
    {
        SetRun("Updater", @"C:\Users\bob\x.exe");
        var a = Assert.Single(_r.Propose(Inc(Run("updater")), T0));
        Assert.Equal("expired", _r.Approve(a.Id, T0.AddHours(25)).Status);
        Assert.NotNull(GetRun("Updater"));

        var b = Assert.Single(_r.Propose(Inc(Run("updater")), T0.AddHours(26)));
        Assert.Equal("applied", _r.Approve(b.Id, T0.AddHours(26)).Status);
        Assert.Equal("applied", _r.Approve(b.Id, T0.AddHours(26)).Status); // idempotent
        Assert.Equal("undone", _r.Undo(b.Id, T0.AddHours(27)).Status);
        Assert.Equal("undone", _r.Undo(b.Id, T0.AddHours(27)).Status);
    }

    [Fact]
    public void Undo_never_overwrites_an_entry_that_has_since_been_recreated()
    {
        SetRun("Updater", @"C:\Users\bob\x.exe");
        var a = Assert.Single(_r.Propose(Inc(Run("updater")), T0));
        _r.Approve(a.Id, T0);
        SetRun("Updater", @"C:\other.exe");
        Assert.Equal("refused", _r.Undo(a.Id, T0).Status);
        Assert.Equal(@"C:\other.exe", GetRun("Updater"));
    }

    [Fact]
    public void Signed_windows_components_and_unknown_keys_are_never_offered()
    {
        var win = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "ok.exe");
        SetRun("Ok", win);
        Assert.Empty(_r.Propose(Inc(Run("ok", "Valid", win)), T0));
        // A key that is not one of the known Run locations (or a bogus one) is ignored, whatever the database says.
        var bogus = new Member(@"run:hkcu\software\evil\name", "finding", "Autorun", "x", "x", T0.ToString("O"), [], [], "Unsigned");
        var traversal = new Member(@"startup:c:\windows\system32\config\sam", "finding", "Startup", "x", "x", T0.ToString("O"), [], [], "Unsigned");
        Assert.Empty(_r.Propose(Inc(bogus, traversal), T0));
    }

    [Fact]
    public void Startup_item_is_quarantined_and_restored_but_only_from_a_real_startup_folder()
    {
        var dir = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
        if (!Directory.Exists(dir)) return;                                 // nothing to test against on this machine
        var file = Path.Combine(dir, $"gf-test-{Guid.NewGuid():N}.txt");
        File.WriteAllText(file, "x");
        try
        {
            var m = new Member("startup:" + file.ToLowerInvariant(), "finding", "Startup", "NewUnsigned", file, T0.ToString("O"), [], [], "Unsigned");
            var a = Assert.Single(_r.Propose(Inc(m), T0));
            Assert.True(File.Exists(file));                                 // proposing moved nothing
            Assert.Equal("applied", _r.Approve(a.Id, T0).Status);
            Assert.False(File.Exists(file));
            Assert.Equal("undone", _r.Undo(a.Id, T0).Status);
            Assert.Equal("x", File.ReadAllText(file));
        }
        finally { File.Delete(file); }
    }

    private long InsertAction(string kind, string status)
    {
        return (long)_t.Store.Scalar("""
            INSERT INTO actions(incident_id,kind,target,status,prior,preview,proposed_at)
            VALUES('I-TEST',$k,'t',$s,'{}','p',$n) RETURNING id
            """, null, ("$k", kind), ("$s", status), ("$n", Store.Iso(T0)))!;
    }

    [Fact]
    public void Unknown_action_kind_is_refused_at_apply_and_at_undo()
    {
        var x = InsertAction("x", "proposed");
        var done = _r.Approve(x, T0.AddMinutes(1));
        Assert.Equal("refused", done.Status);
        Assert.Contains("Unknown action kind", done.Detail);
        var y = InsertAction("x", "applied");
        Assert.Equal("refused", _r.Undo(y, T0.AddMinutes(1)).Status);
    }

    [Fact]
    public void A_startup_file_replaced_between_preview_and_apply_is_refused()
    {
        var dir = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
        if (!Directory.Exists(dir)) return;
        var file = Path.Combine(dir, $"gf-test-{Guid.NewGuid():N}.txt");
        File.WriteAllText(file, "x");
        try
        {
            var m = new Member("startup:" + file.ToLowerInvariant(), "finding", "Startup", "NewUnsigned", file, T0.ToString("O"), [], [], "Unsigned");
            var a = Assert.Single(_r.Propose(Inc(m), T0));
            var stamp = File.GetLastWriteTimeUtc(file);
            File.WriteAllText(file, "y");                                   // same size, same timestamp: only the hash differs
            File.SetLastWriteTimeUtc(file, stamp);
            Assert.Equal("refused", _r.Approve(a.Id, T0).Status);
            Assert.True(File.Exists(file));
        }
        finally { File.Delete(file); }
    }

    [Fact]
    public void Unknown_action_is_an_error_and_schema_is_v5()
    {
        Assert.Throws<KeyNotFoundException>(() => _r.Approve(999, T0));
        Assert.True(_t.Store.SchemaVersion >= 5);
    }
}
