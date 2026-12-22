using GhostFence.Engine;

namespace GhostFence.Tests;

public sealed class HijackPointTests
{
    private static readonly DateTime T0 = new(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);

    [Fact]
    public void An_appended_userinit_element_is_a_new_entity_not_an_invisible_edit()
    {
        var legit = AutorunSensor.FromHijack("HKLM", @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Userinit", @"C:\Windows\system32\userinit.exe", true, T0);
        var evil = AutorunSensor.FromHijack("HKLM", @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Userinit", @"C:\Users\bob\evil.exe", true, T0);
        Assert.NotEqual(legit.EntityKey, evil.EntityKey);
        Assert.StartsWith("hijack:", evil.EntityKey);
        Assert.Equal(evil.EntityKey, evil.EntityKey.ToLowerInvariant());
    }

    [Fact]
    public void A_hijack_point_is_flagged_even_when_its_target_is_signed_and_scored_on_it()
    {
        var o = AutorunSensor.FromHijack("HKLM", AutorunSensor.IfeoKey + @"\sethc.exe", "Debugger", @"C:\Windows\System32\cmd.exe", false, T0)
            with { SignatureStatus = "Valid" };
        var f = Baseline.Classify(o);
        Assert.Contains("hijack_point", f.Reasons);
        Assert.Contains("persistence", f.Reasons);
        Assert.True(f.Notable);
        Assert.True(Model.Default.Cfg.Risk.ContainsKey("hijack_point"));
    }

    [Fact]
    public void Ordinary_run_entries_are_not_hijack_points()
    {
        var o = AutorunSensor.FromRun("HKCU", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "x", @"C:\a\x.exe", T0);
        Assert.DoesNotContain("hijack_point", Baseline.Classify(o).Reasons);
    }

    [Fact]
    public void The_real_sensor_runs_and_reports_the_winlogon_shell_on_this_machine()
    {
        using var t = new TempStore();
        var obs = new AutorunSensor(new FileInspector(t.Store)).Collect(T0, new SensorReport()).ToList();
        Assert.Contains(obs, o => o.EntityKey.StartsWith("hijack:hklm\\software\\microsoft\\windows nt\\currentversion\\winlogon\\shell"));
    }
}
