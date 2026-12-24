using System.Diagnostics;
using GhostFence.Engine;

namespace GhostFence.Tests;

/// <summary>T48 (docs/THREAT_MODEL_F4.md threat 19): a sensor must never open a path on another computer, whoever wrote the value that names it.</summary>
public sealed class RemotePathTests
{
    [Theory]
    [InlineData(@"\\server\share\x.exe")]
    [InlineData(@"//server/share/x.exe")]
    [InlineData(@"\\192.0.2.1\s\x.exe")]
    [InlineData(@"\\localhost\c$\x.exe")]
    [InlineData(@"\\host@SSL\DavWWWRoot\x.exe")]
    [InlineData(@"\\?\UNC\server\share\x.exe")]
    [InlineData(@"\\?\unc\server\share\x.exe")]
    [InlineData(@"\\.\UNC\server\share\x.exe")]
    [InlineData(@"\??\UNC\server\share\x.exe")]
    public void Paths_on_another_computer_are_remote(string path) => Assert.True(PathRules.IsRemote(path), path);

    [Theory]
    [InlineData(@"C:\Windows\System32\cmd.exe")]
    [InlineData(@"c:\windows\notepad.exe")]
    [InlineData(@"\\?\C:\Windows\x.exe")]
    [InlineData(@"\\.\C:\x")]
    [InlineData(@"\\.\pipe\name")]
    [InlineData(@"\??\C:\Windows\x.exe")]
    [InlineData(@"x.exe")]
    [InlineData(@"system32\drivers\x.sys")]
    [InlineData(@"C:")]
    [InlineData("")]
    [InlineData(null)]
    public void Local_and_odd_paths_are_not(string? path) => Assert.False(PathRules.IsRemote(path), path);

    [Fact]
    public void A_drive_letter_is_remote_exactly_when_windows_says_it_is_a_network_drive()
    {
        foreach (var d in DriveInfo.GetDrives())
            Assert.Equal(d.DriveType == DriveType.Network, PathRules.IsRemote(d.Name + "x.exe"));
    }

    [Fact]
    public void Extracting_a_program_from_a_remote_command_does_not_probe_it_and_keeps_its_first_word()
    {
        var sw = Stopwatch.StartNew();
        Assert.Equal(@"\\192.0.2.1\share\x.exe", PathRules.ExtractExe(@"\\192.0.2.1\share\x.exe /a /b"));
        Assert.Equal(@"\\192.0.2.1\share\x.exe", PathRules.ExtractExe(@"\??\UNC\192.0.2.1\share\x.exe"));
        Assert.Equal(@"\\192.0.2.1\share\my dir\x.exe", PathRules.ExtractExe("\"\\\\192.0.2.1\\share\\my dir\\x.exe\" /a"));
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5), $"took {sw.Elapsed}: a probe of an unroutable host would wait on the network");
    }

    [Fact]
    public void Inspecting_a_remote_path_returns_nothing_without_touching_it_and_the_sensor_counts_it_as_uninspected()
    {
        using var t = new TempStore();
        var fi = new FileInspector(t.Store);
        var sw = Stopwatch.StartNew();
        Assert.Null(fi.Inspect(@"\\192.0.2.1\share\x.exe"));
        Assert.Equal(0, fi.Computed);

        var rep = new SensorReport();
        var o = Sensing.Enrich(new Observation("autorun", Category.Autorun, "seen", @"run:hku\s-1\software\run\x", DateTime.UtcNow) { ExecutablePath = @"\\192.0.2.1\share\x.exe" }, fi, rep);
        Assert.Equal(1, rep.Uninspected);
        Assert.Equal("Unresolved", o.SignatureStatus);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5), $"took {sw.Elapsed}");
    }

    [Fact]
    public void A_program_on_a_share_is_notable_carries_its_own_risk_factor_and_is_not_called_user_writable()
    {
        var o = new Observation("autorun", Category.Autorun, "seen", @"run:hku\s-1\software\run\x", DateTime.UtcNow)
        { ExecutablePath = @"\\192.0.2.1\share\x.exe", SignatureStatus = "Unresolved" };
        var f = Baseline.Classify(o);
        Assert.Contains("network_path", f.Reasons);
        Assert.DoesNotContain("user_writable_path", f.Reasons);
        Assert.Equal(FindingClass.NewUserWritable, f.Class);
        Assert.True(f.Notable);
        Assert.Contains("another computer", Model.Default.Text("network_path"));
        Assert.True(Model.Default.Cfg.Risk["network_path"].Weight > 0);
    }
}
