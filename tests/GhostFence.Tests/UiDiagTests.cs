using GhostFence.Client;
using GhostFence.Engine;

namespace GhostFence.Tests;

/// <summary>F2: the UI's local diagnostics log and its merge into the weekly report.</summary>
public sealed class UiDiagTests
{
    private static string TempDir() { var d = Path.Combine(Path.GetTempPath(), "gf-uidiag-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(d); return d; }

    [Fact]
    public void Events_are_written_capped_and_summarised_without_alert_content()
    {
        var dir = TempDir();
        try
        {
            var path = Path.Combine(dir, "ui-diag-tray.jsonl");
            var now = new DateTime(2026, 12, 20, 10, 0, 0, DateTimeKind.Utc);
            Assert.True(DiagLog.Write(path, "tray", "reconnect", "took 3 s", now));
            Assert.True(DiagLog.Write(path, "tray", "reconnect", null, now.AddMinutes(1)));
            Assert.True(DiagLog.Write(path, "window", "uac_cancelled", "bad‮name\n" + new string('x', 1000), now.AddMinutes(2)));
            File.AppendAllText(path, "this line is not json\n{\"ts\":1}\n");                 // foreign and half-written lines are skipped
            var text = Diag.UiSection(dir, now.AddHours(-1));
            Assert.Contains("tray: reconnect  x2", text);
            Assert.Contains("window: uac_cancelled  x1", text);
            Assert.DoesNotContain("‮", text);
            Assert.True(File.ReadLines(path).First(l => l.Contains("uac_cancelled")).Length < 600);   // the detail was capped
            Assert.Contains("no events", Diag.UiSection(dir, now.AddDays(1)));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void The_log_rolls_at_the_cap_and_never_throws_on_a_bad_path()
    {
        var dir = TempDir();
        try
        {
            var path = Path.Combine(dir, "ui-diag-window.jsonl");
            File.WriteAllText(path, new string('x', DiagLog.MaxBytes + 10));
            Assert.True(DiagLog.Write(path, "window", "opened"));
            Assert.True(File.Exists(path + ".1"));
            Assert.True(new FileInfo(path).Length < 1000);
            Assert.False(DiagLog.Write(Path.Combine(dir, "nul\0name", "x.jsonl"), "window", "opened"));
            Assert.False(DiagLog.Write(path + "\0", "window", "opened"));
            Assert.Contains("none found", Diag.UiSection(Path.Combine(dir, "missing"), DateTime.UtcNow.AddDays(-1)));
        }
        finally { Directory.Delete(dir, true); }
    }
}
