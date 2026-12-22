using GhostFence.Engine;

namespace GhostFence.Tests;

public class SelfFilesTests
{
    private static Observation Exe(string path, string hash) =>
        new("process", Category.Executable, "seen", "exe:" + path.ToLowerInvariant(), DateTime.UtcNow) { ExecutablePath = path, Hash = hash };

    private static string Dir(out string exe, string content = "a")
    {
        var d = Path.Combine(Path.GetTempPath(), "gf-self-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(d);
        exe = Path.Combine(d, "GhostFence.App.exe"); File.WriteAllText(exe, content);
        return d;
    }

    [Fact]
    public void A_recorded_file_with_the_same_bytes_in_an_admin_only_place_is_recognised_and_one_flipped_byte_is_not()
    {
        using var t = new TempStore();
        var d = Dir(out var exe);
        try
        {
            Assert.Equal(1, SelfFiles.Set(t.Store, d, DateTime.UtcNow, _ => true));
            var rows = SelfFiles.Load(t.Store);
            var sha = rows[exe.ToLowerInvariant()];
            Assert.True(SelfFiles.Recognises(rows, Exe(exe.ToUpperInvariant(), sha), _ => true));
            Assert.False(SelfFiles.Recognises(rows, Exe(exe, "00" + sha[2..]), _ => true));          // changed bytes
            Assert.False(SelfFiles.Recognises(rows, Exe(exe, sha), _ => false));                       // place not admin-only
            Assert.False(SelfFiles.Recognises(rows, Exe(Path.Combine(d, "other", "GhostFence.App.exe"), sha), _ => true));   // same name, other path
            Assert.Null(Ledger.Verify(t.Store));
        }
        finally { Directory.Delete(d, true); }
    }

    [Fact]
    public void Set_refuses_a_folder_others_can_write_and_an_empty_table_recognises_nothing()
    {
        using var t = new TempStore();
        var d = Dir(out var exe);
        try
        {
            Assert.Throws<InvalidOperationException>(() => SelfFiles.Set(t.Store, d, DateTime.UtcNow, _ => false));
            Assert.Empty(SelfFiles.Load(t.Store));
            Assert.False(SelfFiles.Recognises(SelfFiles.Load(t.Store), Exe(exe, "x"), _ => true));
        }
        finally { Directory.Delete(d, true); }
    }
}
