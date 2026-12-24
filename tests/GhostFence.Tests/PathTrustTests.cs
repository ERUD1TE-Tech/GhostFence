using System.Diagnostics;

namespace GhostFence.Tests;

/// <summary>PathTrust (docs/DESIGN.md 9o): fake descriptors for every rule, plus real Windows paths so the check is not only tested against itself.</summary>
public class PathTrustTests
{
    private const string Sys = PathTrust.SystemSid, Adm = PathTrust.AdministratorsSid, Ti = PathTrust.TrustedInstallerSid, Users = "S-1-5-32-545", Auth = "S-1-5-11";
    private const int Read = 0x1200A9, Modify = 0x1301BF, Full = 0x1F01FF, AppendOnly = 0x4, DeleteChildBit = 0x40;

    private sealed class Fake : IFileSecurityReader
    {
        public Dictionary<string, ObjectSecurity> Sec = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, string> Final = new(StringComparer.OrdinalIgnoreCase);
        public string? FinalPath(string path) => Final.TryGetValue(path, out var f) ? f : path;
        public ObjectSecurity? Read(string path) => Sec.TryGetValue(path, out var s) ? s : null;
        public Fake Set(string path, string owner, params Ace[] aces) { Sec[path] = new ObjectSecurity(owner, aces); return this; }
    }

    private static Ace A(string sid, int mask, bool inheritOnly = false) => new(sid, mask, inheritOnly);

    /// <summary>C:\ -> C:\Program Files -> C:\Program Files\GhostFence -> the exe, in the shape of a default Windows install.</summary>
    private static Fake Good()
    {
        var f = new Fake();
        f.Set(@"C:\", Sys, A(Sys, Full), A(Adm, Full), A(Users, Read), A(Auth, AppendOnly), A(Auth, Modify, inheritOnly: true));
        f.Set(@"C:\Program Files", Ti, A(Ti, Full), A(Sys, Full), A(Adm, Full), A(Users, Read), A(PathTrust.CreatorOwnerSid, Full, inheritOnly: true));
        f.Set(@"C:\Program Files\GhostFence", Adm, A(Sys, Full), A(Adm, Full), A(Users, Read));
        f.Set(@"C:\Program Files\GhostFence\ghostfence-ui.exe", Adm, A(Sys, Full), A(Adm, Full), A(Users, Read));
        return f;
    }

    private const string Exe = @"C:\Program Files\GhostFence\ghostfence-ui.exe";

    [Fact]
    public void Default_install_shape_passes()
    {
        Assert.True(PathTrust.IsAdminOnly(Exe, Good(), out var why), why);
    }

    [Fact]
    public void A_null_dacl_is_rejected()
    {
        // Measured 2026-12-24: .NET reports a null DACL as one Allow rule for Everyone (S-1-1-0) with every right (0xFFFFFFFF).
        var f = Good().Set(Exe, Adm, A("S-1-1-0", unchecked((int)0xFFFFFFFF)));
        Assert.False(PathTrust.IsAdminOnly(Exe, f, out var why));
        Assert.StartsWith("file:", why);
    }

    [Fact]
    public void A_file_writable_by_users_fails()
    {
        var f = Good().Set(Exe, Adm, A(Sys, Full), A(Adm, Full), A(Users, 0x2));
        Assert.False(PathTrust.IsAdminOnly(Exe, f, out var why));
        Assert.StartsWith("file:", why);
    }

    [Theory]
    [InlineData(0x2)]       // add file: a planted DLL beside the exe
    [InlineData(0x4)]       // add subdirectory
    [InlineData(0x40)]      // delete child: replace the exe by name
    [InlineData(0x10000)]   // delete
    [InlineData(0x40000)]   // change permissions
    [InlineData(0x80000)]   // take ownership
    [InlineData(0x40000000)] // generic write
    public void The_install_directory_must_not_be_changeable_by_others(int mask)
    {
        var f = Good().Set(@"C:\Program Files\GhostFence", Adm, A(Sys, Full), A(Adm, Full), A(Users, mask));
        Assert.False(PathTrust.IsAdminOnly(Exe, f, out var why));
        Assert.Contains("install directory", why);
    }

    [Fact]
    public void Modify_for_users_on_the_install_directory_fails_but_read_and_execute_passes()
    {
        var bad = Good().Set(@"C:\Program Files\GhostFence", Adm, A(Adm, Full), A(Users, Modify));
        Assert.False(PathTrust.IsAdminOnly(Exe, bad, out _));
        Assert.True(PathTrust.IsAdminOnly(Exe, Good(), out _));
    }

    [Theory]
    [InlineData(DeleteChildBit, false)]   // could delete or rename the directory below
    [InlineData(0x10000, false)]
    [InlineData(0x40000, false)]
    [InlineData(0x80000, false)]
    [InlineData(AppendOnly, true)]        // "create folders" on C:\ cannot replace an existing child
    [InlineData(0x2, true)]               // adding a file higher up cannot replace the install directory
    public void Higher_directories_only_matter_for_replacing_the_directory_below(int mask, bool passes)
    {
        var f = Good().Set(@"C:\Program Files", Ti, A(Ti, Full), A(Sys, Full), A(Adm, Full), A(Users, mask));
        Assert.Equal(passes, PathTrust.IsAdminOnly(Exe, f, out _));
    }

    [Fact]
    public void Inherit_only_entries_do_not_apply_to_the_object_itself()
    {
        var f = Good().Set(@"C:\Program Files\GhostFence", Adm, A(Adm, Full), A(Users, Full, inheritOnly: true));
        Assert.True(PathTrust.IsAdminOnly(Exe, f, out var why), why);
    }

    [Fact]
    public void An_owner_that_is_not_an_administrator_fails_even_with_clean_entries()
    {
        var f = Good().Set(Exe, "S-1-5-21-1-2-3-1001", A(Sys, Full), A(Adm, Full));
        Assert.False(PathTrust.IsAdminOnly(Exe, f, out var why));
        Assert.Contains("owned by", why);
    }

    [Fact]
    public void A_link_or_short_name_anywhere_in_the_path_fails()
    {
        var f = Good();
        f.Final[Exe] = @"C:\Users\Alice\AppData\Local\Evil\ghostfence-ui.exe";   // Windows says the real file is elsewhere
        Assert.False(PathTrust.IsAdminOnly(Exe, f, out var why));
        Assert.Contains("link", why);
        Assert.False(PathTrust.IsAdminOnly(Exe, new Fake(), out _), "unknown to the reader is not trusted");
    }

    [Fact]
    public void Unresolvable_unreadable_and_malformed_paths_fail_closed()
    {
        var f = Good();
        f.Final[Exe] = null!;
        Assert.False(PathTrust.IsAdminOnly(Exe, new NullFinal(Good()), out _));
        f = Good(); f.Sec.Remove(@"C:\Program Files");
        Assert.False(PathTrust.IsAdminOnly(Exe, f, out var why));
        Assert.Contains("directory C:\\Program Files", why);
        Assert.False(PathTrust.IsAdminOnly("bad\0path", Good(), out _));
    }

    private sealed class NullFinal(Fake inner) : IFileSecurityReader
    {
        public string? FinalPath(string path) => null;
        public ObjectSecurity? Read(string path) => inner.Read(path);
    }

    // ---- real Windows ----

    [Fact]
    public void A_real_system_binary_is_admin_only()
    {
        var notepad = Path.Combine(Environment.SystemDirectory, "notepad.exe");
        Assert.True(File.Exists(notepad));
        Assert.True(PathTrust.IsAdminOnly(notepad, out var why), why);
    }

    [Fact]
    public void A_real_file_in_the_users_temp_folder_is_not()
    {
        var f = Path.Combine(Path.GetTempPath(), "gf-pathtrust-" + Guid.NewGuid().ToString("N") + ".exe");
        File.WriteAllText(f, "x");
        try { Assert.False(PathTrust.IsAdminOnly(f, out _)); }
        finally { File.Delete(f); }
    }

    [Fact]
    public void A_real_junction_to_a_system_directory_is_refused()
    {
        var link = Path.Combine(Path.GetTempPath(), "gf-junction-" + Guid.NewGuid().ToString("N"));
        var psi = new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{Environment.SystemDirectory}\"") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true };
        using (var p = Process.Start(psi)!) { p.WaitForExit(); Assert.Equal(0, p.ExitCode); }
        try
        {
            var viaLink = Path.Combine(link, "notepad.exe");
            Assert.True(File.Exists(viaLink));
            Assert.False(PathTrust.IsAdminOnly(viaLink, out var why));
            Assert.Contains("link", why);
        }
        finally { Directory.Delete(link); }   // removes the junction, not its target
    }

    [Fact]
    public void A_missing_real_file_is_refused()
    {
        Assert.False(PathTrust.IsAdminOnly(Path.Combine(Environment.SystemDirectory, "no-such-file-" + Guid.NewGuid().ToString("N") + ".exe"), out _));
    }
}
