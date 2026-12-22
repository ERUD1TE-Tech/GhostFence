using GhostFence.Engine;

namespace GhostFence.Tests;

public class SignatureTests
{
    private static readonly string Sys = Environment.GetFolderPath(Environment.SpecialFolder.System);
    private static readonly string Dotnet = @"C:\Program Files\dotnet\dotnet.exe";

    [Fact]
    public void Catalog_signed_system_binary_is_valid_not_unsigned()
    {
        var r = Signature.Verify(Path.Combine(Sys, "cmd.exe"));
        Assert.Equal(SigStatus.Valid, r.Status);
        Assert.True(r.ViaCatalog, "expected catalog path for cmd.exe");
        Assert.Contains("Microsoft", r.Signer);
    }

    [Fact]
    public void Embedded_signature_is_valid_with_signer()
    {
        var r = Signature.Verify(Dotnet);
        Assert.Equal(SigStatus.Valid, r.Status);
        Assert.False(r.ViaCatalog);
        Assert.Contains("Microsoft", r.Signer);
    }

    [Fact]
    public void Unsigned_file_is_unsigned()
    {
        var p = Path.GetTempFileName();
        try { File.WriteAllBytes(p, new byte[4096]); Assert.Equal(SigStatus.Unsigned, Signature.Verify(p).Status); }
        finally { File.Delete(p); }
    }

    [Fact]
    public void Tampered_signed_binary_is_invalid()
    {
        var p = Path.Combine(Path.GetTempPath(), $"gf-{Guid.NewGuid():N}.exe");
        try
        {
            var b = File.ReadAllBytes(Dotnet);
            b[b.Length / 2] ^= 0xFF;
            File.WriteAllBytes(p, b);
            Assert.Equal(SigStatus.Invalid, Signature.Verify(p).Status);
        }
        finally { File.Delete(p); }
    }

    [Fact]
    public void Packaged_requires_the_real_root_and_a_package_signature_file()
    {
        var root = Path.Combine(Path.GetTempPath(), $"gf-wa-{Guid.NewGuid():N}");
        var pkg = Path.Combine(root, "Vendor.App_1.0_x64__abc");
        Directory.CreateDirectory(Path.Combine(pkg, "app"));
        try
        {
            var exe = Path.Combine(pkg, "app", "a.exe");
            Assert.False(Signature.IsPackaged(exe, root));              // no p7x yet
            File.WriteAllText(Path.Combine(pkg, "AppxSignature.p7x"), "x");
            Assert.True(Signature.IsPackaged(exe, root));
            Assert.False(Signature.IsPackaged(exe, Path.Combine(root, "other"))); // outside the root
            Assert.False(Signature.IsPackaged(Path.Combine(root, "loose.exe"), root)); // not inside a package
        }
        finally { Directory.Delete(root, true); }
    }

    [Fact]
    public void Look_alike_WindowsApps_folder_in_a_user_path_is_not_packaged()
    {
        var fake = Path.Combine(Path.GetTempPath(), $"gf-{Guid.NewGuid():N}", "WindowsApps", "Evil_1.0");
        Directory.CreateDirectory(fake);
        File.WriteAllText(Path.Combine(fake, "AppxSignature.p7x"), "x");
        var exe = Path.Combine(fake, "evil.exe");
        File.WriteAllBytes(exe, new byte[64]);
        try { Assert.Equal(SigStatus.Unsigned, Signature.Verify(exe).Status); }
        finally { Directory.Delete(Path.GetDirectoryName(Path.GetDirectoryName(fake))!, true); }
    }

    [Fact]
    public void Missing_file_is_unresolved_not_unsigned()
    {
        Assert.Equal(SigStatus.Unresolved, Signature.Verify(@"C:\definitely\not\here.exe").Status);
    }

    [Fact]
    public void Inspector_caches_until_the_file_changes()
    {
        using var t = new TempStore();
        var fi = new FileInspector(t.Store);
        var p = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(p, new byte[100]);
            var a = fi.Inspect(p)!;
            var b = fi.Inspect(p)!;
            Assert.Equal(1, fi.Computed);
            Assert.Equal(a, b);
            File.WriteAllBytes(p, new byte[101]);
            Assert.NotEqual(a.Hash, fi.Inspect(p)!.Hash);
            Assert.Equal(2, fi.Computed);
        }
        finally { File.Delete(p); }
    }

    [Fact]
    public void Inspector_ttl_forces_reverification_even_if_size_and_mtime_match()
    {
        using var t = new TempStore();
        var fi = new FileInspector(t.Store, TimeSpan.FromDays(7));
        var p = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(p, new byte[10]);
            var now = DateTime.UtcNow;
            fi.Inspect(p, now);
            fi.Inspect(p, now.AddDays(8));
            Assert.Equal(2, fi.Computed);
        }
        finally { File.Delete(p); }
    }
}

public class PathRulesTests
{
    [Fact]
    public void Quoted_unquoted_with_spaces_and_env()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"gf test {Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        var exe = Path.Combine(dir, "my app.exe");
        File.WriteAllText(exe, "x");
        try
        {
            Assert.Equal(exe, PathRules.ExtractExe($"\"{exe}\" /arg"));
            Assert.Equal(exe, PathRules.ExtractExe($"{exe} /arg one"));
            Assert.Equal(exe, PathRules.ExtractExe(exe));
            Assert.Equal(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "cmd.exe"),
                PathRules.ExtractExe("cmd.exe /c dir"), ignoreCase: true);
            Assert.Null(PathRules.ExtractExe("  "));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void Driver_style_paths_resolve_under_systemroot()
    {
        var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        Assert.Equal(Path.Combine(win, @"System32\drivers\disk.sys"), PathRules.ExtractExe(@"\SystemRoot\System32\drivers\disk.sys"));
        Assert.Equal(Path.Combine(win, @"System32\drivers\disk.sys"), PathRules.ExtractExe(@"System32\drivers\disk.sys"));
        Assert.Equal(Path.Combine(win, @"System32\drivers\disk.sys"), PathRules.ExtractExe(@"\??\" + Path.Combine(win, @"System32\drivers\disk.sys")));
    }

    [Theory]
    [InlineData(@"C:\Users\bob\AppData\Local\Temp\x.exe", true)]
    [InlineData(@"C:\ProgramData\Evil\x.exe", true)]
    [InlineData(@"C:\Windows\Temp\x.exe", true)]
    [InlineData(@"C:\Windows\System32\cmd.exe", false)]
    [InlineData(@"C:\Program Files\App\a.exe", false)]
    [InlineData(null, false)]
    public void User_writable_detection(string? path, bool expected) =>
        Assert.Equal(expected, PathRules.IsUserWritable(path));
}
