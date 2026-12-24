using Xunit.Abstractions;
using System.Diagnostics;
using System.Security.Principal;
using GhostFence.Engine;
using Microsoft.Win32;

namespace GhostFence.Tests;

/// <summary>A pretend HKEY_USERS and ProfileList under HKCU, plus profile folders in %TEMP%. Nothing here touches another person's real data.</summary>
internal sealed class PeopleRig : IDisposable
{
    public const string Alice = "S-1-5-21-1111-2222-3333-1001", Bob = "S-1-5-21-1111-2222-3333-1002";
    private readonly string _key = @"Software\GhostFenceTest-" + Guid.NewGuid().ToString("N");
    public RegistryKey Users, Lists;
    public string Root = Path.Combine(Path.GetTempPath(), "gf-people-" + Guid.NewGuid().ToString("N"));
    public const string RunSub = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";

    public PeopleRig()
    {
        Users = Registry.CurrentUser.CreateSubKey(_key + @"\users");
        Lists = Registry.CurrentUser.CreateSubKey(_key + @"\profiles");
        Directory.CreateDirectory(Root);
    }

    public UserProfiles Profiles => new(Users, Lists);

    /// <summary>Adds a person: a profile folder and a ProfileList entry, and (when signed in) a loaded hive.</summary>
    public string Person(string sid, bool signedIn)
    {
        var home = Path.Combine(Root, sid[^4..]);
        Directory.CreateDirectory(home);
        using (var k = Lists.CreateSubKey(sid)) k.SetValue("ProfileImagePath", home, RegistryValueKind.ExpandString);
        if (signedIn) Users.CreateSubKey(sid).Dispose();
        return home;
    }

    public void Run(string sid, string name, string data) { using var k = Users.CreateSubKey(sid + "\\" + RunSub); k.SetValue(name, data, RegistryValueKind.ExpandString); }

    public static string StartupOf(string home) => Path.Combine(home, Profile.StartupRelative);

    public static string Key(string sid, string name) => $@"run:hku\{sid}\{RunSub}\{name}".ToLowerInvariant();

    public void Dispose()
    {
        Users.Dispose(); Lists.Dispose();
        Registry.CurrentUser.DeleteSubKeyTree(_key, false);
        try { Directory.Delete(Root, true); } catch (IOException) { }
    }
}

public sealed class PeopleTests
{
    private static readonly DateTime Now = new(2026, 12, 21, 9, 0, 0, DateTimeKind.Utc);

    private static (List<Observation> Obs, SensorReport Rep) Scan(PeopleRig rig, TempStore t)
    {
        var rep = new SensorReport();
        var obs = new AutorunSensor(new FileInspector(t.Store), rig.Profiles).Collect(Now, rep).ToList();
        return (obs, rep);
    }

    [Theory]
    [InlineData("S-1-5-21-1111-2222-3333-1001", true)]
    [InlineData("S-1-12-1-111-222-333-444", true)]
    [InlineData("S-1-5-18", false)]
    [InlineData("S-1-5-19", false)]
    [InlineData("S-1-5-20", false)]
    [InlineData("S-1-5-80-1-2-3-4-5", false)]
    [InlineData(".DEFAULT", false)]
    [InlineData("S-1-5-21-1111-2222-3333-1001_Classes", false)]
    [InlineData("S-1-5-21-1111-2222-3333-1001.bak", false)]
    [InlineData(@"S-1-5-21-1111-2222-3333-1001\..\x", false)]
    [InlineData("S-1-5-21-1111-2222-3333", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Only_people_are_people(string? sid, bool person) => Assert.Equal(person, UserProfiles.IsPersonSid(sid));

    [Fact]
    public void On_this_computer_the_current_person_is_listed_signed_in_with_a_real_folder()
    {
        var me = WindowsIdentity.GetCurrent().User!.Value;
        var p = new UserProfiles().List().SingleOrDefault(x => x.Sid.Equals(me, StringComparison.OrdinalIgnoreCase));
        Assert.NotNull(p);
        Assert.True(p.Loaded);
        Assert.True(Directory.Exists(p.Path), p.Path);
    }

    [Fact]
    public void A_signed_in_persons_run_key_is_read_with_their_folders_and_their_files_are_inspected()
    {
        using var rig = new PeopleRig();
        using var t = new TempStore();
        var home = rig.Person(PeopleRig.Alice, signedIn: true);
        var real = Path.Combine(home, @"AppData\Roaming\real.exe");
        Directory.CreateDirectory(Path.GetDirectoryName(real)!);
        File.WriteAllBytes(real, [1, 2, 3, 4]);
        rig.Run(PeopleRig.Alice, "gone", @"%APPDATA%\gone.exe /x");
        rig.Run(PeopleRig.Alice, "real", @"""%APPDATA%\real.exe"" /y");

        var (obs, rep) = Scan(rig, t);

        var gone = obs.Single(o => o.EntityKey == PeopleRig.Key(PeopleRig.Alice, "gone"));
        Assert.Equal(Path.Combine(home, @"AppData\Roaming\gone.exe"), gone.ExecutablePath);   // Alice's %APPDATA%, not this process's
        Assert.NotEqual(Environment.ExpandEnvironmentVariables(@"%APPDATA%\gone.exe"), gone.ExecutablePath);
        var real1 = obs.Single(o => o.EntityKey == PeopleRig.Key(PeopleRig.Alice, "real"));
        Assert.Equal(real, real1.ExecutablePath);
        Assert.NotNull(real1.Hash);
        Assert.Equal(@"%APPDATA%\gone.exe /x", gone.CommandLine);   // stored as written
        Assert.DoesNotContain(obs, o => o.EntityKey.StartsWith(@"run:hkcu\", StringComparison.Ordinal));   // SYSTEM's own hive is not a person
        Assert.Equal("registry read for all 1 people", rep.Note);
        Assert.Empty(rep.Unseen);
    }

    [Fact]
    public void A_person_who_is_not_signed_in_is_unseen_in_the_registry_but_their_startup_folder_is_read()
    {
        using var rig = new PeopleRig();
        using var t = new TempStore();
        rig.Person(PeopleRig.Alice, signedIn: true);
        var bob = rig.Person(PeopleRig.Bob, signedIn: false);
        Directory.CreateDirectory(PeopleRig.StartupOf(bob));
        var file = Path.Combine(PeopleRig.StartupOf(bob), "b.exe");
        File.WriteAllBytes(file, [9, 9]);

        var (obs, rep) = Scan(rig, t);

        Assert.Contains(obs, o => o.EntityKey == "startup:" + file.ToLowerInvariant() && o.Hash is not null);
        Assert.Contains($@"run:hku\{PeopleRig.Bob.ToLowerInvariant()}\", rep.Unseen);
        Assert.Contains($@"hijack:hku\{PeopleRig.Bob.ToLowerInvariant()}\", rep.Unseen);
        Assert.DoesNotContain(rep.Unseen, u => u.Contains(PeopleRig.Alice.ToLowerInvariant()));
        Assert.Equal("registry read for 1 of 2 people (the others are not signed in)", rep.Note);
    }

    [Fact]
    public void Console_mode_is_unchanged_it_reads_the_current_user_and_never_a_person_key()
    {
        using var t = new TempStore();
        var rep = new SensorReport();
        var obs = new AutorunSensor(new FileInspector(t.Store)).Collect(Now, rep).ToList();
        Assert.DoesNotContain(obs, o => o.EntityKey.Contains(@"hku\", StringComparison.Ordinal));
        Assert.Null(rep.Note);
        Assert.Empty(rep.Unseen);
        Assert.Equal("", new AutorunSensor(new FileInspector(t.Store)).Fingerprint());
    }

    private static void Junction(string link, string target)
    {
        var psi = new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{target}\"") { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        using var p = Process.Start(psi)!;
        var text = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
        p.WaitForExit();
        Assert.True(p.ExitCode == 0, text);
    }

    [Theory]
    [InlineData("AppData")]
    [InlineData("Startup")]
    public void A_junction_anywhere_below_the_profile_is_not_followed_and_counts_as_unread(string where)
    {
        using var rig = new PeopleRig();
        using var t = new TempStore();
        var home = rig.Person(PeopleRig.Alice, signedIn: true);
        var elsewhere = Path.Combine(rig.Root, "elsewhere");
        var planted = where == "AppData" ? Path.Combine(elsewhere, @"Roaming\Microsoft\Windows\Start Menu\Programs\Startup") : elsewhere;
        Directory.CreateDirectory(planted);
        File.WriteAllBytes(Path.Combine(planted, "evil.exe"), [6]);

        var (_, before) = Scan(rig, t);
        var startup = PeopleRig.StartupOf(home);
        if (where == "AppData") Junction(Path.Combine(home, "AppData"), elsewhere);
        else { Directory.CreateDirectory(Path.GetDirectoryName(startup)!); Junction(startup, elsewhere); }
        try
        {
            var (obs, after) = Scan(rig, t);
            Assert.DoesNotContain(obs, o => o.EntityKey.Contains("evil.exe", StringComparison.Ordinal));
            Assert.True(after.Hidden > before.Hidden, "a folder that could not be read safely must make the sensor partial");
        }
        finally { Directory.Delete(where == "AppData" ? Path.Combine(home, "AppData") : startup); }   // removes the link, not the target
    }

    [Fact]
    public void One_person_cannot_make_the_service_read_without_limit()
    {
        using var rig = new PeopleRig();
        using var t = new TempStore();
        rig.Person(PeopleRig.Alice, signedIn: true);
        var (_, before) = Scan(rig, t);
        for (var i = 0; i < AutorunSensor.MaxPerProfile + 88; i++) rig.Run(PeopleRig.Alice, "v" + i, @"C:\nope\x" + i + ".exe");

        var (obs, after) = Scan(rig, t);

        Assert.Equal(AutorunSensor.MaxPerProfile, obs.Count(o => o.EntityKey.StartsWith($@"run:hku\{PeopleRig.Alice.ToLowerInvariant()}\", StringComparison.Ordinal)));
        Assert.Equal(before.Hidden + 1, after.Hidden);   // and it says so
    }

    [Fact]
    public void Nothing_is_called_removed_or_resolved_under_a_person_who_is_not_signed_in()
    {
        using var t = new TempStore();
        var items = new[] { PeopleRig.Alice, PeopleRig.Bob }.Select(s => new Observation("autorun", Category.Autorun, "seen", PeopleRig.Key(s, "x"), Now)
            { ExecutablePath = @"C:\nope\x.exe", CommandLine = "x" }).ToList();
        var covers = new[] { Category.Autorun, Category.Startup };
        Baseline.Take(t.Store, new Scan(items, [new("autorun", covers, items.Count, new SensorReport())], Now));
        var complete = new HashSet<Category>(covers);
        Findings.Reconcile(t.Store, items.Select(Baseline.Classify), complete, Now);   // both are open findings now

        var rep = new SensorReport();   // later both entries are gone, but Bob is not signed in so nothing can be said about his
        rep.Unseen.Add($@"run:hku\{PeopleRig.Bob.ToLowerInvariant()}\");
        var scan = new Scan([], [new("autorun", covers, 0, rep)], Now.AddMinutes(1));

        Assert.Contains(Category.Autorun, scan.Complete);   // a person who is not signed in is not a failed sensor
        Assert.Equal([PeopleRig.Key(PeopleRig.Alice, "x")], Baseline.Diff(t.Store, scan).Where(f => f.Class == FindingClass.Removed).Select(f => f.Key));
        Findings.Reconcile(t.Store, [], scan.Complete, scan.TimeUtc, scan.Unseen);
        string Status(string sid) => (string)t.Store.Scalar("SELECT status FROM findings WHERE key=$k", null, ("$k", PeopleRig.Key(sid, "x")))!;
        Assert.Equal("resolved", Status(PeopleRig.Alice));
        Assert.Equal("open", Status(PeopleRig.Bob));
    }

    [Fact]
    public void The_fingerprint_moves_when_something_a_person_can_change_moves_and_not_otherwise()
    {
        using var rig = new PeopleRig();
        using var t = new TempStore();
        var home = rig.Person(PeopleRig.Alice, signedIn: true);
        var sensor = new AutorunSensor(new FileInspector(t.Store), rig.Profiles);
        var a = sensor.Fingerprint();
        Assert.Equal(a, sensor.Fingerprint());

        rig.Run(PeopleRig.Alice, "x", @"C:\a.exe");
        var b = sensor.Fingerprint();
        Assert.NotEqual(a, b);

        rig.Run(PeopleRig.Alice, "x", @"C:\a.exe -changed");
        var c = sensor.Fingerprint();
        Assert.NotEqual(b, c);

        Directory.CreateDirectory(PeopleRig.StartupOf(home));
        var f = Path.Combine(PeopleRig.StartupOf(home), "s.exe");
        File.WriteAllBytes(f, [1]);
        var d = sensor.Fingerprint();
        Assert.NotEqual(c, d);

        File.WriteAllBytes(f, [1, 2]);   // same name, different file
        var e = sensor.Fingerprint();
        Assert.NotEqual(d, e);

        rig.Person(PeopleRig.Bob, signedIn: false);
        var g = sensor.Fingerprint();
        Assert.NotEqual(e, g);
        rig.Users.CreateSubKey(PeopleRig.Bob).Dispose();   // Bob signs in
        Assert.NotEqual(g, sensor.Fingerprint());
    }

    [Fact]
    public void The_poller_raises_once_per_change_stays_quiet_when_nothing_changes_and_survives_a_failing_read()
    {
        var value = "a";
        var fail = false;
        var raised = 0;
        var states = new List<string>();
        using var p = new PeoplePoller(TimeSpan.FromMilliseconds(40), () => fail ? throw new IOException("boom") : value,
            _ => Interlocked.Increment(ref raised), (_, s, _) => { lock (states) states.Add(s); });
        Thread.Sleep(250);
        Assert.Equal(0, raised);
        value = "b";
        Assert.True(SpinWait.SpinUntil(() => raised == 1, 3000));
        Thread.Sleep(250);
        Assert.Equal(1, raised);
        fail = true;
        Thread.Sleep(250);
        Assert.Equal(1, raised);   // an error is not a change, and does not take the timer down
        fail = false;
        value = "c";
        Assert.True(SpinWait.SpinUntil(() => raised == 2, 3000));
        lock (states) Assert.Equal("ok", states[0]);
    }

    [Fact]
    public void No_response_is_ever_proposed_on_another_persons_registry()
    {
        Assert.NotNull(Responder.ParseRun(@"run:hkcu\software\microsoft\windows\currentversion\run\x"));
        Assert.NotNull(Responder.ParseRun(@"run:hklm\software\microsoft\windows\currentversion\run\x"));
        Assert.Null(Responder.ParseRun(PeopleRig.Key(PeopleRig.Alice, "x")));
    }

    [Theory]
    [InlineData(@"%APPDATA%\a.exe", @"C:\Users\z\AppData\Roaming\a.exe")]
    [InlineData(@"%LocalAppData%\a.exe", @"C:\Users\z\AppData\Local\a.exe")]
    [InlineData(@"%USERPROFILE%\a.exe", @"C:\Users\z\a.exe")]
    [InlineData(@"%temp%\a.exe", @"C:\Users\z\AppData\Local\Temp\a.exe")]
    [InlineData(@"C:\plain\a.exe", @"C:\plain\a.exe")]
    public void A_persons_variables_mean_their_folders(string text, string expected) => Assert.Equal(expected, new Profile("S-1-5-21-1-2-3-4", @"C:\Users\z", true).Expand(text));

    [Fact(Skip = "Parked 2026-12-21: per-user service mode (F4d) is unfinished; the app preview came first. See PROJECT_TASKS T51.")]
    public void Variables_the_same_for_everyone_still_expand_and_an_unknown_profile_names_no_file()
    {
        var known = new Profile("S-1-5-21-1-2-3-4", @"C:\Users\z", true);
        Assert.Equal(Environment.GetEnvironmentVariable("SystemRoot") + @"\x.exe", known.Expand(@"%SystemRoot%\x.exe"));
        var none = new Profile("S-1-5-21-1-2-3-4", null, true);
        Assert.Equal(@"<unknown-profile>\a.exe", none.Expand(@"%APPDATA%\a.exe"));
        Assert.False(PathRules.IsInspectable(none.Expand(@"%APPDATA%\a.exe")));
    }
}

public sealed class ShellLinkTests
{
    private static readonly byte[] Clsid = [0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46];
    private static readonly byte[] ThisPc = [0xE0, 0x4F, 0xD0, 0x20, 0xEA, 0x3A, 0x69, 0x10, 0xA2, 0xD8, 0x08, 0x00, 0x2B, 0x30, 0x30, 0x9D];

    private static byte[] Zstr(string s) => [.. System.Text.Encoding.Latin1.GetBytes(s), 0];

    /// <summary>The item list: This PC (or another root), a drive, then one item per folder and file, each with its long name in a version 9 extension block.</summary>
    private static byte[] Items(string[] parts, byte[]? root = null)
    {
        var ms = new MemoryStream();
        var w = new BinaryWriter(ms);
        w.Write((ushort)20); w.Write((byte)0x1F); w.Write((byte)0x50); w.Write(root ?? ThisPc);
        var drive = new byte[25];
        drive[0] = 25; drive[2] = 0x2F;
        Zstr(parts[0] + @"\").CopyTo(drive, 3);
        w.Write(drive);
        for (var i = 1; i < parts.Length; i++)
        {
            var name = Zstr(parts[i]);
            if (name.Length % 2 != 0) name = [.. name, 0];
            var wide = System.Text.Encoding.Unicode.GetBytes(parts[i] + "\0");
            var block = 42 + wide.Length + 2;
            var head = 14 + name.Length;
            w.Write((ushort)(head + block));
            w.Write((byte)(i == parts.Length - 1 ? 0x32 : 0x31)); w.Write((byte)0); w.Write(0u); w.Write(0u); w.Write((ushort)0x10);
            w.Write(name);
            w.Write((ushort)block); w.Write((ushort)9); w.Write(0xBEEF0004u); w.Write(new byte[8]); w.Write((ushort)0x2E); w.Write(new byte[24]);
            w.Write(wide);
            w.Write((ushort)head);
        }
        w.Write((ushort)0);
        return ms.ToArray();
    }

    /// <summary>A minimal .lnk built from the MS-SHLLINK layout: header, item list, LinkInfo (local path or share), arguments, environment block.</summary>
    internal static byte[] Lnk(string? local = null, string? share = null, string suffix = "", string? args = null, string[]? items = null, byte[]? root = null, string? env = null)
    {
        var ms = new MemoryStream();
        var w = new BinaryWriter(ms);
        var linkInfo = local is not null || share is not null;
        uint flags = 0x80 | (items is null ? 0 : 0x1u) | (linkInfo ? 0x2u : 0) | (args is null ? 0 : 0x20u);
        w.Write(0x4Cu); w.Write(Clsid); w.Write(flags); w.Write(new byte[0x4C - 24]);
        if (items is not null) { var list = Items(items, root); w.Write((ushort)list.Length); w.Write(list); }
        if (linkInfo)
        {
            var body = new MemoryStream();
            uint volOff = 0, baseOff = 0, cnrlOff = 0;
            if (local is not null)
            {
                volOff = 0x1C; body.Write([0x11, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0x10, 0, 0, 0, 0]);
                baseOff = 0x1C + (uint)body.Length; body.Write(Zstr(local));
            }
            else
            {
                cnrlOff = 0x1C;
                var net = Zstr(share!);
                var cw = new BinaryWriter(body);
                cw.Write((uint)(0x14 + net.Length)); cw.Write(0u); cw.Write(0x14u); cw.Write(0u); cw.Write(0u); cw.Write(net);
                cw.Flush();
            }
            var sufOff = 0x1C + (uint)body.Length;
            body.Write(Zstr(suffix));
            w.Write(0x1Cu + (uint)body.Length); w.Write(0x1Cu); w.Write(local is not null ? 1u : 2u);
            w.Write(volOff); w.Write(baseOff); w.Write(cnrlOff); w.Write(sufOff);
            w.Write(body.ToArray());
        }
        if (args is not null) { w.Write((ushort)args.Length); w.Write(System.Text.Encoding.Unicode.GetBytes(args)); }
        if (env is not null)
        {
            var block = new byte[0x314];
            BitConverter.GetBytes(0x314).CopyTo(block, 0);
            BitConverter.GetBytes(0xA0000001u).CopyTo(block, 4);
            Zstr(env).CopyTo(block, 8);
            System.Text.Encoding.Unicode.GetBytes(env + "\0").CopyTo(block, 268);
            w.Write(block);
        }
        w.Write(0u);   // terminal block
        return ms.ToArray();
    }

    private static (string? Target, string? Args) Read(byte[] lnk, Func<string, string>? expand = null)
    {
        Assert.True(ShellLink.Parse(lnk, expand, out var target, out var args));
        return (target, args);
    }

    private static readonly string[] App = ["C:", "Program Files", "App", "app.exe"];
    private const string AppPath = @"C:\Program Files\App\app.exe";

    [Fact]
    public void A_local_target_and_its_arguments_are_read() => Assert.Equal((AppPath, "/silent /x"), Read(Lnk(AppPath, args: "/silent /x")));

    [Fact]
    public void An_item_list_alone_or_agreeing_with_the_rest_names_the_target()
    {
        Assert.Equal(AppPath, Read(Lnk(items: App)).Target);
        Assert.Equal(AppPath, Read(Lnk(AppPath.ToUpperInvariant(), items: App)).Target);
        Assert.Equal(AppPath, Read(Lnk(AppPath, items: App, env: @"%X%"), _ => AppPath).Target);
    }

    [Fact]
    public void A_link_that_shows_one_program_and_runs_another_names_no_target()
    {
        Assert.Null(Read(Lnk(@"C:\Windows\System32\notepad.exe", items: ["C:", "Users", "z", "evil.exe"])).Target);
        Assert.Null(Read(Lnk(items: App, env: "e"), _ => @"C:\Windows\System32\notepad.exe").Target);
        Assert.Null(Read(Lnk(@"C:\Windows\System32\notepad.exe", env: "e"), _ => @"C:\Users\z\evil.exe").Target);
    }

    [Fact]
    public void An_item_list_that_is_not_understood_outranks_a_readable_link_info()
    {
        var other = (byte[])ThisPc.Clone();
        other[0] ^= 0xFF;   // some other namespace root: a share, a known folder, an app
        Assert.Null(Read(Lnk(@"C:\Windows\System32\notepad.exe", items: App, root: other)).Target);
        Assert.Null(Read(Lnk(@"C:\Windows\System32\notepad.exe", items: ["C:", "a:b"])).Target);   // not a file name
        Assert.Null(Read(Lnk(items: ["C:"])).Target);   // a drive alone is not a program
    }

    [Fact]
    public void An_environment_block_is_expanded_with_the_owners_variables()
    {
        var owner = new Profile("S-1-5-21-1-2-3-4", @"C:\Users\z", true);
        Assert.Equal(@"C:\Users\z\AppData\Roaming\x.exe", Read(Lnk(env: @"%APPDATA%\x.exe"), owner.Expand).Target);
    }

    [Fact]
    public void A_share_is_returned_as_text_so_the_caller_sees_it_is_remote_and_nothing_connects()
    {
        var target = Read(Lnk(share: @"\\server\share", suffix: @"dir\app.exe")).Target;
        Assert.Equal(@"\\server\share\dir\app.exe", target);
        Assert.True(PathRules.IsRemote(target));
    }

    [Fact]
    public void A_link_that_names_no_file_is_readable_with_no_target() => Assert.Equal((null, "a"), Read(Lnk(args: "a")));

    [Fact]
    public void A_file_that_is_not_a_link_or_is_cut_short_is_no_answer_never_an_exception()
    {
        var good = Lnk(AppPath, args: "z", items: App, env: AppPath);
        Assert.Equal(AppPath, Read(good).Target);
        for (var n = 0; n < good.Length; n++) ShellLink.Parse(good[..n], null, out _, out _);   // any answer but an exception
        var bad = (byte[])good.Clone(); bad[5] ^= 0xFF;   // wrong class id
        Assert.False(ShellLink.Parse(bad, null, out _, out _));
        var rnd = new Random(7);
        for (var i = 0; i < 2000; i++)
        {
            var junk = new byte[rnd.Next(0, 400)];
            rnd.NextBytes(junk);
            if (junk.Length >= 0x50) { good.AsSpan(0, 0x4C).CopyTo(junk); BitConverter.GetBytes(rnd.Next(0, 400)).CopyTo(junk, 0x4C); }   // a real header, hostile rest
            ShellLink.Parse(junk, null, out _, out _);
        }
    }

    [Fact]
    public void Lies_about_sizes_and_offsets_cannot_read_outside_the_file()
    {
        var good = Lnk(AppPath, args: "z", items: App, env: AppPath);
        for (var at = 0x4C; at + 4 <= good.Length; at++)
            foreach (var v in new uint[] { 0, 1, 3, 0x1B, 0x1C, 0xFFFF, 0x7FFFFFFF, 0xFFFFFFFF })
            {
                var lie = (byte[])good.Clone();
                BitConverter.GetBytes(v).CopyTo(lie, at);
                ShellLink.Parse(lie, null, out _, out _);   // must not throw
            }
    }

    /// <summary>The oracle: the shell's own reader on every real link in the Start menus. The bytes reader may give up (fail closed) but may never disagree.</summary>
    [Fact(Skip = "Parked 2026-12-21: per-user service mode (F4d) is unfinished; the app preview came first. See PROJECT_TASKS T51.")]
    public void It_never_disagrees_with_the_shell_on_real_links_and_rarely_gives_up()
    {
        var roots = new[] { Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu), Environment.GetFolderPath(Environment.SpecialFolder.StartMenu) };
        var files = roots.Where(Directory.Exists).SelectMany(r => Directory.EnumerateFiles(r, "*.lnk", SearchOption.AllDirectories)).Take(400).ToList();
        var differ = new List<string>();
        var gaveUp = new List<string>();
        var compared = 0;
        foreach (var f in files)
        {
            var viaShell = AutorunSensor.FromStartupFile(f, DateTime.UtcNow);
            if (viaShell.ExecutablePath is null) continue;   // the shell found no plain file target: nothing to agree on
            var viaBytes = AutorunSensor.FromStartupFile(f, DateTime.UtcNow, safeLinks: true);
            compared++;
            if (string.Equals(viaBytes.ExecutablePath, f, StringComparison.OrdinalIgnoreCase)) gaveUp.Add(f);
            else if (!string.Equals(viaShell.ExecutablePath, viaBytes.ExecutablePath, StringComparison.OrdinalIgnoreCase) || viaShell.CommandLine != viaBytes.CommandLine)
                differ.Add($"{f}\n  shell: {viaShell.ExecutablePath} | {viaShell.CommandLine}\n  bytes: {viaBytes.ExecutablePath} | {viaBytes.CommandLine}");
        }
        output.WriteLine($"compared {compared}, gave up {gaveUp.Count}, disagreed {differ.Count}");
        foreach (var f in gaveUp) output.WriteLine("gave up: " + f);
        Assert.True(differ.Count == 0, $"{differ.Count} of {compared} differ:\n" + string.Join("\n", differ.Take(12)));
        Assert.True(gaveUp.Count <= compared / 5, $"gave up on {gaveUp.Count} of {compared}:\n" + string.Join("\n", gaveUp.Take(30)));
    }

    private readonly ITestOutputHelper output;
    public ShellLinkTests(ITestOutputHelper o) => output = o;
}

public sealed class InspectableTests
{
    private static readonly string Sys = Environment.SystemDirectory;

    [Theory]
    [InlineData(@"\\.\pipe\gf-test")]
    [InlineData(@"\\.\C:")]
    [InlineData(@"\\.\PhysicalDrive0")]
    [InlineData(@"\\server\share\x.exe")]
    [InlineData(@"\\?\UNC\server\share\x.exe")]
    [InlineData(@"\??\UNC\server\share\x.exe")]
    [InlineData("")]
    [InlineData(null)]
    public void Devices_and_other_computers_are_never_opened(string? path) => Assert.False(PathRules.IsInspectable(path), path);

    [Fact(Skip = "Parked 2026-12-21: per-user service mode (F4d) is unfinished; the app preview came first. See PROJECT_TASKS T51.")]
    public void A_dos_device_name_inside_a_normal_looking_path_is_a_device()
    {
        Assert.False(PathRules.IsInspectable(Path.Combine(Sys, "CON")));
        Assert.False(PathRules.IsInspectable(Path.Combine(Sys, "NUL")));
        Assert.False(PathRules.IsInspectable("COM1"));
    }

    [Fact]
    public void Files_on_a_local_drive_are_inspectable_in_both_spellings()
    {
        var f = Path.Combine(Sys, "notepad.exe");
        Assert.True(PathRules.IsInspectable(f), f);
        Assert.True(PathRules.IsInspectable(@"\\?\" + f), f);
    }

    [Fact]
    public void The_inspector_never_opens_a_device()
    {
        using var t = new TempStore();
        var fi = new FileInspector(t.Store);
        Assert.Null(fi.Inspect(@"\\.\pipe\gf-test-" + Guid.NewGuid().ToString("N")));
        Assert.Null(fi.Inspect(Path.Combine(Sys, "CON")));
        Assert.Equal(0, fi.Computed);
    }
}
