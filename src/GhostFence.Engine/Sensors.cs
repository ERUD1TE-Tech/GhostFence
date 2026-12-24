using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using Microsoft.Win32;

namespace GhostFence.Engine;

/// <summary>What one sensor did. Failures are health data, never user-facing alerts.</summary>
public sealed class SensorReport
{
    /// <summary>Items we could not even see (access denied): absence from this scan proves nothing.</summary>
    public int Hidden;
    /// <summary>Items we saw but could not hash/verify: they exist, so absence claims stay trustworthy.</summary>
    public int Uninspected;
    public string? Error;        // sensor-level failure
    public bool Complete => Hidden == 0 && Error is null;
    /// <summary>
    /// Entity-key prefixes this scan could not see because of who is signed in (F4d): absence under them proves nothing, so nothing is reported
    /// removed or resolved there. The sensor stays Complete: everything else was read, and a person who is not signed in is not an error.
    /// </summary>
    public readonly List<string> Unseen = [];
    /// <summary>Coverage in plain words, shown beside the sensor's state.</summary>
    public string? Note;
}

public interface ISensor
{
    string Name { get; }
    /// <summary>Categories this sensor is authoritative for (used to decide whether "removed" is trustworthy).</summary>
    Category[] Covers { get; }
    IEnumerable<Observation> Collect(DateTime nowUtc, SensorReport report);
}

internal static class Sensing
{
    /// <summary>Attach hash/signature from the inspector to an observation for the given exe path.</summary>
    public static Observation Enrich(Observation o, FileInspector fi, SensorReport rep)
    {
        if (o.ExecutablePath is null) return o;
        var f = fi.Inspect(o.ExecutablePath);
        if (f is null || f.Uncertain) { rep.Uninspected++; return o with { SignatureStatus = SigStatus.Unresolved.ToString() }; }
        return o with { Hash = f.Hash, Signer = f.Signer, SignatureStatus = f.Status.ToString() };
    }

}

/// <summary>Running processes: per-instance evidence (parent, user) + one Executable per distinct file.</summary>
public sealed class ProcessSensor(FileInspector fi) : ISensor
{
    public string Name => "process";
    public Category[] Covers => [Category.Executable];

    private static List<(uint Pid, uint Ppid, string Name)>? Snapshot()
    {
        var snap = Native.CreateToolhelp32Snapshot(Native.TH32CS_SNAPPROCESS, 0);
        if (snap == new IntPtr(-1)) return null;
        var procs = new List<(uint, uint, string)>();
        try
        {
            var e = new Native.PROCESSENTRY32 { dwSize = (uint)System.Runtime.InteropServices.Marshal.SizeOf<Native.PROCESSENTRY32>() };
            for (var ok = Native.Process32FirstW(snap, ref e); ok; ok = Native.Process32NextW(snap, ref e))
                procs.Add((e.th32ProcessID, e.th32ParentProcessID, e.szExeFile));
        }
        finally { Native.CloseHandle(snap); }
        return procs;
    }

    /// <summary>PID-only snapshot for cheap new-process detection (no handles opened, nothing hashed).</summary>
    public static HashSet<uint> SnapshotPids() => Snapshot()?.Select(p => p.Pid).ToHashSet() ?? [];

    public IEnumerable<Observation> Collect(DateTime now, SensorReport rep)
    {
        var procs = Snapshot();
        if (procs is null) { rep.Error = "toolhelp snapshot failed"; yield break; }

        var keys = new Dictionary<uint, (string Key, long Start)>();
        var users = new Dictionary<string, string?>();
        var exes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenKeys = new HashSet<string>();
        var inspected = new Dictionary<string, Observation>(StringComparer.OrdinalIgnoreCase);
        var instances = new List<(Observation Obs, uint Ppid, long Start)>();
        var unseen = new List<string>();   // names of what could not be looked at, for the health line

        foreach (var (pid, ppid, name) in procs)
        {
            if (pid is 0 or 4) continue; // Idle / System have no image file
            // Neither has "Secure System": it lives in the hypervisor's secure world and no account can read it. A child of the kernel
            // (pid 4) cannot be faked from user mode, so the name alone would not be enough and the parent is checked too.
            if (ppid == 4 && name == "Secure System") continue;
            var h = Native.OpenProcess(Native.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (h == IntPtr.Zero)
            {
                // ERROR_INVALID_PARAMETER: it exited after the snapshot. Gone, not hidden from us.
                if (System.Runtime.InteropServices.Marshal.GetLastWin32Error() != 87) { rep.Hidden++; unseen.Add(name); }
                continue;
            }
            try
            {
                var sb = new StringBuilder(1024);
                var size = (uint)sb.Capacity;
                var path = Native.QueryFullProcessImageNameW(h, 0, sb, ref size) ? sb.ToString() : null;
                Native.GetProcessTimes(h, out var start, out _, out _, out _);
                var key = $"proc:{pid}:{start}";
                keys[pid] = (key, start);
                var o = new Observation("process", Category.Process, "seen", key, now)
                { ExecutablePath = path, User = OwnerOf(key, h, users, seenKeys), ParentKey = null };
                instances.Add((o, ppid, start));
                if (path is null) { if (!NoImageToSee(h)) { rep.Hidden++; unseen.Add(name); } }
                else if (exes.Add(path))
                {
                    var exe = Sensing.Enrich(new Observation("process", Category.Executable, "seen",
                        "exe:" + path.ToLowerInvariant(), now) { ExecutablePath = path }, fi, rep);
                    inspected[path] = exe;
                    yield return exe;
                }
            }
            finally { Native.CloseHandle(h); }
        }

        foreach (var (o, ppid, start) in instances)
        {
            // Parent link is valid only if the parent started before the child (guards pid reuse).
            var parent = keys.TryGetValue(ppid, out var p) && p.Start <= start ? p.Key : null;
            // Same file, same scan: reuse the result already computed for its Executable entity (no second stat/lookup).
            var enriched = o.ExecutablePath is not null && inspected.TryGetValue(o.ExecutablePath, out var e)
                ? o with { Hash = e.Hash, Signer = e.Signer, SignatureStatus = e.SignatureStatus } : o;
            yield return enriched with { ParentKey = parent };
        }
        foreach (var k in _owners.Keys.Where(k => !seenKeys.Contains(k)).ToList()) _owners.Remove(k);   // exited processes
        if (unseen.Count > 0) rep.Note = "could not look at: " + string.Join(", ", unseen.Distinct().Take(6));
    }

    /// <summary>
    /// A process that opened but has no path is only a blind spot if there was a file to see. It is not when it has already exited, or when it
    /// is one of Windows' file-less processes (Registry, Memory Compression, vmmem): those answer with a bare name instead of a device path.
    /// </summary>
    private static bool NoImageToSee(IntPtr process)
    {
        if (Native.GetExitCodeProcess(process, out var code) && code != 259 /*STILL_ACTIVE*/) return true;
        var sb = new StringBuilder(1024);
        var size = (uint)sb.Capacity;
        return Native.QueryFullProcessImageNameW(process, 1 /*PROCESS_NAME_NATIVE*/, sb, ref size) && size > 0 && sb[0] != '\\';
    }

    // A process's owner cannot change, and its key includes the start time (so a reused PID is a different key):
    // resolve the token once per process instead of once per scan.
    private readonly Dictionary<string, string?> _owners = new();

    private string? OwnerOf(string key, IntPtr process, Dictionary<string, string?> sidNames, HashSet<string> seen)
    {
        seen.Add(key);
        if (_owners.TryGetValue(key, out var u)) return u;
        u = UserOf(process, sidNames);
        if (u is not null) _owners[key] = u;          // a failed lookup may be transient: retry next scan
        return u;
    }

    private static string? UserOf(IntPtr process, Dictionary<string, string?> cache)
    {
        if (!Native.OpenProcessToken(process, 8 /*TOKEN_QUERY*/, out var tok)) return null;
        try
        {
            using var id = new WindowsIdentity(tok);
            var sid = id.User?.Value;
            if (sid is null) return null;
            if (!cache.TryGetValue(sid, out var name))
            {
                try { name = id.Name; } catch (Exception e) when (e is SystemException) { name = sid; }
                cache[sid] = name;
            }
            return name;
        }
        finally { Native.CloseHandle(tok); }
    }
}

/// <summary>Services and drivers from the registry (no SCM/COM round trips).</summary>
public sealed partial class ServiceSensor(FileInspector fi) : ISensor
{
    public string Name => "service";
    public Category[] Covers => [Category.Service];

    public IEnumerable<Observation> Collect(DateTime now, SensorReport rep)
    {
        using var root = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
        if (root is null) { rep.Error = "services key unreadable"; yield break; }
        var seen = new HashSet<string>();
        foreach (var name in root.GetSubKeyNames())
        {
            Observation? o = null;
            try
            {
                using var k = root.OpenSubKey(name);
                if (k?.GetValue("Type") is not int type || k.GetValue("ImagePath") is not string image) continue;
                string? dll = null;
                using (var p = k.OpenSubKey("Parameters")) dll = p?.GetValue("ServiceDll") as string;
                var startRaw = k.GetValue("Start");
                var start = startRaw as int?;
                var startUnreadable = startRaw is not null && start is null;   // present but not a number: not the same as absent
                var objectName = k.GetValue("ObjectName") as string;
                if (IsCopyOfItsTemplate(name, type, image, dll, t =>
                    {
                        using var tk = root.OpenSubKey(t);
                        using var tp = tk?.OpenSubKey("Parameters");
                        return tk?.GetValue("ImagePath") is string ti ? (ti, tp?.GetValue("ServiceDll") as string) : null;
                    })) continue;
                // Deriving the path (probing the disk) and the evidence JSON for ~800 services dominated a rescan.
                // Identical raw values give an identical result, so reuse it for a few minutes; the file itself is
                // still re-checked every scan by Enrich, so a swapped binary is not hidden by this cache.
                var sig = $"{name}|{image}|{type}|{start}|{startUnreadable}|{objectName}|{dll}";
                seen.Add(name);
                if (_derived.TryGetValue(name, out var d) && d.Sig == sig && now - d.At < DeriveTtl) o = d.Obs with { TimestampUtc = now };
                else
                {
                    o = FromValues(name, image, type, start, objectName, dll, now, startUnreadable);
                    _derived[name] = (sig, now, o);
                }
            }
            catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException or IOException)
            { rep.Hidden++; }
            if (o is not null) yield return Sensing.Enrich(o, fi, rep);
        }
        foreach (var gone in _derived.Keys.Where(n => !seen.Contains(n)).ToList()) _derived.Remove(gone);
    }

    private static readonly TimeSpan DeriveTtl = TimeSpan.FromMinutes(5);
    private readonly Dictionary<string, (string Sig, DateTime At, Observation Obs)> _derived = new();

    /// <summary>
    /// Windows makes a copy of each per-user service (type flag 0x80, name + "_" + a hex id) at every sign-in, so two sessions mean 48 "new services"
    /// that are really 24 known ones. A copy has no ServiceDll of its own (the template holds it). It is skipped only when its template exists, runs
    /// the same image, and the copy names no DLL or the same one; a lookalike that differs (or has no template) is still seen under its own name,
    /// so the flag cannot be used to hide a service.
    /// </summary>
    public static bool IsCopyOfItsTemplate(string name, int type, string image, string? dll, Func<string, (string Image, string? Dll)?> template) =>
        (type & 0x80) != 0 && PerUserSuffix().Match(name) is { Success: true } m
        && template(name[..m.Index]) is { } t
        && t.Image.Equals(image, StringComparison.OrdinalIgnoreCase) && (dll is null || string.Equals(t.Dll, dll, StringComparison.OrdinalIgnoreCase));

    [GeneratedRegex("_[0-9a-fA-F]{4,}$")] private static partial Regex PerUserSuffix();

    /// <summary>Pure: svchost-hosted services are identified by their ServiceDll, not by svchost.exe.</summary>
    public static Observation FromValues(string name, string imagePath, int type, int? start,
        string? objectName, string? serviceDll, DateTime now, bool startUnreadable = false)
    {
        var exe = PathRules.ExtractExe(imagePath);
        var target = exe;
        if (serviceDll is not null && exe is not null
            && Path.GetFileName(exe).Equals("svchost.exe", StringComparison.OrdinalIgnoreCase))
            target = PathRules.ExtractExe(serviceDll);
        return new Observation("service", Category.Service, "seen", "svc:" + name.ToLowerInvariant(), now)
        {
            ExecutablePath = target, CommandLine = imagePath, User = objectName,
            Facts = [startUnreadable ? FpField.Unreadable("svc.start") : FpField.Of("svc.start", start), FpField.Of("svc.type", type),
                     FpField.Of("svc.account", objectName), FpField.Of("svc.dll", serviceDll)],
            RawPayload = JsonSerializer.Serialize(new { name, type, start, objectName, imagePath, serviceDll }),
        };
    }
}

/// <summary>Scheduled tasks from the Tasks XML store (needs elevation for full coverage).</summary>
public sealed class TaskSensor(FileInspector fi, string? tasksDir = null) : ISensor
{
    private readonly string _dir = tasksDir ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "Tasks");
    public string Name => "task";
    public Category[] Covers => [Category.ScheduledTask];

    public IEnumerable<Observation> Collect(DateTime now, SensorReport rep)
    {
        if (!Directory.Exists(_dir)) { rep.Error = "tasks directory missing"; yield break; }
        var opts = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.Directory };
        var seen = 0;
        foreach (var file in Directory.EnumerateFiles(_dir, "*", opts))
        {
            Observation? o = null;
            try { o = Parse(File.ReadAllText(file), Path.GetRelativePath(_dir, file), now); seen++; }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Xml.XmlException)
            { rep.Hidden++; }
            if (o is not null) yield return Sensing.Enrich(o, fi, rep);
        }
        // IgnoreInaccessible hides denied subtrees; an empty/unreadable store must not look complete.
        if (seen == 0) rep.Error = "no tasks readable (run elevated?)";
    }

    private static readonly XNamespace Ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";

    private static string? Text(XElement? e) => e is null ? null : e.Value.Trim();

    /// <summary>One trigger as text: element name, attributes and nested values, whitespace-normalised (so a re-saved identical task keeps its fingerprint).</summary>
    private static string Canon(XElement e) =>
        e.Name.LocalName + "[" + string.Join(",", e.Attributes().Where(a => !a.IsNamespaceDeclaration).OrderBy(a => a.Name.LocalName, StringComparer.Ordinal).Select(a => $"{a.Name.LocalName}={a.Value.Trim()}")) + "]"
        + (e.HasElements ? "{" + string.Join(";", e.Elements().Select(Canon)) + "}" : "=" + e.Value.Trim());

    private static FpField[] TaskFacts(XDocument doc, List<string> execs)
    {
        var principal = doc.Descendants(Ns + "Principal").FirstOrDefault();
        var settings = doc.Root?.Element(Ns + "Settings");
        var triggers = doc.Root?.Element(Ns + "Triggers");
        var actions = doc.Root?.Element(Ns + "Actions");
        return
        [
            FpField.Set("task.actions", actions is null ? null : execs),
            FpField.Set("task.triggers", triggers?.Elements().Select(Canon)),
            FpField.Of("task.userid", Text(principal?.Element(Ns + "UserId"))),
            FpField.Of("task.groupid", Text(principal?.Element(Ns + "GroupId"))),
            FpField.Of("task.logontype", Text(principal?.Element(Ns + "LogonType"))),
            FpField.Of("task.runlevel", Text(principal?.Element(Ns + "RunLevel"))),
            FpField.Of("task.enabled", Text(settings?.Element(Ns + "Enabled"))),
            FpField.Of("task.hidden", Text(settings?.Element(Ns + "Hidden"))),
        ];
    }

    /// <summary>Pure: first Exec action is the target; all actions are kept in the command line.</summary>
    public static Observation Parse(string xml, string relPath, DateTime now)
    {
        var doc = XDocument.Parse(xml);
        var execs = doc.Descendants(Ns + "Exec").Select(e =>
            $"{(string?)e.Element(Ns + "Command")} {(string?)e.Element(Ns + "Arguments")}".Trim()).ToList();
        var triggers = doc.Root?.Element(Ns + "Triggers")?.Elements().Select(t => t.Name.LocalName).ToList() ?? [];
        var principal = doc.Descendants(Ns + "Principal").FirstOrDefault();
        var user = (string?)principal?.Element(Ns + "UserId") ?? (string?)principal?.Element(Ns + "GroupId");
        return new Observation("task", Category.ScheduledTask, "seen", "task:" + relPath.ToLowerInvariant(), now)
        {
            ExecutablePath = execs.Count > 0 ? PathRules.ExtractExe(execs[0]) : null,
            CommandLine = execs.Count > 0 ? string.Join(" ; ", execs) : null,
            User = user,
            Facts = TaskFacts(doc, execs),
            RawPayload = JsonSerializer.Serialize(new { relPath, triggers, runLevel = (string?)principal?.Element(Ns + "RunLevel"), actions = execs }),
        };
    }
}

/// <summary>
/// Run/RunOnce keys and Startup folders: the classic per-logon persistence points. With <paramref name="people"/> (the service, F4d) the "current
/// user" is everyone who is signed in, read from HKEY_USERS, plus every person's Startup folder; without it (console mode) it is the current user.
/// </summary>
public sealed class AutorunSensor(FileInspector fi, UserProfiles? people = null) : ISensor
{
    /// <summary>One person cannot make the SYSTEM service read or hash an unbounded number of things: past this the rest is counted as unseen.</summary>
    internal const int MaxPerProfile = 512;

    public string Name => "autorun";
    public Category[] Covers => [Category.Autorun, Category.Startup];

    internal static readonly (RegistryKey Hive, string Name, string Sub)[] RunKeys =
    [
        (Registry.LocalMachine, "HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        (Registry.LocalMachine, "HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
        (Registry.LocalMachine, "HKLM", @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
        (Registry.CurrentUser, "HKCU", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        (Registry.CurrentUser, "HKCU", @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
        (Registry.LocalMachine, "HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
        (Registry.CurrentUser, "HKCU", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
    ];

    /// <summary>
    /// Hijack points: single registry values that Windows itself launches or loads at sign-in/process start.
    /// Not Run-key entries (nothing here is disabled by the response layer); each is reported as one entity per
    /// launched element, so appending ",evil.exe" to Userinit is a NEW entity rather than an invisible edit.
    /// </summary>
    internal static readonly (RegistryKey Hive, string Name, string Sub, string Value, char[] Split)[] HijackValues =
    [
        (Registry.LocalMachine, "HKLM", @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell", []),
        (Registry.LocalMachine, "HKLM", @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Userinit", [',']),
        (Registry.CurrentUser, "HKCU", @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell", []),
        (Registry.LocalMachine, "HKLM", @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs", [',', ' ']),
    ];

    public const string IfeoKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";

    public IEnumerable<Observation> Collect(DateTime now, SensorReport rep)
    {
        // In service mode HKCU is SYSTEM's own hive, which no sign-in ever runs: each signed-in person's is read below instead.
        foreach (var (hive, hname, sub, value, split) in HijackValues.Where(h => people is null || h.Name != "HKCU"))
        {
            using var k = hive.OpenSubKey(sub);
            if (k?.GetValue(value) is not string data) continue;
            foreach (var part in split.Length == 0 ? [data] : data.Split(split, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                if (part.Length > 0)
                    yield return Sensing.Enrich(FromHijack(hname, sub, value, part, split.Length > 0, now), fi, rep);
        }
        // Image File Execution Options: a "Debugger" value makes Windows start that program instead of the named one.
        using (var ifeo = Registry.LocalMachine.OpenSubKey(IfeoKey))
            foreach (var exe in ifeo?.GetSubKeyNames() ?? [])
            {
                var dbg = ReadDebugger(ifeo!, exe, rep);   // unreadable subkeys count as Hidden: absence proves nothing
                if (!string.IsNullOrWhiteSpace(dbg))
                    yield return Sensing.Enrich(FromHijack("HKLM", IfeoKey + "\\" + exe, "Debugger", dbg, false, now), fi, rep);
            }
        foreach (var (hive, hname, sub) in RunKeys.Where(r => people is null || r.Name != "HKCU"))
        {
            using var k = hive.OpenSubKey(sub);
            if (k is null) continue;
            foreach (var v in k.GetValueNames())
                if (k.GetValue(v) is string data)
                    yield return Sensing.Enrich(FromRun(hname, sub, v, data, now), fi, rep);
        }
        // Console mode: this user's Startup folder too. Service mode: SYSTEM's own Startup folder is never run, each person's is read below.
        var folders = people is null
            ? new[] { Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), Environment.GetFolderPath(Environment.SpecialFolder.Startup) }
            : [Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)];
        foreach (var dir in folders.Where(Directory.Exists))
            foreach (var file in Directory.EnumerateFiles(dir).Where(f => !f.EndsWith("desktop.ini", StringComparison.OrdinalIgnoreCase)))
                yield return Sensing.Enrich(FromStartupFile(file, now), fi, rep);
        if (people is null) yield break;
        foreach (var e in Entries(rep))
        {
            var hive = "HKU\\" + e.P.Sid;
            yield return Sensing.Enrich(e.Kind switch
            {
                "run" => FromRun(hive, e.Sub, e.Name, e.Data, now, e.P.Expand),
                "hijack" => FromHijack(hive, e.Sub, e.Name, e.Data, false, now, e.P.Expand),
                _ => FromStartupFile(e.Name, now, safeLinks: true, e.P.Expand),
            }, fi, rep);
        }
    }

    // ---- per person (service mode) ----

    /// <param name="Kind">run, hijack or startup. For a startup file Name is its path and Data its size and write time (so a replaced file changes the fingerprint).</param>
    private sealed record Entry(Profile P, string Kind, string Sub, string Name, string Data);

    /// <summary>
    /// What every person's persistence points hold, read without opening anything they name. A person who is not signed in contributes only their
    /// Startup folder (a hive file is never loaded, see <see cref="UserProfiles"/>); their registry keys are recorded as unseen.
    /// </summary>
    private List<Entry> Entries(SensorReport rep)
    {
        var all = new List<Entry>();
        var list = people!.List();
        foreach (var p in list)
        {
            var n = 0;
            var over = false;
            bool Room() { if (n++ < MaxPerProfile) return true; over = true; return false; }
            if (p.Loaded)
            {
                foreach (var (_, _, sub) in RunKeys.Where(r => r.Name == "HKCU"))
                    foreach (var (name, data) in Values(p, sub, null, rep))
                        if (Room()) all.Add(new(p, "run", sub, name, data));
                foreach (var (_, _, sub, value, _) in HijackValues.Where(h => h.Name == "HKCU"))
                    foreach (var (name, data) in Values(p, sub, value, rep))
                        if (Room()) all.Add(new(p, "hijack", sub, name, data));
            }
            else
            {
                var sid = p.Sid.ToLowerInvariant();
                rep.Unseen.Add($"run:hku\\{sid}\\");
                rep.Unseen.Add($"hijack:hku\\{sid}\\");
            }
            foreach (var (file, stamp) in StartupFiles(p, rep))
                if (Room()) all.Add(new(p, "startup", "", file, stamp));
            if (over) rep.Hidden++;   // more than a person can plausibly have: what was read is real, the rest was not looked at
        }
        var signedIn = list.Count(p => p.Loaded);
        rep.Note = signedIn == list.Count ? $"registry read for all {list.Count} people" : $"registry read for {signedIn} of {list.Count} people (the others are not signed in)";
        return all;
    }

    /// <summary>A key's values exactly as stored: %APPDATA% in a value is that person's, so it must not be expanded here (see <see cref="Profile.Expand"/>).</summary>
    private List<(string Name, string Data)> Values(Profile p, string sub, string? only, SensorReport rep)
    {
        var found = new List<(string, string)>();
        try
        {
            using var k = people!.Users.OpenSubKey(p.Sid + "\\" + sub);
            if (k is null) return found;
            foreach (var v in only is null ? k.GetValueNames() : [only])
                if (k.GetValue(v, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string data) found.Add((v, data));
        }
        catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException or IOException) { rep.Hidden++; }
        return found;
    }

    /// <summary>
    /// The files in a person's Startup folder. Every folder from their profile down is checked for a junction or link first: a person controls
    /// those, and following one would make this SYSTEM service list and hash a place they chose. A link is not followed, and counts as unread.
    /// (A swap between this check and the read is possible and remains: what it exposes is a file name and a hash, to people allowed to read status.)
    /// </summary>
    private static List<(string File, string Stamp)> StartupFiles(Profile p, SensorReport rep)
    {
        var found = new List<(string, string)>();
        if (p.Path is null || p.Startup is not { } dir) return found;
        try
        {
            foreach (var part in Chain(p.Path, dir))
            {
                FileAttributes a;
                try { a = File.GetAttributes(part); }
                catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException) { return found; }   // no Startup folder: nothing to read
                if ((a & FileAttributes.ReparsePoint) != 0) { rep.Hidden++; return found; }
            }
            foreach (var file in Directory.EnumerateFiles(dir))
            {
                if (file.EndsWith("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                var info = new FileInfo(file);
                if ((info.Attributes & FileAttributes.ReparsePoint) != 0) { rep.Hidden++; continue; }
                found.Add((file, $"{info.Length}|{info.LastWriteTimeUtc.Ticks}"));
            }
        }
        catch (Exception e) when (e is UnauthorizedAccessException or IOException) { rep.Hidden++; }
        return found;
    }

    /// <summary>root, then each folder below it down to <paramref name="dir"/> (which must start with root).</summary>
    private static IEnumerable<string> Chain(string root, string dir)
    {
        var at = root;
        yield return at;
        foreach (var part in dir[root.Length..].Split('\\', StringSplitOptions.RemoveEmptyEntries)) yield return at = Path.Combine(at, part);
    }

    /// <summary>
    /// A summary of what each person's persistence points say right now, who is signed in, and which Startup files exist, without opening any
    /// file they name. The Host polls it: holding a registry handle in someone's hive can delay or force the unload when they sign out, so it
    /// does not watch those keys.
    /// </summary>
    public string Fingerprint()
    {
        if (people is null) return "";
        var lines = Entries(new SensorReport()).Select(e => $"{e.Kind}|{e.P.Sid}|{e.Sub}|{e.Name}|{e.Data}").Order(StringComparer.Ordinal);
        var signedIn = people.List().Select(p => p.Sid + (p.Loaded ? "+" : "-"));
        return Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('\n', signedIn.Concat(lines)))));
    }

    public static Observation FromRun(string hive, string sub, string name, string data, DateTime now, Func<string, string>? expand = null) =>
        new("autorun", Category.Autorun, "seen", $"run:{hive}\\{sub}\\{name}".ToLowerInvariant(), now)
        {
            ExecutablePath = PathRules.ExtractExe(data, expand), CommandLine = data,
            RawPayload = JsonSerializer.Serialize(new { hive, key = sub, name, data }),
        };

    private static string? ReadDebugger(RegistryKey ifeo, string exe, SensorReport rep)
    {
        try
        {
            using var k = ifeo.OpenSubKey(exe);
            return k?.GetValue("Debugger") as string;
        }
        catch (Exception e) when (e is System.Security.SecurityException or UnauthorizedAccessException)
        {
            rep.Hidden++;
            return null;
        }
    }

    public static Observation FromHijack(string hive, string sub, string value, string element, bool multi, DateTime now, Func<string, string>? expand = null) =>
        new("autorun", Category.Autorun, "seen", $"hijack:{hive}\\{sub}\\{value}{(multi ? "#" + element : "")}".ToLowerInvariant(), now)
        {
            ExecutablePath = PathRules.ExtractExe(element, expand), CommandLine = element,
            RawPayload = JsonSerializer.Serialize(new { hive, key = sub, name = value, data = element }),
        };

    /// <param name="safeLinks">Read a .lnk from its bytes (<see cref="ShellLink"/>) instead of asking the shell to load it: for files a person other than this process's user wrote.
    /// A link whose target cannot be established consistently is reported as running the link file itself (fail closed): its hash then covers every byte of it.</param>
    public static Observation FromStartupFile(string file, DateTime now, bool safeLinks = false, Func<string, string>? expand = null)
    {
        string? target = file, args = null;
        if (file.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) && safeLinks)
        {
            if (!ShellLink.TryRead(file, expand, out target, out args) || string.IsNullOrWhiteSpace(target)) target = file;
        }
        else if (file.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
        {
            // ponytail: WScript.Shell COM (dynamic) for .lnk targets; a handful of files, so cost is fine.
            try
            {
                dynamic sh = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell")!)!;
                dynamic lnk = sh.CreateShortcut(file);
                target = string.IsNullOrWhiteSpace((string)lnk.TargetPath) ? null : (string)lnk.TargetPath;
                args = (string)lnk.Arguments;
            }
            catch (Exception e) when (e is System.Runtime.InteropServices.COMException or NullReferenceException or ArgumentNullException)
            { target = null; }
        }
        return new Observation("startup", Category.Startup, "seen", "startup:" + file.ToLowerInvariant(), now)
        {
            ExecutablePath = target, CommandLine = $"{target} {args}".Trim(),
            RawPayload = JsonSerializer.Serialize(new { file, target, args }),
        };
    }
}
