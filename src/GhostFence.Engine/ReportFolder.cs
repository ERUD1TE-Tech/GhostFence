using System.IO.Compression;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace GhostFence.Engine;

/// <summary>Where reports live, how they are written, kept and checked. Only files GhostFence names itself are ever touched.</summary>
public static class ReportFolder
{
    public const int KeepDays = 30;
    public const long CapBytes = 200L * 1024 * 1024;
    private static readonly Regex Ours = new(@"^(?:daily-\d{4}-\d{2}-\d{2}|export-\d{8}-\d{6}-\d+d)$", RegexOptions.CultureInvariant);
    private static readonly string[] Known = [.. FindingsReport.FileNames, FindingsReport.ZipName];

    public static string Dir(string dataDir) => Path.Combine(dataDir, "Reports");

    /// <summary>Creates Reports. In service mode: only SYSTEM and Administrators change it; the configured reader accounts may read (and traverse) it, nothing more.</summary>
    public static string Prepare(string dataDir, bool service, IReadOnlyList<string> readers)
    {
        var dir = Dir(dataDir);
        DataDir.RejectLinks(dir);
        var di = Directory.CreateDirectory(dir);
        if (!service) return dir;
        var sec = new DirectorySecurity();
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        const InheritanceFlags inh = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        foreach (var sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
            sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid, null), FileSystemRights.FullControl, inh, PropagationFlags.None, AccessControlType.Allow));
        foreach (var r in readers)
            sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(r), FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize, inh, PropagationFlags.None, AccessControlType.Allow));
        di.SetAccessControl(sec);
        return dir;
    }

    /// <summary>Writes the three files (and optionally a zip) into <paramref name="folder"/>; each file appears whole or not at all.</summary>
    public static void Write(string folder, ReportResult r, bool zip)
    {
        DataDir.RejectLinks(Path.GetFullPath(folder));
        Directory.CreateDirectory(folder);
        foreach (var f in r.Files)
        {
            var tmp = Path.Combine(folder, f.Name + ".tmp");
            File.WriteAllBytes(tmp, f.Bytes);
            File.Move(tmp, Path.Combine(folder, f.Name), overwrite: true);
        }
        if (!zip) return;
        var zp = Path.Combine(folder, FindingsReport.ZipName);
        using (var za = ZipFile.Open(zp + ".tmp", ZipArchiveMode.Create))
            foreach (var f in r.Files)
            {
                var e = za.CreateEntry(f.Name, CompressionLevel.Optimal);
                using var es = e.Open();
                es.Write(f.Bytes);
            }
        File.Move(zp + ".tmp", zp, overwrite: true);
    }

    public sealed record Entry(string Name, long Bytes, string Sha256);

    public static List<Entry> Describe(IEnumerable<ReportFile> files) =>
        [.. files.Select(f => new Entry(f.Name, f.Bytes.Length, Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(f.Bytes)).ToLowerInvariant()))];

    /// <summary>Problems found by re-hashing every file the manifest lists; empty = unchanged since it was written. Returns the manifest's own SHA-256 via <paramref name="manifestSha"/>.</summary>
    public static List<string> Verify(string folder, out string? manifestSha)
    {
        var problems = new List<string>();
        manifestSha = null;
        var mp = Path.Combine(folder, "manifest.json");
        if (!File.Exists(mp)) return ["manifest.json is missing."];
        var mb = File.ReadAllBytes(mp);
        manifestSha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(mb)).ToLowerInvariant();
        try
        {
            using var doc = JsonDocument.Parse(mb);
            foreach (var f in doc.RootElement.GetProperty("files").EnumerateArray())
            {
                var name = f.GetProperty("name").GetString()!;
                var p = Path.Combine(folder, Path.GetFileName(name));
                if (!File.Exists(p)) { problems.Add($"{name} is missing."); continue; }
                var b = File.ReadAllBytes(p);
                if (b.Length != f.GetProperty("bytes").GetInt64() || !string.Equals(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(b)), f.GetProperty("sha256").GetString(), StringComparison.OrdinalIgnoreCase))
                    problems.Add($"{name} does not match the manifest.");
            }
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException) { problems.Add("manifest.json is damaged."); }
        return problems;
    }

    /// <summary>Is this manifest hash recorded in the ledger by the Host that wrote it?</summary>
    public static bool InLedger(Store s, string manifestSha) =>
        (long)s.Scalar("SELECT COUNT(*) FROM audit_ledger WHERE payload LIKE 'report %' AND payload LIKE $p", null, ("$p", "%manifest_sha256=" + manifestSha + "%"))! > 0;

    private static DateTime? FolderDate(string name)
    {
        var m = Regex.Match(name, @"(\d{4})-?(\d{2})-?(\d{2})");
        return m.Success && DateTime.TryParseExact(m.Groups[1].Value + m.Groups[2].Value + m.Groups[3].Value, "yyyyMMdd", null, System.Globalization.DateTimeStyles.None, out var d) ? d : null;
    }

    /// <summary>Removes report folders older than <see cref="KeepDays"/>, then the oldest until the total fits <paramref name="cap"/> (the newest always stays). Deletes only the known file names inside folders named by GhostFence; anything else is left.</summary>
    public static int Prune(string reportsDir, DateTime localNow, long cap = CapBytes)
    {
        if (!Directory.Exists(reportsDir)) return 0;
        var dirs = Directory.GetDirectories(reportsDir).Where(d => Ours.IsMatch(Path.GetFileName(d)) && Known.Any(n => File.Exists(Path.Combine(d, n))) && !new DirectoryInfo(d).Attributes.HasFlag(FileAttributes.ReparsePoint))
            .Select(d => (Dir: d, Date: FolderDate(Path.GetFileName(d)) ?? DateTime.MaxValue)).OrderBy(x => x.Date).ThenBy(x => x.Dir, StringComparer.Ordinal).ToList();
        long Size((string Dir, DateTime Date) x) => Known.Select(n => Path.Combine(x.Dir, n)).Where(File.Exists).Sum(f => new FileInfo(f).Length);
        var removed = 0;
        void Remove((string Dir, DateTime Date) x)
        {
            foreach (var n in Known) foreach (var f in new[] { Path.Combine(x.Dir, n), Path.Combine(x.Dir, n + ".tmp") }) if (File.Exists(f)) File.Delete(f);
            try { Directory.Delete(x.Dir, false); } catch (IOException) { /* something else lives there: leave the folder */ }
            dirs.Remove(x); removed++;
        }
        foreach (var x in dirs.ToList()) if ((localNow.Date - x.Date).TotalDays > KeepDays) Remove(x);

        // The live log shares the same age limit and size cap. Only findings-YYYY-MM-DD.jsonl/.log are ever deleted (never anything else).
        var liveDir = Path.Combine(reportsDir, "live");
        var live = Directory.Exists(liveDir) && !new DirectoryInfo(liveDir).Attributes.HasFlag(FileAttributes.ReparsePoint)
            ? LiveLog.Files(liveDir).GroupBy(f => LiveLog.FileDate(f) ?? DateTime.MaxValue).OrderBy(g => g.Key).Select(g => (Date: g.Key, Paths: g.ToList())).ToList() : [];
        void RemoveLive((DateTime Date, List<string> Paths) d) { foreach (var f in d.Paths) File.Delete(f); live.Remove(d); removed++; }
        foreach (var d in live.ToList()) if (live.Count > 1 && (localNow.Date - d.Date).TotalDays > KeepDays) RemoveLive(d);
        long LiveSize() => live.Sum(d => d.Paths.Sum(f => new FileInfo(f).Length));
        while (dirs.Count + live.Count > 1 && dirs.Sum(Size) + LiveSize() > cap)
            if (live.Count > 0 && (dirs.Count == 0 || live[0].Date <= dirs[0].Date) && (live.Count > 1 || dirs.Count == 0)) RemoveLive(live[0]);
            else if (dirs.Count > 0) Remove(dirs[0]);
            else break;
        return removed;
    }
}

/// <summary>
/// Host side, called from the monitor loop (the one writer). It starts at most one low-priority background build, only when the stored revision moved and
/// at least <see cref="MinGap"/> passed, or when the local day changed. The build reads through its own read-only connection. The ledger line is appended by the loop.
/// </summary>
public sealed class ReportScheduler(string dataDir, string dbPath, DateTime started)
{
    public static readonly TimeSpan MinGap = TimeSpan.FromMinutes(5);
    private long _lastRev = -1;
    private DateTime _lastAt = started;
    private DateOnly _lastDay = DateOnly.FromDateTime(started.ToLocalTime());
    private Thread? _run;
    internal Thread? Running => _run;
    private volatile string? _pendingLine, _failure;

    public void Poll(Store store, DateTime nowUtc)
    {
        if (Interlocked.Exchange(ref _pendingLine, null) is { } line) Ledger.Append(store, line, nowUtc);
        if (Interlocked.Exchange(ref _failure, null) is { } err) Diag.Record(store, "error", "report", "generate_failed", err, nowUtc);
        if (_run is { IsAlive: true }) return;
        var rev = store.Revision;
        var day = DateOnly.FromDateTime(nowUtc.ToLocalTime());
        if (nowUtc - _lastAt < MinGap || (rev == _lastRev && day == _lastDay)) return;
        _lastAt = nowUtc;
        _run = new Thread(() => Generate(nowUtc, rev, day)) { IsBackground = true, Priority = ThreadPriority.BelowNormal, Name = "ghostfence-report" };
        _run.Start();
    }

    private void Generate(DateTime now, long rev, DateOnly day)
    {
        try
        {
            using var ro = new Store(dbPath, readOnly: true);
            var r = FindingsReport.Build(ro, now, new ReportOptions(1));
            var name = "daily-" + now.ToLocalTime().ToString("yyyy-MM-dd");
            var reports = ReportFolder.Dir(dataDir);
            ReportFolder.Write(Path.Combine(reports, name), r, zip: false);
            ReportFolder.Prune(reports, now.ToLocalTime());
            _lastRev = rev; _lastDay = day;
            _pendingLine = $"report {name} revision={rev} files={r.Files.Count} manifest_sha256={r.ManifestSha256}";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException or Microsoft.Data.Sqlite.SqliteException or OperationCanceledException)
        { _failure = $"{e.GetType().Name}: {e.Message}"; }
    }
}

/// <summary>On-demand export for the app: one at a time, redacted only, with a time limit. Writes a new folder under Reports and answers with its path and hashes.</summary>
public sealed class ReportExporter(string dataDir, Action<string>? audit = null)
{
    public static readonly TimeSpan Limit = TimeSpan.FromSeconds(20);
    public static readonly int[] AllowedDays = [1, 7, 30];
    private readonly SemaphoreSlim _one = new(1, 1);

    /// <summary>The live log's state for Settings: on or off, today's file, the last entry. Read-only.</summary>
    public object LiveStatus(Store s, DateTime now) => LiveLog.Status(dataDir, s, now);

    /// <summary>For Settings and Details: is the online file check on, and is a key saved? Whether the file exists only; the key is never opened here.</summary>
    public object HybridStatus(Store s, DateTime now) => new { online_check = Settings.Read(s, now).On(Settings.OnlineCheck), key_saved = HybridKey.Exists(dataDir) };

    public object Export(Store s, int days, DateTime now, CancellationToken ct)
    {
        if (!AllowedDays.Contains(days)) throw new IpcError("bad_request", "Choose 1, 7 or 30 days.");
        if (!_one.Wait(0)) throw new IpcError("busy", "An export is already running.");
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(Limit);
            ReportResult r;
            try { r = FindingsReport.Build(s, now, new ReportOptions(days), cts.Token); }
            catch (OperationCanceledException) { throw new IpcError("timeout", "The export took too long and was stopped."); }
            var folder = Path.Combine(ReportFolder.Dir(dataDir), $"export-{now.ToLocalTime():yyyyMMdd-HHmmss}-{days}d");
            try { ReportFolder.Write(folder, r, zip: true); ReportFolder.Prune(ReportFolder.Dir(dataDir), now.ToLocalTime()); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException) { throw new IpcError("write_failed", "The files could not be written: " + e.Message); }
            var recorded = false;
            try { audit?.Invoke($"report {Path.GetFileName(folder)} revision={s.Revision} files={r.Files.Count} manifest_sha256={r.ManifestSha256}"); recorded = audit is not null; }
            catch (Exception e) when (e is DecisionError or InvalidOperationException or TimeoutException) { /* the loop was busy: the report is still valid, its hash just is not in the ledger */ }
            return new { folder, files = ReportFolder.Describe(r.Files), manifest_sha256 = r.ManifestSha256, truncated = r.Truncated, ledger_recorded = recorded };
        }
        finally { _one.Release(); }
    }
}
