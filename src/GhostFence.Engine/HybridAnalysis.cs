using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using GhostFence.Safety;

namespace GhostFence.Engine;

/// <summary>
/// The owner's Hybrid Analysis API key (docs/rnd/HYBRID_ANALYSIS.md). Stored only as a DPAPI blob (machine scope) in one file under the data folder; in service mode
/// that file is readable by SYSTEM and Administrators only. It is never in SQLite, the ledger, a log, a report or any reply. Nothing here returns the key to a caller
/// except <see cref="Load"/>, which only the lookup uses.
/// </summary>
public static class HybridKey
{
    public const string FileName = "hybrid.key";
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("ghostfence.hybrid-analysis.v1");   // not a secret: it only keeps this blob from decrypting as some other app's

    public static string PathIn(string dataDir) => Path.Combine(dataDir, FileName);
    public static bool Exists(string dataDir) => File.Exists(PathIn(dataDir));

    /// <summary>An API key is printable ASCII without spaces, 8 to 200 characters. The message never repeats the value.</summary>
    public static string Clean(string? key) =>
        key?.Trim() is { Length: >= 8 and <= 200 } k && k.All(c => c is > ' ' and < '\u007f') ? k : throw new DecisionError("bad_request", "", "That does not look like an API key.");

    /// <summary>SYSTEM and Administrators only, no inherited access.</summary>
    internal static FileSecurity AdminOnly()
    {
        var sec = new FileSecurity();
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
            sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid, null), FileSystemRights.FullControl, AccessControlType.Allow));
        return sec;
    }

    public static void Save(string dataDir, string key, bool service)
    {
        key = Clean(key);
        var path = PathIn(dataDir);
        DataDir.RejectLinks(path);
        var tmp = path + ".tmp";
        File.WriteAllBytes(tmp, ProtectedData.Protect(Encoding.UTF8.GetBytes(key), Entropy, DataProtectionScope.LocalMachine));
        if (service) new FileInfo(tmp).SetAccessControl(AdminOnly());
        File.Move(tmp, path, overwrite: true);
    }

    public static void Clear(string dataDir) { try { File.Delete(PathIn(dataDir)); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { throw new DecisionError("internal", "", "The key could not be removed."); } }

    /// <summary>The key, or null when none is saved or the blob cannot be opened (damaged, or made on another machine).</summary>
    internal static string? Load(string dataDir)
    {
        try { return Encoding.UTF8.GetString(ProtectedData.Unprotect(File.ReadAllBytes(PathIn(dataDir)), Entropy, DataProtectionScope.LocalMachine)); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException) { return null; }
    }
}

/// <summary>What a lookup answered. Status: found, no_report, offline, key_rejected, rate_limited, unexpected. Verdict: clean, suspicious or malicious (found only).</summary>
public sealed record HybridResult(string Status, string Sha256, string? Verdict, int? ThreatScore, int? ScannerCount, string? LastAnalysis, string ReportUrl, bool Cached, string CheckedAt, string? ResumeAt = null);

/// <summary>
/// The online file check: one GET to Hybrid Analysis per hash, from the Host only, sending nothing but the SHA-256 (in the URL) and the key (in a header).
/// Informational: nothing here feeds a risk score. A call needs the "Online file check" switch on and a saved key; otherwise the Host makes no outbound call at all.
/// </summary>
public sealed class HybridService
{
    public const int MaxBody = 256 * 1024, TimeoutSeconds = 10;
    /// <summary>A second click on the same hash this soon after the last call gets that call's answer instead of a new call.</summary>
    public static readonly TimeSpan DuplicateWindow = TimeSpan.FromSeconds(10);
    private static readonly Regex Hex = new("^[0-9a-fA-F]{64}$", RegexOptions.CultureInvariant);
    private const string Origin = "https://hybrid-analysis.com";

    private readonly string _dir;
    private readonly bool _service;
    private readonly HttpClient _http;
    private readonly Func<DateTime> _now;
    private readonly Dictionary<string, (DateTime At, HybridResult Result)> _recent = [];   // in memory only: the duplicate-click guard
    private readonly object _gate = new(), _one = new();   // _one: one lookup at a time, so a duplicate click waits for the first and then gets its answer
    private DateTime _blockedUntil;                         // in memory only: a Host restart forgets a pause

    /// <param name="handler">Tests pass a fake. The real one never follows redirects and keeps the system's certificate checks.</param>
    public HybridService(string dataDir, bool service = false, HttpMessageHandler? handler = null, Func<DateTime>? now = null)
    {
        (_dir, _service, _now) = (dataDir, service, now ?? (() => DateTime.UtcNow));
        _http = new HttpClient(handler ?? new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = true }) { Timeout = TimeSpan.FromSeconds(TimeoutSeconds) };
    }

    /// <summary>Lowercase hash, or null when it is not exactly 64 hex characters.</summary>
    public static string? ValidSha(string? s) => s is not null && Hex.IsMatch(s) ? s.ToLowerInvariant() : null;

    /// <summary>The page a person opens for a hash. Host fixed; anything but 64 hex characters is refused, so no text can reach the URL.</summary>
    public static string ReportUrl(string sha256) => ValidSha(sha256) is { } h ? $"{Origin}/sample/{h}" : throw new ArgumentException("Not a SHA-256.", nameof(sha256));

    public bool KeySaved => HybridKey.Exists(_dir);

    public void SetKey(string key, IWriter writer)
    {
        HybridKey.Save(_dir, key, _service);
        writer.Run(s => Ledger.Append(s, "hybrid key saved", _now()));
    }

    public void ClearKey(IWriter writer)
    {
        HybridKey.Clear(_dir);
        writer.Run(s => Ledger.Append(s, "hybrid key removed", _now()));
    }

    public HybridResult Lookup(Store reader, IWriter writer, string? rawSha)
    {
        var sha = ValidSha(rawSha) ?? throw new DecisionError("bad_request", "", "A SHA-256 is 64 hex characters.");
        var now = _now();
        if (!Settings.Read(reader, now).On(Settings.OnlineCheck)) throw new DecisionError("refused", "off", "Online file check is off.");
        if (!KeySaved) throw new DecisionError("refused", "no_key", "No API key is saved.");

        lock (_one)
        {
            now = _now();
            if (_recent.TryGetValue(sha, out var last) && now - last.At < DuplicateWindow) return last.Result with { Cached = true };   // a double click: no second call, no second ledger line
            HybridResult result;
            if (now < _blockedUntil) result = Failure("rate_limited", sha, now) with { ResumeAt = Store.Iso(_blockedUntil) };   // paused: the service said its limit is used up
            else if (HybridKey.Load(_dir) is { } key) result = Fetch(key, sha, now);
            else throw new DecisionError("refused", "no_key", "The saved API key cannot be opened. Save it again.");
            foreach (var old in _recent.Where(e => now - e.Value.At >= DuplicateWindow).Select(e => e.Key).ToList()) _recent.Remove(old);
            _recent[sha] = (now, result);
            Record(writer, result, now);
            return result;
        }
    }

    private static HybridResult Failure(string status, string sha, DateTime now) => new(status, sha, null, null, null, null, ReportUrl(sha), false, Store.Iso(now));

    private void Block(DateTime now, TimeSpan fromNow) { lock (_gate) _blockedUntil = new[] { _blockedUntil, now + fromNow }.Max(); }

    private HybridResult Fetch(string key, string sha, DateTime now)
    {
        for (var attempt = 0; ; attempt++)
        {
            var (result, retry) = Once(key, sha, now);
            if (!retry || attempt == 1) return result;
            Thread.Sleep(250);   // one retry at most, for a timeout, a dropped connection or a 5xx
        }
    }

    private (HybridResult Result, bool Retry) Once(string key, string sha, DateTime now)
    {
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, $"{Origin}/api/v2/overview/{sha}");
            req.Headers.TryAddWithoutValidation("api-key", key);
            req.Headers.TryAddWithoutValidation("User-Agent", "Falcon Sandbox");
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            using var resp = _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead).GetAwaiter().GetResult();   // blocks a pipe task thread, never the Host loop
            NoteLimits(resp, now);
            var code = (int)resp.StatusCode;
            if (code == 404) return (Failure("no_report", sha, now), false);
            if (code is 401 or 403) return (Failure("key_rejected", sha, now), false);
            if (code == 429)
            {
                var wait = resp.Headers.RetryAfter?.Delta is { } d && d > TimeSpan.Zero && d <= TimeSpan.FromHours(1) ? d : TimeSpan.FromMinutes(5);
                Block(now, wait);
                return (Failure("rate_limited", sha, now) with { ResumeAt = Store.Iso(now + wait) }, false);
            }
            if (code >= 500) return (Failure("unexpected", sha, now), true);
            if (code != 200) return (Failure("unexpected", sha, now), false);
            return (Parse(ReadCapped(resp), sha, now), false);
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException or OperationCanceledException or IOException) { return (Failure("offline", sha, now), true); }   // the text of these can hold the URL; it is never kept
    }

    /// <summary>At most <see cref="MaxBody"/> bytes; null when the reply is larger.</summary>
    private static byte[]? ReadCapped(HttpResponseMessage resp)
    {
        if (resp.Content.Headers.ContentLength > MaxBody) return null;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(TimeoutSeconds));   // the client timeout ends at the headers; a slow body stops here
        using var s = resp.Content.ReadAsStreamAsync(cts.Token).GetAwaiter().GetResult();
        using var ms = new MemoryStream();
        var buf = new byte[8192];
        int n;
        while ((n = s.ReadAsync(buf.AsMemory(), cts.Token).AsTask().GetAwaiter().GetResult()) > 0)
        {
            if (ms.Length + n > MaxBody) return null;
            ms.Write(buf, 0, n);
        }
        return ms.ToArray();
    }

    /// <summary>Untrusted JSON: only the few fields shown, each checked and bounded; free text from the reply is never kept.</summary>
    private static HybridResult Parse(byte[]? body, string sha, DateTime now)
    {
        if (body is null) return Failure("unexpected", sha, now);
        try
        {
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return Failure("unexpected", sha, now);
            var raw = root.TryGetProperty("verdict", out var v) && v.ValueKind == JsonValueKind.String ? v.GetString()!.Trim().ToLowerInvariant() : null;
            if (raw is null or "") return Failure("no_report", sha, now);
            var verdict = raw switch
            {
                "malicious" => "malicious", "suspicious" => "suspicious",
                "no specific threat" or "whitelisted" or "clean" or "no threat" => "clean",
                _ => null,
            };
            if (verdict is null) return Failure("unexpected", sha, now);
            int? score = root.TryGetProperty("threat_score", out var t) && t.ValueKind == JsonValueKind.Number && t.TryGetInt32(out var ts) && ts is >= 0 and <= 100 ? ts : null;
            int? scanners = root.TryGetProperty("scanners", out var sc) && sc.ValueKind == JsonValueKind.Array ? Math.Min(sc.GetArrayLength(), 1000)
                : root.TryGetProperty("scanners_v2", out var s2) && s2.ValueKind == JsonValueKind.Object ? Math.Min(s2.EnumerateObject().Count(), 1000) : null;
            string? when = null;
            foreach (var name in new[] { "analysis_start_time", "last_multi_scan" })
                if (root.TryGetProperty(name, out var a) && a.ValueKind == JsonValueKind.String
                    && DateTime.TryParse(a.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var at)) { when = Store.Iso(at); break; }
            return new HybridResult("found", sha, verdict, score, scanners, when, ReportUrl(sha), false, Store.Iso(now));
        }
        catch (JsonException) { return Failure("unexpected", sha, now); }
    }

    /// <summary>
    /// The limit headers (UNVERIFIED format, docs/rnd/HYBRID_ANALYSIS.md): when a JSON "api-limits" header shows a used count at or past its limit, stop calling
    /// for a minute (a "minute" window) or an hour (anything else). An unreadable header is ignored.
    /// </summary>
    private void NoteLimits(HttpResponseMessage resp, DateTime now)
    {
        if (!resp.Headers.TryGetValues("api-limits", out var vals) || vals.FirstOrDefault() is not { Length: <= 2000 } text) return;
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (!doc.RootElement.TryGetProperty("limits", out var lim) || !doc.RootElement.TryGetProperty("used", out var used)
                || lim.ValueKind != JsonValueKind.Object || used.ValueKind != JsonValueKind.Object) return;
            foreach (var p in lim.EnumerateObject())
                if (p.Value.TryGetInt64(out var max) && used.TryGetProperty(p.Name, out var u) && u.TryGetInt64(out var n) && n >= max)
                    Block(now, p.Name == "minute" ? TimeSpan.FromMinutes(1) : TimeSpan.FromHours(1));
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException) { }
    }

    /// <summary>The last stored answer for a hash (found or no report), for the Details sheet: no network, no key, no switch needed. Cached is true: it is not a live call.</summary>
    public static HybridResult? Stored(Store s, string? rawSha) =>
        ValidSha(rawSha) is { } sha && s.Rows("SELECT status,verdict,threat_score,scanner_count,last_analysis,checked_at FROM hybrid_cache WHERE sha256=$h", ("$h", sha)) is [var r, ..]
            ? new HybridResult((string)r[0]!, sha, r[1] as string, r[2] is long a ? (int)a : null, r[3] is long b ? (int)b : null, r[4] as string, ReportUrl(sha), true, (string)r[5]!)
            : null;

    /// <summary>One ledger line per live lookup (time, hash, outcome). A found or no-report answer replaces the stored one; a failure never does. No key material is in either.</summary>
    private static void Record(IWriter writer, HybridResult r, DateTime now) => writer.Run(s =>
    {
        using var tx = s.Conn.BeginTransaction();
        if (r.Status is "found" or "no_report")
            s.Exec("""
                INSERT INTO hybrid_cache(sha256,status,verdict,threat_score,scanner_count,last_analysis,checked_at,expires_at) VALUES($h,$s,$v,$t,$c,$l,$k,$k)
                ON CONFLICT(sha256) DO UPDATE SET status=$s,verdict=$v,threat_score=$t,scanner_count=$c,last_analysis=$l,checked_at=$k,expires_at=$k
                """, tx, ("$h", r.Sha256), ("$s", r.Status), ("$v", r.Verdict), ("$t", r.ThreatScore), ("$c", r.ScannerCount), ("$l", r.LastAnalysis), ("$k", r.CheckedAt));   // expires_at is unused now (kept by migration v15); it holds checked_at
        Ledger.Append(s, $"online check sha256={r.Sha256} outcome={r.Status}", now, tx);
        tx.Commit();
        return 0;
    });
}