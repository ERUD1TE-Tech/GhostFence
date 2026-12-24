using System.Security.Cryptography;
using GhostFence.Safety;

namespace GhostFence.Engine;

/// <summary>
/// GhostFence's own installed files (docs/DESIGN.md 9o). A file is "itself" only when its exact path and SHA-256 match a row written by the elevated
/// installer AND its location is changeable by administrators only. A changed byte, another path or a loosened folder is an ordinary finding.
/// </summary>
public static class SelfFiles
{
    public static readonly string[] Names = ["GhostFence.Host.exe", "ghostfence.exe", "GhostFence.App.exe", "e_sqlite3.dll"];

    /// <summary>Replaces the rows with the hashes of the fixed file names found in <paramref name="dir"/>. Refuses a folder that is not administrator-only.</summary>
    public static int Set(Store s, string dir, DateTime nowUtc, Func<string, bool>? adminOnly = null)
    {
        adminOnly ??= PathTrust.IsAdminOnly;
        var full = Path.GetFullPath(dir);
        var manifest = ReadManifest(full);
        if (manifest is not null && !adminOnly(Path.Combine(full, "manifest.json"))) throw new InvalidOperationException("Refusing: manifest.json can be changed by someone other than administrators.");
        // With a release manifest (deploy/manifest.ps1) in the folder, exactly the files it lists are candidates and each must hash to its listed value;
        // a listed file that differs is NOT recorded (it stays an ordinary finding) and is noted. Without one, the fixed names are used as before.
        var found = (manifest is null ? Names.Select(n => Path.Combine(full, n)) : manifest.Keys.Select(k => Path.GetFullPath(Path.Combine(full, k)))).Where(File.Exists).ToList();
        if (found.Count == 0) throw new InvalidOperationException("None of GhostFence's files are in that folder.");
        foreach (var f in found)
            if (!adminOnly(f)) throw new InvalidOperationException($"Refusing: {f} can be changed by someone other than administrators.");
        var rows = new List<(string Path, string Sha)>();
        var skipped = 0;
        foreach (var f in found)
        {
            var sha = Hash(f);
            if (manifest is not null && !string.Equals(manifest[Path.GetRelativePath(full, f).Replace('\\', '/')], sha, StringComparison.OrdinalIgnoreCase)) { skipped++; continue; }
            rows.Add((f.ToLowerInvariant(), sha));
        }
        if (rows.Count == 0) throw new InvalidOperationException("No file in that folder matches the release manifest.");
        using var tx = s.Conn.BeginTransaction();
        s.Exec("DELETE FROM self_files", tx);
        foreach (var r in rows)
            s.Exec("INSERT INTO self_files(path_lower,sha256,added_at) VALUES($p,$h,$t)", tx, ("$p", r.Path), ("$h", r.Sha), ("$t", Store.Iso(nowUtc)));
        Ledger.Append(s, $"self set files={rows.Count}" + (manifest is null ? "" : $" manifest=yes mismatched={skipped}"), nowUtc, tx);
        tx.Commit();
        return rows.Count;
    }

    public static Dictionary<string, string> Load(Store s) =>
        s.Rows("SELECT path_lower, sha256 FROM self_files").ToDictionary(r => (string)r[0]!, r => (string)r[1]!);

    /// <summary>True when the observation is one of GhostFence's own recorded files, unchanged, in a place only administrators can write.</summary>
    public static bool Recognises(IReadOnlyDictionary<string, string> rows, Observation o, Func<string, bool>? adminOnly = null) =>
        o.ExecutablePath is { Length: > 0 } p && o.Hash is { Length: > 0 } h
        && rows.TryGetValue(p.ToLowerInvariant(), out var sha) && string.Equals(sha, h, StringComparison.OrdinalIgnoreCase)
        && (adminOnly ?? PathTrust.IsAdminOnly)(p);

    /// <summary>Relative path (forward slashes, no ".." or rooted entries) to sha256 from deploy/manifest.ps1's manifest.json; null when absent or unreadable.
    /// The manifest is an integrity listing, not a signature: its authority comes from sitting in the same administrator-only folder.</summary>
    internal static Dictionary<string, string>? ReadManifest(string dir)
    {
        var p = Path.Combine(dir, "manifest.json");
        if (!File.Exists(p)) return null;
        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(p));
            var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var e in doc.RootElement.GetProperty("files").EnumerateArray())
            {
                var rel = e.GetProperty("path").GetString(); var sha = e.GetProperty("sha256").GetString();
                if (rel is null || sha is null || Path.IsPathRooted(rel) || rel.Split('/', '\\').Contains("..")) continue;
                d[rel] = sha;
            }
            return d;
        }
        catch (Exception e) when (e is System.Text.Json.JsonException or KeyNotFoundException or InvalidOperationException or IOException) { return null; }   // unreadable manifest: fall back to fixed names
    }

    private static string Hash(string path) { using var fs = File.OpenRead(path); return Convert.ToHexString(SHA256.HashData(fs)); }
}
