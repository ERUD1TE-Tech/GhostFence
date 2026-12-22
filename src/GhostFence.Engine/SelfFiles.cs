using System.Security.Cryptography;
using GhostFence.Safety;

namespace GhostFence.Engine;

/// <summary>
/// GhostFence's own installed files. A file is "itself" only when its exact path and SHA-256 match a row written by the elevated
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
        var found = Names.Select(n => Path.Combine(full, n)).Where(File.Exists).ToList();
        if (found.Count == 0) throw new InvalidOperationException("None of GhostFence's files are in that folder.");
        foreach (var f in found)
            if (!adminOnly(f)) throw new InvalidOperationException($"Refusing: {f} can be changed by someone other than administrators.");
        var rows = found.Select(f => (Path: f.ToLowerInvariant(), Sha: Hash(f))).ToList();
        using var tx = s.Conn.BeginTransaction();
        s.Exec("DELETE FROM self_files", tx);
        foreach (var r in rows)
            s.Exec("INSERT INTO self_files(path_lower,sha256,added_at) VALUES($p,$h,$t)", tx, ("$p", r.Path), ("$h", r.Sha), ("$t", Store.Iso(nowUtc)));
        Ledger.Append(s, $"self set files={rows.Count}", nowUtc, tx);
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

    private static string Hash(string path) { using var fs = File.OpenRead(path); return Convert.ToHexString(SHA256.HashData(fs)); }
}
