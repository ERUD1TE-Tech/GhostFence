using System.Security;
using System.Text.Json;
using Microsoft.Win32;

namespace GhostFence.Engine;

public sealed record ResponseAction(long Id, string IncidentId, string Kind, string Target, string Status,
    string Preview, string Detail, string ProposedAt);

/// <summary>
/// Approved, reversible response. Nothing here runs unless a person approves a specific proposal.
/// Only registry and file APIs are used: no process is ever launched, so event data cannot become a command.
/// Prior state goes into the hash-chained ledger BEFORE a change, and every outcome is verified and ledgered.
/// </summary>
public sealed class Responder(Store s, IRegistry reg, string quarantineDir)
{
    public Responder(Store s, RegistryKey hklm, RegistryKey hkcu, string quarantineDir) : this(s, new RegistryKeyStore(hklm, hkcu), quarantineDir) { }
    public Responder(Store s, string quarantineDir) : this(s, Registry.LocalMachine, Registry.CurrentUser, quarantineDir) { }

    private static readonly TimeSpan Ttl = TimeSpan.FromHours(24);
    private const string DisableRun = "disable_autorun", QuarantineFile = "quarantine_startup_file";

    private sealed record Prior(string? Hive = null, string? Sub = null, string? Name = null, string? Data = null,
        RegistryValueKind Kind = RegistryValueKind.String, string? Path = null, long Ticks = 0, long Size = -1, string? Hash = null);

    private static readonly string[] StartupFolders =
    [
        Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup),
        Environment.GetFolderPath(Environment.SpecialFolder.Startup),
    ];

    // ---- propose (read-only: changes nothing) ----

    public List<ResponseAction> Propose(Incident inc, DateTime now)
    {
        var made = new List<ResponseAction>();
        foreach (var m in inc.Members.Where(m => m.Kind == "finding" && m.Category is "Autorun" or "Startup"))
        {
            if (IsProtected(m) || (long)s.Scalar("SELECT COUNT(*) FROM actions WHERE target=$k AND status IN ('proposed','applied','prepared','applying','undoing','unknown')", null, ("$k", m.Key))! > 0) continue;
            var p = m.Category == "Autorun" ? ProposeRun(m) : ProposeFile(m);
            if (p is not var (kind, prior, preview)) continue;
            var id = (long)s.Scalar("""
                INSERT INTO actions(incident_id,kind,target,status,prior,preview,proposed_at)
                VALUES($i,$k,$t,'proposed',$p,$v,$n) RETURNING id
                """, null, ("$i", inc.Id), ("$k", kind), ("$t", m.Key), ("$p", JsonSerializer.Serialize(prior, Json.Opts)),
                ("$v", preview), ("$n", Store.Iso(now)))!;
            Ledger.Append(s, $"action {id} proposed {kind} {m.Key}", now);
            made.Add(Load(id)!.Value.A);
        }
        return made;
    }

    /// <summary>Signed Windows components are never offered for disabling.</summary>
    private static bool IsProtected(Member m) =>
        m.SigStatus == nameof(SigStatus.Valid)
        && m.Target.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows) + "\\", StringComparison.OrdinalIgnoreCase);

    private (string, Prior, string)? ProposeRun(Member m)
    {
        if (ParseRun(m.Key) is not var (hive, sub, name)) return null;
        if (reg.Get(hive, sub, name) is not { Kind: RegistryValueKind.String or RegistryValueKind.ExpandString, Data: { } data } v) return null;
        return (DisableRun, new Prior(hive, sub, v.Name, data, v.Kind),
            $"Remove the entry '{v.Name}' from {hive}\\{sub} (it currently runs: {data}). It will no longer start by itself. Undo restores it exactly.");
    }

    private static (string, Prior, string)? ProposeFile(Member m)
    {
        var path = m.Key["startup:".Length..];
        var dir = Path.GetDirectoryName(path);
        // The key comes from our own database; only ever touch files that are directly inside a real Startup folder.
        if (dir is null || !StartupFolders.Contains(dir, StringComparer.OrdinalIgnoreCase) || !Directory.Exists(dir)) return null;
        var actual = Directory.EnumerateFiles(dir).FirstOrDefault(f => f.Equals(path, StringComparison.OrdinalIgnoreCase));
        return actual is null ? null : (QuarantineFile, new Prior(Path: actual, Ticks: File.GetLastWriteTimeUtc(actual).Ticks, Size: new FileInfo(actual).Length, Hash: HashOf(actual)),
            $"Move the Startup item '{Path.GetFileName(actual)}' out of {dir} into GhostFence's quarantine folder. It will no longer start by itself. Undo moves it back.");
    }

    /// <remarks>Only HKLM and the current user's own keys parse. A person's entry read from HKEY_USERS by the service (run:hku\sid\...) does not, so no
    /// action is ever proposed on another person's registry: the owner of that account can be told, not overruled.</remarks>
    internal static (string Hive, string Sub, string Name)? ParseRun(string key)
    {
        if (!key.StartsWith("run:", StringComparison.Ordinal)) return null;
        var rest = key[4..];
        var i = rest.IndexOf('\\');
        if (i < 0) return null;
        foreach (var (_, hive, sub) in AutorunSensor.RunKeys)
            if (hive.Equals(rest[..i], StringComparison.OrdinalIgnoreCase) && rest[(i + 1)..].StartsWith(sub + "\\", StringComparison.OrdinalIgnoreCase))
                return (hive, sub, rest[(i + 1 + sub.Length + 1)..]);
        return null;
    }

    // ---- approve / undo (the only code that changes the host) ----

    public ResponseAction Approve(long id, DateTime now)
    {
        var (a, p) = Load(id) ?? throw new KeyNotFoundException($"No such action {id}.");
        if (a.Status != "proposed") return a;
        if (DateTime.Parse(a.ProposedAt, null, System.Globalization.DateTimeStyles.RoundtripKind) + Ttl < now)
            return Set(id, "expired", "The proposal is older than 24 hours. Propose again so it reflects the current state.", now);
        try
        {
            return a.Kind switch
            {
                DisableRun => ApplyRun(id, p, now),
                QuarantineFile => ApplyFile(id, p, now),
                _ => Set(id, "refused", $"Unknown action kind '{a.Kind}'. Nothing was changed.", now),
            };
        }
        catch (Exception e)
        {
            return Interrupted(id, $"Could not change it ({e.Message}). This usually needs an elevated shell.", now);
        }
    }

    /// <summary>Compare-and-swap check: hive, key, name, kind and raw unexpanded data must all equal the prior state.</summary>
    private bool RunIs(Prior p) => reg.Get(p.Hive!, p.Sub!, p.Name!) is { } v && v.Name == p.Name && v.Kind == p.Kind && v.Data == p.Data;

    private ResponseAction ApplyRun(long id, Prior p, DateTime now)
    {
        if (!RunIs(p)) return Set(id, "refused", "The entry changed or disappeared since it was proposed. Nothing was changed.", now);
        Set(id, ActionJournal.Prepared, $"Intent recorded: remove {p.Hive}\\{p.Sub}\\{p.Name}; prior={JsonSerializer.Serialize(p, Json.Opts)}", now);
        Set(id, ActionJournal.Applying, $"Removing the entry; prior={JsonSerializer.Serialize(p, Json.Opts)}", now);
        reg.Delete(p.Hive!, p.Sub!, p.Name!);
        return reg.Get(p.Hive!, p.Sub!, p.Name!) is null ? Set(id, "applied", "Entry removed and verified gone.", now)
            : Interrupted(id, "The entry is still present after removal.", now);
    }

    private ResponseAction ApplyFile(long id, Prior p, DateTime now)
    {
        if (!File.Exists(p.Path) || File.GetLastWriteTimeUtc(p.Path).Ticks != p.Ticks
            || (p.Size >= 0 && new FileInfo(p.Path).Length != p.Size) || (p.Hash is not null && HashOf(p.Path) != p.Hash))
            return Set(id, "refused", "The file changed or disappeared since it was proposed. Nothing was changed.", now);
        if (IsLinked(p.Path))
            return Set(id, "refused", "The path is a link or resolves elsewhere. Nothing was changed.", now);
        var dest = Dest(id, p);
        Set(id, ActionJournal.Prepared, $"Intent recorded: move to {dest}; prior={JsonSerializer.Serialize(p, Json.Opts)}", now);
        Set(id, ActionJournal.Applying, $"Moving the file to {dest}; prior={JsonSerializer.Serialize(p, Json.Opts)}", now);
        Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
        File.Move(p.Path!, dest);
        return !File.Exists(p.Path) && File.Exists(dest) ? Set(id, "applied", $"Moved to {dest} and verified.", now)
            : Interrupted(id, "The file is not where it should be after the move.", now);
    }

    private string Dest(long id, Prior p) => Path.Combine(quarantineDir, id.ToString(), Path.GetFileName(p.Path!));

    // ---- journal: inspect real state, never guess ----

    private ActionJournal.State Inspect(string kind, long id, Prior p)
    {
        if (kind == DisableRun)
            return reg.Get(p.Hive!, p.Sub!, p.Name!) is null ? ActionJournal.State.Applied : RunIs(p) ? ActionJournal.State.Original : ActionJournal.State.Other;
        var here = File.Exists(p.Path);
        var there = File.Exists(Dest(id, p));
        return here && !there ? ActionJournal.State.Original : !here && there ? ActionJournal.State.Applied : ActionJournal.State.Other;
    }

    /// <summary>Settles an in-flight action from what is actually on the host. Never claims "nothing changed" unless that was observed.</summary>
    private ResponseAction Interrupted(long id, string why, DateTime now)
    {
        var (a, p) = Load(id)!.Value;
        if (!ActionJournal.InFlight.Contains(a.Status)) return Set(id, "failed", $"{why} Nothing was changed.", now);
        var st = Inspect(a.Kind, id, p);
        var undo = a.Status == ActionJournal.Undoing;
        return (undo, st) switch
        {
            (false, ActionJournal.State.Original) => Set(id, "failed", $"{why} Verified: the host is unchanged.", now),
            (false, ActionJournal.State.Applied) => Set(id, "applied", $"{why} The change is in place (verified).", now),
            (true, ActionJournal.State.Original) => Set(id, "undone", $"{why} The original state is restored (verified).", now),
            (true, ActionJournal.State.Applied) => Set(id, "applied", $"{why} The undo did not happen; the change is still in place (verified).", now),
            _ => Set(id, ActionJournal.Unknown, $"{why} The current state matches neither before nor after. It could not be confirmed; check it by hand.", now),
        };
    }

    /// <summary>Startup recovery: every action left prepared/applying/undoing by a crash is settled from real state.</summary>
    public List<ResponseAction> Reconcile(DateTime now) =>
        [.. Rows(s, "WHERE status IN ('prepared','applying','undoing')").Select(x => Interrupted(x.A.Id, "Interrupted before completion (found at startup).", now))];

    private static string HashOf(string path) => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(path)));

    /// <summary>True when the file or its folder is a reparse point, or the fully resolved path differs from the given one.</summary>
    private static bool IsLinked(string path)
    {
        var f = new FileInfo(path);
        return f.Attributes.HasFlag(FileAttributes.ReparsePoint) || f.Directory!.Attributes.HasFlag(FileAttributes.ReparsePoint)
            || f.ResolveLinkTarget(true) is not null
            || !string.Equals(f.FullName, path, StringComparison.OrdinalIgnoreCase);
    }

    public ResponseAction Undo(long id, DateTime now)
    {
        var (a, p) = Load(id) ?? throw new KeyNotFoundException($"No such action {id}.");
        if (a.Status != "applied") return a;
        if (a.Kind is not (DisableRun or QuarantineFile))
            return Set(id, "refused", $"Unknown action kind '{a.Kind}'. Nothing was changed.", now);
        try
        {
            if (a.Kind == DisableRun)
            {
                // Compare-and-swap: only restore when the name is still absent; anything there now is a new decision.
                if (reg.Get(p.Hive!, p.Sub!, p.Name!) is not null) return Set(id, "refused", "Something else now uses that entry name; it was not overwritten.", now);
                Set(id, ActionJournal.Undoing, $"Intent recorded: restore {p.Hive}\\{p.Sub}\\{p.Name}.", now);
                reg.Set(p.Hive!, p.Sub!, p.Name!, p.Data!, p.Kind);
                return RunIs(p) ? Set(id, "undone", "Entry restored and verified.", now) : Interrupted(id, "Restore could not be verified.", now);
            }
            var from = Dest(id, p);
            if (File.Exists(p.Path)) return Set(id, "refused", "A file already exists at the original location; it was not overwritten.", now);
            if (!File.Exists(from)) return Set(id, "failed", "The quarantined file is missing.", now);
            Set(id, ActionJournal.Undoing, "Intent recorded: move the file back.", now);
            File.Move(from, p.Path!);
            return File.Exists(p.Path) ? Set(id, "undone", "File restored and verified.", now) : Interrupted(id, "Restore could not be verified.", now);
        }
        catch (Exception e)
        {
            return Interrupted(id, $"Could not undo ({e.Message}).", now);
        }
    }

    // ---- persistence ----

    private ResponseAction Set(long id, string status, string detail, DateTime now)
    {
        s.Exec("UPDATE actions SET status=$s,detail=$d,decided_at=$t WHERE id=$i", null,
            ("$s", status), ("$d", detail), ("$t", Store.Iso(now)), ("$i", id));
        Ledger.Append(s, $"action {id} {status}: {detail}", now);
        return Load(id)!.Value.A;
    }

    private (ResponseAction A, Prior P)? Load(long id)
    {
        var r = Rows(s, "WHERE id=$i", ("$i", id));
        return r.Count == 0 ? null : r[0];
    }

    private static List<(ResponseAction A, Prior P)> Rows(Store s, string where, params (string, object?)[] p) =>
        [.. s.Rows($"SELECT id,incident_id,kind,target,status,preview,detail,proposed_at,prior FROM actions {where} ORDER BY id", p)
            .Select(r => (new ResponseAction((long)r[0]!, (string)r[1]!, (string)r[2]!, (string)r[3]!, (string)r[4]!, (string)r[5]!, (string)r[6]!, (string)r[7]!),
                JsonSerializer.Deserialize<Prior>((string)r[8]!, Json.Opts)!))];

    public static List<ResponseAction> List(Store s, string? incidentId = null) =>
        [.. (incidentId is null ? Rows(s, "") : Rows(s, "WHERE incident_id=$i", ("$i", incidentId))).Select(x => x.A)];
}
