using System.Security.AccessControl;
using System.Security.Principal;

namespace GhostFence.Engine;

/// <summary>Where state lives. The service's directory is SYSTEM + Administrators only (self-protection).</summary>
public static class DataDir
{
    public static string Default(bool service) => Path.Combine(Environment.GetFolderPath(
        service ? Environment.SpecialFolder.CommonApplicationData : Environment.SpecialFolder.LocalApplicationData), "GhostFence");

    /// <summary>Creates <paramref name="dir"/> and removes inherited access: only SYSTEM and Administrators remain.</summary>
    public static void Secure(string dir)
    {
        var full = Path.GetFullPath(dir);
        RejectLinks(full);                       // before anything is created or its ACL touched
        var di = Directory.CreateDirectory(full);
        RejectLinks(full);                       // and again: the path now exists in full
        var sec = new DirectorySecurity();
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
            sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid, null), FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        di.SetAccessControl(sec);
        if (Unexpected(di.GetAccessControl()) is { } bad) throw new InvalidOperationException($"The data directory '{full}' is not secure: {bad}");
    }

    /// <summary>Throws if <paramref name="full"/> or any existing ancestor is a reparse point (junction, symlink, mount point).</summary>
    public static void RejectLinks(string full)
    {
        for (var p = full; p is not null; p = Path.GetDirectoryName(p))
        {
            if (!Directory.Exists(p)) continue;
            if (new DirectoryInfo(p).Attributes.HasFlag(FileAttributes.ReparsePoint))
                throw new InvalidOperationException($"The data directory path goes through a link at '{p}'. Refusing to use it.");
        }
    }

    private const FileSystemRights Writable = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.WriteExtendedAttributes
        | FileSystemRights.WriteAttributes | FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.Delete
        | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;

    /// <summary>Null when only SYSTEM and Administrators are allowed anything that changes the directory and the rules are protected; else the reason.</summary>
    public static string? Unexpected(DirectorySecurity sec)
    {
        if (!sec.AreAccessRulesProtected) return "it still inherits access from its parent";
        foreach (FileSystemAccessRule r in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            var sid = ((SecurityIdentifier)r.IdentityReference).Value;
            if (r.AccessControlType == AccessControlType.Allow && sid is not ("S-1-5-18" or "S-1-5-32-544") && (r.FileSystemRights & Writable) != 0)
                return $"{sid} is allowed to change it";
        }
        return null;
    }
}

/// <summary>Single writer: while the monitor runs, it alone writes the service's database. The CLI refuses its own writes there unless told it is offline.</summary>
public static class CliWriteGuard
{
    public const string OfflineFlag = "--offline-write";

    /// <summary>The seam: is a GhostFence Host (service or console) running? Tests replace the argument of <see cref="Refusal"/>.</summary>
    public static bool HostRunning() => System.Diagnostics.Process.GetProcessesByName("GhostFence.Host").Length > 0;

    public static string ServiceDb => Path.Combine(DataDir.Default(true), "ghostfence.db");

    /// <summary>A message when a write to <paramref name="db"/> must be refused; null when it may go ahead.</summary>
    public static string? Refusal(string db, bool offline, Func<bool> running, string? serviceDb = null)
    {
        if (offline) return null;
        var target = Path.GetFullPath(db);
        var svc = Path.GetFullPath(serviceDb ?? ServiceDb);
        if (!string.Equals(target, svc, StringComparison.OrdinalIgnoreCase) || !running()) return null;
        return $"GhostFence is running; stop the service or use the app. (Only if you are sure nothing else is writing: add {OfflineFlag}.)";
    }
}
