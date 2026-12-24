using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace GhostFence.Safety;

/// <summary>One allow entry of a file or directory ACL. Deny entries are not modelled: a deny never grants, and ignoring one only makes the check stricter.</summary>
public sealed record Ace(string Sid, int Mask, bool InheritOnly);

public sealed record ObjectSecurity(string OwnerSid, IReadOnlyList<Ace> AllowAces);

/// <summary>What <see cref="PathTrust"/> needs from the file system, so tests can use fake descriptors.</summary>
public interface IFileSecurityReader
{
    /// <summary>The path after Windows has followed every link and short name, or null if it cannot be resolved.</summary>
    string? FinalPath(string path);
    /// <summary>Owner and allow entries, or null if unreadable.</summary>
    ObjectSecurity? Read(string path);
}

/// <summary>
/// Is this executable somewhere only administrators can change (docs/DESIGN.md 9o)? Used by the service to decide whether a pipe
/// client may be the decision window, by both clients to decide whether the server is the real Host, and by self-recognition.
/// Rules: the final path must equal the given path (no junction, symlink or short name anywhere); the file and every directory above it
/// must be owned by SYSTEM, Administrators or TrustedInstaller; nobody else may be allowed to write, append, delete or change the rules of the
/// file; nobody else may add files, add subdirectories or delete children of the install directory (a planted DLL beside the exe is as good
/// as a replaced exe); nobody else may delete children, delete, change permissions or take ownership of any higher directory (that would
/// let them swap the directory). Entries that only apply to children (inherit-only) are ignored for the object itself.
/// </summary>
public static class PathTrust
{
    public const string SystemSid = "S-1-5-18", AdministratorsSid = "S-1-5-32-544", CreatorOwnerSid = "S-1-3-0",
        TrustedInstallerSid = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

    private const int WriteData = 0x2, AppendData = 0x4, DeleteChild = 0x40, Delete = 0x10000, WriteDac = 0x40000, WriteOwner = 0x80000,
        GenericAll = 0x10000000, GenericWrite = 0x40000000;
    private const int FileRights = WriteData | AppendData | Delete | WriteDac | WriteOwner | GenericAll | GenericWrite;
    private const int InstallDirRights = FileRights | DeleteChild;   // for a directory, the first two bits mean add file and add subdirectory
    private const int AncestorRights = DeleteChild | Delete | WriteDac | WriteOwner | GenericAll | GenericWrite;

    [SupportedOSPlatform("windows")]
    public static bool IsAdminOnly(string path) => IsAdminOnly(path, new WindowsFileSecurityReader(), out _);

    [SupportedOSPlatform("windows")]
    public static bool IsAdminOnly(string path, out string why) => IsAdminOnly(path, new WindowsFileSecurityReader(), out why);

    public static bool IsAdminOnly(string path, IFileSecurityReader reader, out string why)
    {
        why = "";
        string full;
        try { full = Path.GetFullPath(path); } catch (Exception e) when (e is ArgumentException or NotSupportedException or PathTooLongException) { why = "not a usable path"; return false; }
        var final = reader.FinalPath(full);
        if (final is null) { why = "the path cannot be resolved"; return false; }
        if (!Same(final, full)) { why = "the path goes through a link or a short name"; return false; }

        if (Violation(reader, full, FileRights) is { } v) { why = $"file: {v}"; return false; }
        var dir = Path.GetDirectoryName(full);
        for (var first = true; dir is not null; dir = Path.GetDirectoryName(dir), first = false)
            if (Violation(reader, dir, first ? InstallDirRights : AncestorRights) is { } d) { why = $"{(first ? "install directory" : "directory " + dir)}: {d}"; return false; }
        return true;
    }

    private static bool Same(string a, string b) => string.Equals(a.TrimEnd('\\'), b.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);

    private static bool Trusted(string sid) => sid is SystemSid or AdministratorsSid or TrustedInstallerSid;

    /// <summary>Null when the object passes, else a short reason.</summary>
    private static string? Violation(IFileSecurityReader reader, string path, int rights)
    {
        var sec = reader.Read(path);
        if (sec is null) return "its security cannot be read";
        if (!Trusted(sec.OwnerSid)) return $"owned by {sec.OwnerSid}";
        foreach (var ace in sec.AllowAces)
        {
            if (ace.InheritOnly || Trusted(ace.Sid) || ace.Sid == CreatorOwnerSid) continue;   // the owner is already trusted
            if ((ace.Mask & rights) != 0) return $"{ace.Sid} may change it (0x{ace.Mask:X})";
        }
        return null;
    }
}

[SupportedOSPlatform("windows")]
public sealed class WindowsFileSecurityReader : IFileSecurityReader
{
    private const uint FileFlagBackupSemantics = 0x02000000, ShareAll = 7, OpenExisting = 3;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, StringBuilder buf, uint len, uint flags);

    public string? FinalPath(string path)
    {
        using var h = CreateFileW(path, 0, ShareAll, IntPtr.Zero, OpenExisting, FileFlagBackupSemantics, IntPtr.Zero);   // access 0: query only, no data access
        if (h.IsInvalid) return null;
        var sb = new StringBuilder(1024);
        var n = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, 0);
        if (n == 0 || n >= sb.Capacity) return null;
        var s = sb.ToString();
        return s.StartsWith(@"\\?\UNC\", StringComparison.Ordinal) ? @"\\" + s[8..] : s.StartsWith(@"\\?\", StringComparison.Ordinal) ? s[4..] : s;
    }

    public ObjectSecurity? Read(string path)
    {
        try
        {
            FileSystemSecurity sec = Directory.Exists(path) ? new DirectoryInfo(path).GetAccessControl() : new FileInfo(path).GetAccessControl();
            var owner = (sec.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier)?.Value;
            if (owner is null) return null;
            var aces = sec.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
                .Where(a => a.AccessControlType == AccessControlType.Allow)
                .Select(a => new Ace(a.IdentityReference.Value, (int)a.FileSystemRights, (a.PropagationFlags & PropagationFlags.InheritOnly) != 0))
                .ToList();
            return new ObjectSecurity(owner, aces);
        }
        catch (Exception) { return null; }   // fail closed: anything unreadable is "not admin-only"
    }
}
