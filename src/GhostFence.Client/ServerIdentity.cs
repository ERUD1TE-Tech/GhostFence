using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace GhostFence.Client;

/// <summary>
/// Is the program on the other end of the pipe the installed Host (docs/DESIGN.md "Read pipe and client trust", T44)? Checked after connecting and
/// before sending anything, because a decision window must not describe a change to a look-alike. The server must be in the same directory as this
/// program and that place must be changeable only by administrators (<see cref="PathTrust"/>). A program that is itself not in such a place (a
/// development checkout) skips the check, and says so, rather than pretending: <see cref="Verdict.Skipped"/>.
/// </summary>
public static class ServerIdentity
{
    /// <summary><see cref="VerifiedByOwnerOnly"/>: the server's image could not be read, only the pipe's owner was seen. Fine for read-only display, never for decisions.</summary>
    public enum Verdict { Verified, Skipped, Refused, VerifiedByOwnerOnly }

    public static Verdict Check(NamedPipeClientStream pipe) =>
        Judge(GetNamedPipeServerProcessId(pipe.SafePipeHandle, out var pid) ? ImageOf(pid) : null, Environment.ProcessPath ?? "", PathTrust.IsAdminOnly,
            OwnedByTheSystem(pipe));

    /// <summary>
    /// A window without administrator rights may not look inside the service's process at all, so it asks who owns the pipe instead: only SYSTEM
    /// or an elevated administrator can create one owned by SYSTEM or Administrators, and both are already trusted with this computer.
    /// </summary>
    private static bool OwnedByTheSystem(PipeStream pipe)
    {
        try
        {
            return pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier o
                && (o.IsWellKnown(WellKnownSidType.LocalSystemSid) || o.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid));
        }
        catch (Exception e) when (e is UnauthorizedAccessException or InvalidOperationException or IOException) { return false; }
    }

    /// <summary>The decision, separated from the Windows calls so it can be tested with any paths.</summary>
    public static Verdict Judge(string? serverImage, string selfImage, Func<string, bool> adminOnly, bool privilegedOwner = false)
    {
        if (selfImage.Length == 0 || !adminOnly(selfImage)) return Verdict.Skipped;
        if (serverImage is null) return privilegedOwner ? Verdict.VerifiedByOwnerOnly : Verdict.Refused;
        if (!Path.IsPathRooted(serverImage)) return Verdict.Refused;
        var here = Path.GetDirectoryName(Path.GetFullPath(selfImage));
        var there = Path.GetDirectoryName(Path.GetFullPath(serverImage));
        return here is not null && string.Equals(here, there, StringComparison.OrdinalIgnoreCase) && adminOnly(serverImage) ? Verdict.Verified : Verdict.Refused;
    }

    private static string? ImageOf(uint pid)
    {
        using var h = OpenProcess(0x1000, false, pid);          // PROCESS_QUERY_LIMITED_INFORMATION
        if (h.IsInvalid) return null;
        var sb = new StringBuilder(1024);
        var n = (uint)sb.Capacity;
        return QueryFullProcessImageNameW(h, 0, sb, ref n) ? sb.ToString() : null;
    }

    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetNamedPipeServerProcessId(SafePipeHandle h, out uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern SafeProcessHandle OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool QueryFullProcessImageNameW(SafeProcessHandle h, uint flags, StringBuilder name, ref uint size);
}

/// <summary>
/// The decision calls (docs/DESIGN.md 9m) on the control pipe. A <see cref="ContractException"/> with Code "refused" carries the Reason. A
/// <see cref="TimeoutException"/> from <see cref="ConfirmAsync"/> means the outcome is unknown: do not retry, read the state again.
/// </summary>
public sealed class CtlClient(GhostFenceClient wire)
{
    public CtlClient(string pipeName = "ghostfence-ctl") : this(new GhostFenceClient(pipeName, requireImage: true)) { }

    public Task<DecisionPreview> PreviewAsync(string op, IReadOnlyList<string> targets, CancellationToken ct) =>
        wire.CallAsync<DecisionPreview>("ctl.preview", new { op, targets }, ct, 15_000);

    public Task<DecisionResult> ConfirmAsync(string nonce, string stateHash, CancellationToken ct) =>
        wire.CallAsync<DecisionResult>("ctl.confirm", new { nonce, state_hash = stateHash }, ct, 20_000);   // the service waits up to 5 s for its loop, then commits

    public Task CancelAsync(string nonce, CancellationToken ct) => wire.CallAsync<CancelResult>("ctl.cancel", new { nonce }, ct);
}
