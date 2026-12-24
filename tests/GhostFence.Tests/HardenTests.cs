using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using GhostFence.Engine;

namespace GhostFence.Tests;

public class HardenTests
{
    private const string Svc = @"C:\ProgramData\GhostFence\ghostfence.db";

    [Fact]
    public void The_cli_refuses_writes_to_the_service_db_while_the_host_runs_unless_offline()
    {
        Assert.Contains("GhostFence is running", CliWriteGuard.Refusal(Svc, false, () => true, Svc));
        Assert.Contains("GhostFence is running", CliWriteGuard.Refusal(Svc.ToLowerInvariant(), false, () => true, Svc));
        Assert.Null(CliWriteGuard.Refusal(Svc, true, () => true, Svc));      // documented offline flag
        Assert.Null(CliWriteGuard.Refusal(Svc, false, () => false, Svc));    // nothing running
        Assert.Null(CliWriteGuard.Refusal(Path.Combine(Path.GetTempPath(), "x.db"), false, () => true, Svc));   // a different database
    }

    [Fact]
    public void Secure_refuses_a_directory_reached_through_a_junction()
    {
        var root = Path.Combine(Path.GetTempPath(), $"gf-junc-{Guid.NewGuid():N}");
        var real = Path.Combine(root, "real");
        var link = Path.Combine(root, "link");
        Directory.CreateDirectory(real);
        try
        {
            using (var p = Process.Start(new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{real}\"") { CreateNoWindow = true, RedirectStandardOutput = true })!)
            { p.StandardOutput.ReadToEnd(); p.WaitForExit(); Assert.Equal(0, p.ExitCode); }
            Assert.Throws<InvalidOperationException>(() => DataDir.Secure(link));
            Assert.Throws<InvalidOperationException>(() => DataDir.Secure(Path.Combine(link, "data")));   // an ancestor is the link
            Assert.False(Directory.Exists(Path.Combine(real, "data")));                                  // nothing was created behind it
        }
        finally { Directory.Delete(link); Directory.Delete(root, true); }
    }

    [Fact]
    public void The_acl_check_flags_a_writable_entry_for_anyone_else_or_inheritance()
    {
        var ok = new DirectorySecurity();
        ok.SetAccessRuleProtection(true, false);
        ok.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, AccessControlType.Allow));
        Assert.Null(DataDir.Unexpected(ok));

        var bad = new DirectorySecurity();
        bad.SetAccessRuleProtection(true, false);
        bad.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null), FileSystemRights.Modify, AccessControlType.Allow));
        Assert.Contains("S-1-1-0", DataDir.Unexpected(bad));

        var readOnly = new DirectorySecurity();
        readOnly.SetAccessRuleProtection(true, false);
        readOnly.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null), FileSystemRights.ReadAndExecute, AccessControlType.Allow));
        Assert.Null(DataDir.Unexpected(readOnly));   // read is not "writable"

        Assert.NotNull(DataDir.Unexpected(new DirectorySecurity()));   // inheriting
    }
}
