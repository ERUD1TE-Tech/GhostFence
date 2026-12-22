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
        var di = Directory.CreateDirectory(dir);
        var sec = new DirectorySecurity();
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
            sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid, null), FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        di.SetAccessControl(sec);
    }
}
