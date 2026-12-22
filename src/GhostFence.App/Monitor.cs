using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using Microsoft.Win32;

namespace GhostFence.App;

/// <summary>
/// Normally the GhostFence service does the watching and this app only talks to it. In a checkout with no installed service, the app starts the
/// monitor (GhostFence.Host.exe beside it) itself and can restart both with administrator rights.
/// </summary>
internal static class Monitor
{
    private static string Exe => Path.Combine(AppContext.BaseDirectory, "GhostFence.Host.exe");

    /// <summary>Is the GhostFence service installed? Then it is Windows' job to run it, never this window's.</summary>
    public static bool Service { get; } = ServiceInstalled();

    private static bool ServiceInstalled()
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\GhostFence");
        return key is not null;
    }

    /// <summary>A monitor process exists. Until its pipe answers it is still taking its first look around.</summary>
    public static bool Running => Ours().Any();

    public static bool Elevated => new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);

    private static IEnumerable<Process> Ours() => Process.GetProcessesByName("GhostFence.Host").Where(p =>
    {
        try { return string.Equals(p.MainModule?.FileName, Exe, StringComparison.OrdinalIgnoreCase); }
        catch (Exception e) when (e is Win32Exception or InvalidOperationException) { return true; }   // cannot look: an elevated one, which is ours to leave alone but still counts as running
    });

    public static void EnsureRunning()
    {
        if (Service || !File.Exists(Exe) || Running) return;
        Process.Start(new ProcessStartInfo(Exe) { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = AppContext.BaseDirectory });
    }

    /// <returns>False when a running monitor could not be stopped (it was started as administrator and this window was not).</returns>
    public static bool Stop()
    {
        if (Service) return true;   // closing or elevating this window must never stop the service
        var all = true;
        foreach (var p in Ours())
        {
            try { p.Kill(); p.WaitForExit(5000); }
            catch (Exception e) when (e is Win32Exception or InvalidOperationException) { all = false; }
        }
        return all;
    }

    /// <returns>False when the Windows prompt was declined; nothing changed then.</returns>
    public static bool RestartElevated()
    {
        Stop();
        try
        {
            Process.Start(new ProcessStartInfo(Environment.ProcessPath!, "--restart") { UseShellExecute = true, Verb = "runas" });
            return true;
        }
        catch (Win32Exception) { EnsureRunning(); return false; }
    }
}
