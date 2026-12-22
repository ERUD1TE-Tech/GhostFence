using GhostFence.Replay;

// ghostfence-replay <scenario.json> [--pipe NAME]: speaks the GhostFence pipe contract from a scenario file, so a UI can be
// built and tested without the real monitor. Not a product component; it is never installed.
if (args.Length == 0 || args[0].StartsWith("--"))
{
    Console.Error.WriteLine("usage: GhostFence.Replay <scenario.json> [--pipe NAME]   (default pipe: ghostfence-replay)");
    return 2;
}
var pipeIx = Array.IndexOf(args, "--pipe");
var pipe = pipeIx >= 0 && pipeIx + 1 < args.Length ? args[pipeIx + 1] : "ghostfence-replay";
var scenario = Scenario.Load(args[0]);
using var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };
Console.WriteLine($"replaying '{scenario.Name}' on \\\\.\\pipe\\{pipe} ({scenario.Steps.Count} step(s)); Ctrl+C stops");
await new ReplayServer(pipe, scenario).RunAsync(cts.Token);
return 0;
