using System.Diagnostics;
using GhostFence.Engine;
using Microsoft.Win32;

// One monitor per pipe: a second copy (a preview run beside the service) would fight over the same database and pipe, so it exits at once.
using var only = new Mutex(false, @"Global\GhostFence.Host." + (Environment.GetEnvironmentVariable("GHOSTFENCE_PIPE") ?? "ghostfence"));
bool owner;
try { owner = only.WaitOne(0); } catch (AbandonedMutexException) { owner = true; }
if (!owner) { Console.Error.WriteLine("GhostFence is already running. This copy is exiting."); return; }

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(o => o.ServiceName = "GhostFence");
builder.Services.AddHostedService<MonitorService>();
builder.Build().Run();

/// <summary>
/// Hints in, findings out. Watchers only enqueue to the HintBus; this loop is the single owner of
/// SQLite and the file inspector. Truth is always the re-scan; events just say when to look.
/// </summary>
sealed class MonitorService(ILogger<MonitorService> log) : BackgroundService
{
    private static readonly TimeSpan Debounce = TimeSpan.FromSeconds(1.5);
    private static readonly TimeSpan Heartbeat = Pipeline.Heartbeat; // bounds staleness if a watcher dies; coverage uses the same unit

    /// <summary>How soon a change to another person's Run key or Startup folder is noticed in service mode (a cheap fingerprint, no hive handles held).</summary>
    private static readonly TimeSpan PeoplePoll = TimeSpan.FromSeconds(30);

    /// <summary>How often the listening-ports sensor is asked to read (the heartbeat reads it too). The switch in Settings stops both.</summary>
    private static readonly TimeSpan ListenerPoll = TimeSpan.FromSeconds(30);
    private volatile bool _listeners = true;

    private static (RegistryKey Hive, string Path, bool Subtree, Area Area)[] Watched() =>
    [
        (Registry.LocalMachine, @"SYSTEM\CurrentControlSet\Services", true, Area.Service),
        (Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", false, Area.Autorun),
        (Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", false, Area.Autorun),
        (Registry.LocalMachine, @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", false, Area.Autorun),
        (Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", false, Area.Autorun),
        (Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", false, Area.Autorun),
        (Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", false, Area.Autorun),
        (Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", false, Area.Autorun),
        (Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", false, Area.Autorun),
        (Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", false, Area.Autorun),
        (Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", false, Area.Autorun),
        (Registry.LocalMachine, AutorunSensor.IfeoKey, true, Area.Autorun),
    ];

    protected override Task ExecuteAsync(CancellationToken ct) => Task.Run(() => Run(ct), ct);

    private void Run(CancellationToken ct)
    {
        var service = Microsoft.Extensions.Hosting.WindowsServices.WindowsServiceHelpers.IsWindowsService();
        var dir = Environment.GetEnvironmentVariable("GHOSTFENCE_DIR") ?? DataDir.Default(service);
        if (service) DataDir.Secure(dir); else Directory.CreateDirectory(dir);
        var started = DateTime.UtcNow;
        long cycles = 0, eventCount = 0, scanMs = 0, refreshMs = 0, maxCycleMs = 0;
        DateTime lastSample = DateTime.MinValue, lastPrune = DateTime.UtcNow;
        var dbPath = Path.Combine(dir, "ghostfence.db");
        using var store = new Store(dbPath);
        Diag.Record(store, "info", "host", "start", $"pid {Environment.ProcessId}, service={service}, data {dir}", DateTime.UtcNow);
        var fi = new FileInspector(store, maxDuty: 0.25);   // hash + signature work may use at most a quarter of one core, even on a cold cache
        // As a service "the current user" is SYSTEM, so the autorun sensor reads every signed-in person's keys and every person's Startup folder instead.
        var autorun = new AutorunSensor(fi, service ? new UserProfiles() : null);
        var sensors = new Dictionary<Area, ISensor>
        {
            [Area.Process] = new ProcessSensor(fi), [Area.Service] = new ServiceSensor(fi),
            [Area.Task] = new TaskSensor(fi), [Area.Autorun] = autorun,
            [Area.Listener] = new ListenerSensor(fi, new NativeListenerSource()),   // runs as SYSTEM here, so owner paths and svchost services resolve (docs/rnd/LISTENERS_DESIGN.md)
        };
        var pipeline = new Pipeline(store, sensors);
        var bus = new HintBus { ProcessGap = TimeSpan.FromSeconds(20), ServiceGap = TimeSpan.FromSeconds(30) };

        if (!Baseline.Exists(store))
        {
            Baseline.Take(store, Inventory.Run(sensors.Values));
            log.LogWarning("First run: baseline taken from the current state. It records what exists now, not what is known good.");
        }
        pipeline.Cycle(Area.All, DateTime.UtcNow);
        Alert(pipeline.Refresh(DateTime.UtcNow));

        using var events = new EventLogSource(bus);
        using var registry = new RegistryWatcher(Watched().Where(k => !service || k.Hive != Registry.CurrentUser), bus.Raise, bus.Report);   // service: HKCU is SYSTEM's own; see PeoplePoller
        using var tasks = new DirectoryWatcher(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "Tasks"),
            true, Area.Task, bus.Raise, bus.Report);
        using var startupAll = new DirectoryWatcher(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), false, Area.Autorun, bus.Raise, bus.Report);
        using var startupUser = service ? null : new DirectoryWatcher(Environment.GetFolderPath(Environment.SpecialFolder.Startup), false, Area.Autorun, bus.Raise, bus.Report);
        using var people = service ? new PeoplePoller(PeoplePoll, autorun.Fingerprint, bus.Raise, bus.Report) : null;
        using var procs = new ProcessPoller(TimeSpan.FromSeconds(2), bus.Raise);
        using var ports = new Timer(_ => { if (_listeners) bus.Raise(Area.Listener); }, null, ListenerPoll, ListenerPoll);   // only a hint: the read happens on the loop thread, and not at all when switched off

        // Read-only local API. It reports health through the bus: only this loop thread may write to SQLite.
        var config = service ? HostConfig.Load(dir, bus.Report) : HostConfig.None;   // which extra accounts may read status (never decide)
        ReportScheduler? reports = null; ReportExporter? exporter = null; LiveLog? liveLog = null;
        try
        {
            ReportFolder.Prepare(dir, service, config.Readers);   // owner-readable findings reports (docs/rnd/FINDINGS_LOG.md); local only
            reports = new ReportScheduler(dir, dbPath, DateTime.UtcNow);
            liveLog = new LiveLog(dir, dbPath);                   // the live findings log (docs/rnd/LIVE_LOG.md): a worker thread, never this loop
            exporter = new ReportExporter(dir, line => bus.Run(s => Ledger.Append(s, line)));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException) { bus.Report("reports", "degraded", "Findings reports are off: " + e.Message); }
        var ipc = new IpcServer(dbPath, Environment.GetEnvironmentVariable("GHOSTFENCE_PIPE") ?? "ghostfence", restricted: service, bus.Report, config.Readers, exporter); // the override lets a test Host run beside a real one
        _ = Task.Run(() => ipc.RunAsync(ct), ct).ContinueWith(
            t => bus.Report("ipc", "error", t.Exception!.GetBaseException().Message), TaskContinuationOptions.OnlyOnFaulted);

        // Decisions: the control pipe only plans and asks; every write is a command the bus runs on THIS thread (see RunCommands below).
        var broker = new DecisionBroker(() => Environment.TickCount64, service ? "service" : "console");
        var inline = new InlineWriter(store);
        var ctl = new CtlServer(dbPath, Environment.GetEnvironmentVariable("GHOSTFENCE_CTL_PIPE") ?? "ghostfence-ctl", service, new CtlApi(broker, bus, new HybridService(dir, service)), report: bus.Report);
        _ = Task.Run(() => ctl.RunAsync(ct), ct).ContinueWith(
            t => bus.Report("ctl", "error", t.Exception!.GetBaseException().Message), TaskContinuationOptions.OnlyOnFaulted);

        // The first read is the snapshot. Later it is only moved by an audit-policy event, so a change made while the service was down is still
        // compared with the old state when its event is caught up.
        if (!AuditState.HasSnapshot(store)) _ = AuditState.Refresh(store, DateTime.UtcNow);
        events.Current = Settings.Read(store, DateTime.UtcNow);
        events.Start();
        events.CatchUp(pipeline, DateTime.UtcNow);
        log.LogInformation("GhostFence monitoring (data: {Dir}).", dir);

        var failures = 0;
        while (!ct.IsCancellationRequested)
        {
            HintBus.Batch batch;
            try { batch = bus.NextAsync(Debounce, Heartbeat, ct).GetAwaiter().GetResult(); }
            catch (OperationCanceledException) { break; }
            var now = DateTime.UtcNow;
            try
            {
                var decided = bus.RunCommands(store);   // decisions first: a person is waiting on them
                events.Current = Settings.Read(store, now);   // feature switches take effect here; a snooze that has ended is noticed here too
                _listeners = events.Current.On(Settings.ListeningPorts);
                var areas = Settings.Active(events.Current, batch.Areas);   // switched off: the sensor is not read; what it recorded stays
                broker.Sweep(inline);                    // abandoned previews get their "expired" row within about a heartbeat
                // Liveness + memory trend, at least every heartbeat: "service is Running" must not be mistaken for "monitoring".
                if (areas != Area.None) cycles++;
                eventCount += batch.Events.Count;
                using (var me = Process.GetCurrentProcess())
                    pipeline.Health("host", "ok", $"pid {Environment.ProcessId}, up since {started:u}, working set {Environment.WorkingSet / 1048576} MB, cpu {me.TotalProcessorTime.TotalSeconds:0.0} s, rescans {cycles}, events {eventCount}, hints {bus.HintCounts}, scan {scanMs} ms, incidents {refreshMs} ms", now);
                foreach (var (name, status, detail) in batch.Health) pipeline.Health(name, status, detail, now);
                if (bus.DroppedEvents > 0) pipeline.Health("bus", "degraded", $"dropped {bus.DroppedEvents} events", now);
                var sw = Stopwatch.StartNew();
                // Health is already written above, so a failing ingest cannot hide it. Drops are recorded as gaps before the events that survived.
                foreach (var g in batch.Gaps ?? [])
                    pipeline.RecordGap(g.Channel, "bus_overflow", g.FromRecord > 0 ? g.FromRecord : null, g.ToRecord > 0 ? g.ToRecord : null, g.FromTime, g.ToTime, g.Lost, now);
                pipeline.IngestBatch(batch.Events, batch.Skips, now);   // chunks of 500, each one transaction
                var cycleStart = sw.ElapsedMilliseconds;
                var before = store.Revision;
                if (areas != Area.None) pipeline.Cycle(areas, now);
                // The 30-second listener read changes nothing a person can see unless a finding moved: then the incident rebuild is skipped.
                var quietListenerRead = areas == Area.Listener && store.Revision == before;
                // Adaptive cap on the dominant cost: at least 20 s between process rescans, and 60x the last one's duration on a slow machine.
                if ((areas & Area.Process) != 0) bus.ProcessGap = TimeSpan.FromMilliseconds(Math.Max(20_000, 60 * (sw.ElapsedMilliseconds - cycleStart)));
                scanMs += sw.ElapsedMilliseconds;
                maxCycleMs = Math.Max(maxCycleMs, sw.ElapsedMilliseconds);
                sw.Restart();
                if (decided > 0 || batch.Events.Count > 0 || (areas != Area.None && !quietListenerRead)) Alert(pipeline.Refresh(now));   // a decision never delivers an alert it did not raise (consumeAlerts is the monitor's, not the window's)
                refreshMs += sw.ElapsedMilliseconds;
                failures = 0;
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                // Any unexpected failure is recorded and survived (this batch is lost); a persistent one stops the service
                // so its recovery policy restarts it, instead of the monitor looping blind.
                log.LogError(e, "Monitor cycle failed ({Failures} in a row).", ++failures);
                Diag.Error(store, "host", "cycle_failed", e, now);
                if (failures >= 5) throw;
            }

            try { reports?.Poll(store, now); }
            catch (Microsoft.Data.Sqlite.SqliteException e) { log.LogWarning(e, "Report scheduling failed."); }
            liveLog?.Poll(store, now);   // two cheap queries; a changed state starts one background worker, a failure is recorded once

            if (now - lastSample >= Diag.SampleEvery)
            {
                try
                {
                    using var me = Process.GetCurrentProcess();
                    Diag.Sample(store, new HostSample(me.TotalProcessorTime.TotalSeconds, me.WorkingSet64 / 1048576.0, me.PrivateMemorySize64 / 1048576.0,
                        me.HandleCount, me.Threads.Count, cycles, eventCount, bus.DroppedEvents, scanMs, refreshMs, maxCycleMs), now);
                    lastSample = now;
                    maxCycleMs = 0;
                    if (now - lastPrune > TimeSpan.FromDays(1)) { Diag.Prune(store, now); lastPrune = now; }
                }
                catch (Microsoft.Data.Sqlite.SqliteException e) { log.LogWarning(e, "Could not record a metrics sample."); }
            }
        }
        bus.Close();                                            // a confirm still waiting gets "busy" now, not after its timeout
        Diag.Record(store, "info", "host", "stop", "stopped cleanly", DateTime.UtcNow);
        log.LogInformation("GhostFence stopped.");
    }

    // The incident is the only alert unit: related findings and events arrive as one alert.
    private void Alert(IEnumerable<Incident> incidents)
    {
        foreach (var i in incidents)
            log.Log(i.Severity == "Critical" ? LogLevel.Critical : LogLevel.Warning,
                "ALERT {Id} {Severity} risk {Risk:0} confidence {Confidence:0.00}: {Title}. Run `ghostfence incident <id>` for the explanation.",
                i.Id, i.Severity, i.Risk, i.Confidence, i.Title);
    }
}
