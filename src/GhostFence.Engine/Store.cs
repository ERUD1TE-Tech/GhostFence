using Microsoft.Data.Sqlite;

namespace GhostFence.Engine;

/// <summary>SQLite state/evidence store (WAL, versioned migrations). Single-writer by design.</summary>
public sealed class Store : IDisposable
{
    // Ordered migrations; index+1 is the schema version stored in PRAGMA user_version.
    private static readonly string[] Migrations =
    [
        """
        CREATE TABLE observations (
          id INTEGER PRIMARY KEY, ts TEXT NOT NULL, schema_version INTEGER NOT NULL,
          source TEXT NOT NULL, category TEXT NOT NULL, action TEXT NOT NULL,
          entity_key TEXT NOT NULL, exe_path TEXT, command_line TEXT, user TEXT,
          parent_key TEXT, hash TEXT, signer TEXT, signature_status TEXT, raw_id INTEGER);
        CREATE INDEX ix_obs_entity ON observations(entity_key, ts);
        CREATE TABLE raw_payload (id INTEGER PRIMARY KEY, data TEXT NOT NULL);
        CREATE TABLE entities (
          key TEXT PRIMARY KEY, category TEXT NOT NULL,
          first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
          exe_path TEXT, hash TEXT, signer TEXT, signature_status TEXT);
        CREATE TABLE baseline_state (key TEXT PRIMARY KEY, baselined_at TEXT NOT NULL);
        CREATE TABLE audit_ledger (
          seq INTEGER PRIMARY KEY, ts TEXT NOT NULL, prev_hash TEXT NOT NULL,
          hash TEXT NOT NULL, payload TEXT NOT NULL);
        """,
        // v2: baseline keeps what is needed to explain a change; file_cache = hash+signature per file.
        """
        DROP TABLE baseline_state;
        CREATE TABLE baseline_state (
          key TEXT PRIMARY KEY, category TEXT NOT NULL, baselined_at TEXT NOT NULL,
          fingerprint TEXT NOT NULL, exe_path TEXT, command_line TEXT, hash TEXT,
          signer TEXT, sig_status TEXT);
        CREATE TABLE file_cache (
          path TEXT PRIMARY KEY, size INTEGER NOT NULL, mtime_ticks INTEGER NOT NULL,
          hash TEXT NOT NULL, sig_status TEXT NOT NULL, signer TEXT, verified_at TEXT NOT NULL);
        """,
        // v3: findings lifecycle (dedupe/resolve), sensor health, event-log catch-up cursor.
        """
        CREATE TABLE findings (
          key TEXT PRIMARY KEY, category TEXT NOT NULL, class TEXT NOT NULL, notable INTEGER NOT NULL,
          fingerprint TEXT NOT NULL, reasons TEXT NOT NULL, exe_path TEXT,
          first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, status TEXT NOT NULL);
        CREATE TABLE sensor_health (
          name TEXT PRIMARY KEY, updated_at TEXT NOT NULL, status TEXT NOT NULL, detail TEXT);
        CREATE TABLE event_cursor (channel TEXT PRIMARY KEY, last_time TEXT NOT NULL);
        """,
        // v4: findings keep what correlation needs; incidents = the only alert unit (body = JSON, factors stored, score derived).
        """
        ALTER TABLE findings ADD COLUMN hash TEXT;
        ALTER TABLE findings ADD COLUMN user TEXT;
        ALTER TABLE findings ADD COLUMN signer TEXT;
        ALTER TABLE findings ADD COLUMN sig_status TEXT;
        ALTER TABLE findings ADD COLUMN command_line TEXT;
        CREATE TABLE incidents (
          id TEXT PRIMARY KEY, status TEXT NOT NULL, severity TEXT NOT NULL, risk REAL NOT NULL,
          confidence REAL NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
          alerted_severity TEXT, body TEXT NOT NULL);
        """,
        // v5: user-approved response actions (propose -> approve -> apply -> undo), prior state kept for undo.
        """
        CREATE TABLE actions (
          id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT NOT NULL, kind TEXT NOT NULL, target TEXT NOT NULL,
          status TEXT NOT NULL, prior TEXT NOT NULL, preview TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '',
          proposed_at TEXT NOT NULL, decided_at TEXT);
        CREATE INDEX ix_actions_target ON actions(target, status);
        """,
        // v6: trust decisions bind to an exact (key, fingerprint); a changed fingerprint stops matching, so it resurfaces.
        """
        CREATE TABLE trust_decisions (
          id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL, fingerprint TEXT NOT NULL, summary TEXT NOT NULL,
          note TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, revoked_at TEXT);
        CREATE INDEX ix_trust_key ON trust_decisions(key, fingerprint);
        """,
        // v7: UI contract. `revision` moves only when something a person could see changes (triggers, so the CLI, a second
        // writer process, is covered too, in the writer's own transaction). last_seen churn and heartbeats do not move it.
        // alert_seq/alerted_at make an alert durable and orderable; sensor_health gets numbers so coverage needs no text parsing.
        """
        CREATE TABLE meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL) WITHOUT ROWID;
        INSERT INTO meta VALUES ('revision',0),('alert_seq',0);
        ALTER TABLE incidents ADD COLUMN alert_seq INTEGER;
        ALTER TABLE incidents ADD COLUMN alerted_at TEXT;
        ALTER TABLE sensor_health ADD COLUMN items INTEGER;
        ALTER TABLE sensor_health ADD COLUMN hidden INTEGER;
        ALTER TABLE sensor_health ADD COLUMN uninspected INTEGER;
        CREATE TRIGGER rev_inc_i AFTER INSERT ON incidents BEGIN UPDATE meta SET value=value+1 WHERE key='revision'; END;
        CREATE TRIGGER rev_inc_u AFTER UPDATE ON incidents
          WHEN old.status IS NOT new.status OR old.severity IS NOT new.severity OR old.alerted_severity IS NOT new.alerted_severity OR old.body IS NOT new.body
          BEGIN UPDATE meta SET value=value+1 WHERE key='revision'; END;
        CREATE TRIGGER rev_fnd_i AFTER INSERT ON findings BEGIN UPDATE meta SET value=value+1 WHERE key='revision'; END;
        CREATE TRIGGER rev_fnd_u AFTER UPDATE ON findings
          WHEN old.status IS NOT new.status OR old.fingerprint IS NOT new.fingerprint OR old.class IS NOT new.class OR old.notable IS NOT new.notable OR old.reasons IS NOT new.reasons
          BEGIN UPDATE meta SET value=value+1 WHERE key='revision'; END;
        CREATE TRIGGER rev_trust_i AFTER INSERT ON trust_decisions BEGIN UPDATE meta SET value=value+1 WHERE key='revision'; END;
        CREATE TRIGGER rev_trust_u AFTER UPDATE ON trust_decisions BEGIN UPDATE meta SET value=value+1 WHERE key='revision'; END;
        CREATE TRIGGER rev_act_i AFTER INSERT ON actions BEGIN UPDATE meta SET value=value+1 WHERE key='revision'; END;
        CREATE TRIGGER rev_act_u AFTER UPDATE ON actions WHEN old.status IS NOT new.status BEGIN UPDATE meta SET value=value+1 WHERE key='revision'; END;
        CREATE TRIGGER rev_health_i AFTER INSERT ON sensor_health BEGIN UPDATE meta SET value=value+1 WHERE key='revision'; END;
        CREATE TRIGGER rev_health_u AFTER UPDATE ON sensor_health WHEN old.status IS NOT new.status BEGIN UPDATE meta SET value=value+1 WHERE key='revision'; END;
        """,
        // v8: local diagnostics for the weekly review (nothing leaves the machine). diag = one row per (day, source, code) with a
        // count and a first sample, so a failing sensor cannot flood the database; metrics = one host sample every few minutes.
        // Health transitions are logged by trigger, so every writer is covered and flapping shows up as a count. A sensor that
        // cannot see something (needs elevation) is a coverage gap, level warn; only a fault in GhostFence itself is level error.
        """
        CREATE TABLE diag (day TEXT NOT NULL, source TEXT NOT NULL, code TEXT NOT NULL, level TEXT NOT NULL, n INTEGER NOT NULL,
          first_ts TEXT NOT NULL, last_ts TEXT NOT NULL, sample TEXT NOT NULL, PRIMARY KEY (day, source, code)) WITHOUT ROWID;
        CREATE TABLE metrics (ts TEXT PRIMARY KEY, cpu_s REAL, ws_mb REAL, private_mb REAL, handles INTEGER, threads INTEGER,
          cycles INTEGER, events INTEGER, dropped INTEGER, scan_ms INTEGER, refresh_ms INTEGER, max_cycle_ms INTEGER,
          db_mb REAL, open_incidents INTEGER, open_findings INTEGER, revision INTEGER) WITHOUT ROWID;
        CREATE TRIGGER diag_health_i AFTER INSERT ON sensor_health WHEN new.status<>'ok' BEGIN
          INSERT INTO diag(day,source,code,level,n,first_ts,last_ts,sample)
          VALUES (substr(new.updated_at,1,10),'health',new.name||' '||new.status,CASE WHEN new.status='error' AND new.name NOT LIKE 'sensor:%' THEN 'error' ELSE 'warn' END,1,new.updated_at,new.updated_at,COALESCE(new.detail,''))
          ON CONFLICT(day,source,code) DO UPDATE SET n=n+1,last_ts=excluded.last_ts;
        END;
        CREATE TRIGGER diag_health_u AFTER UPDATE ON sensor_health WHEN old.status IS NOT new.status BEGIN
          INSERT INTO diag(day,source,code,level,n,first_ts,last_ts,sample)
          VALUES (substr(new.updated_at,1,10),'health',new.name||' '||new.status,CASE WHEN new.status='ok' THEN 'info' WHEN new.status='error' AND new.name NOT LIKE 'sensor:%' THEN 'error' ELSE 'warn' END,1,new.updated_at,new.updated_at,COALESCE(new.detail,''))
          ON CONFLICT(day,source,code) DO UPDATE SET n=n+1,last_ts=excluded.last_ts;
        END;
        """,
        // v9: GhostFence's own installed files (exact path + SHA-256), written only by the elevated installer (`ghostfence self set`).
        "CREATE TABLE self_files (path_lower TEXT PRIMARY KEY, sha256 TEXT NOT NULL, added_at TEXT NOT NULL) WITHOUT ROWID;",
        // v10: what Windows is told to record, per audit subcategory (guid), as last read. An audit-policy event is read against this, not guessed from its codes.
        "CREATE TABLE audit_state (guid TEXT PRIMARY KEY, name TEXT NOT NULL, success INTEGER NOT NULL, failure INTEGER NOT NULL, seen_at TEXT NOT NULL) WITHOUT ROWID;",
        // v11: loss-aware event ingestion. A bookmark is the last record id (in one log generation) whose evidence is committed, written in the
        // same transaction as that evidence. A gap is a range GhostFence knows it did not see, with the reason. Seeded from event_cursor (record id 0
        // = unknown, so the first catch-up falls back to time and invents no gap); event_cursor itself is left in place, no longer read.
        """
        CREATE TABLE event_bookmark (channel TEXT PRIMARY KEY, generation INTEGER NOT NULL, last_record_id INTEGER NOT NULL,
          last_time TEXT NOT NULL, last_commit_at TEXT NOT NULL) WITHOUT ROWID;
        CREATE TABLE event_gap (id INTEGER PRIMARY KEY, channel TEXT NOT NULL, reason TEXT NOT NULL, from_record INTEGER, to_record INTEGER,
          from_time TEXT, to_time TEXT, lost INTEGER, detected_at TEXT NOT NULL, open INTEGER NOT NULL DEFAULT 1);
        INSERT INTO event_bookmark SELECT channel,0,0,last_time,last_time FROM event_cursor;
        CREATE TRIGGER rev_gap_i AFTER INSERT ON event_gap BEGIN UPDATE meta SET value=value+1 WHERE key='revision'; END;
        """,
        // v12: every stored fingerprint says which formula made it (1 = path|hash|command line, 2 = typed canonical form). Every existing row is
        // version 1 and stays that way until the item is seen unchanged under version 1, then it is upgraded silently (see Baseline.Upgrade).
        """
        ALTER TABLE baseline_state ADD COLUMN fp_version INTEGER NOT NULL DEFAULT 1;
        ALTER TABLE findings ADD COLUMN fp_version INTEGER NOT NULL DEFAULT 1;
        ALTER TABLE trust_decisions ADD COLUMN fp_version INTEGER NOT NULL DEFAULT 1;
        """,
        // v13: trust library. expires_at (NULL = no expiry, so every existing row keeps its meaning); an expired row stops matching, so the finding
        // reopens through normal evaluation. revoked_reason / updated_at keep a revoke explainable.
        """
        ALTER TABLE trust_decisions ADD COLUMN expires_at TEXT;
        ALTER TABLE trust_decisions ADD COLUMN revoked_reason TEXT;
        ALTER TABLE trust_decisions ADD COLUMN updated_at TEXT;
        """,
        // v14: settings (docs/rnd/SETTINGS_DESIGN.md). An absent row means the default (alert level Quiet). A database that already holds findings or ledger rows is an
        // existing install and keeps today's Balanced behaviour until the owner changes it. The triggers move the UI revision, like every other visible change.
        """
        CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL, expires_at TEXT) WITHOUT ROWID;
        INSERT INTO settings(key,value,updated_at) SELECT 'alert_level','balanced',strftime('%Y-%m-%dT%H:%M:%fZ','now')
          WHERE EXISTS (SELECT 1 FROM findings) OR EXISTS (SELECT 1 FROM audit_ledger);
        CREATE TRIGGER rev_settings_i AFTER INSERT ON settings BEGIN UPDATE meta SET value=value+1 WHERE key='revision'; END;
        CREATE TRIGGER rev_settings_u AFTER UPDATE ON settings BEGIN UPDATE meta SET value=value+1 WHERE key='revision'; END;
        """,
        // v15: the last answer from the optional online file check (docs/rnd/HYBRID_ANALYSIS.md), one row per SHA-256: the last found / no-report answer and when it was checked. (expires_at is no longer used; it holds checked_at.)
        // Nothing here is a risk input; no key material is ever stored in the database.
        """
        CREATE TABLE hybrid_cache (sha256 TEXT PRIMARY KEY, status TEXT NOT NULL, verdict TEXT, threat_score INTEGER, scanner_count INTEGER,
          last_analysis TEXT, checked_at TEXT NOT NULL, expires_at TEXT NOT NULL) WITHOUT ROWID;
        """,
    ];

    /// <summary>While set (one ingest chunk), every command without its own transaction joins this one, so helpers that take none still commit together.</summary>
    internal SqliteTransaction? Ambient { get; set; }

    public SqliteConnection Conn { get; }

    /// <param name="readOnly">A read-only connection can never write or migrate; the IPC API uses it so it cannot corrupt state.</param>
    public Store(string path, bool readOnly = false)
    {
        Conn = new SqliteConnection(new SqliteConnectionStringBuilder
        { DataSource = path, Mode = readOnly ? SqliteOpenMode.ReadOnly : SqliteOpenMode.ReadWriteCreate }.ToString());
        Conn.Open();
        // busy_timeout: the CLI may read/baseline while the service writes.
        Exec(readOnly ? "PRAGMA busy_timeout=5000;"
            : "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;");
        if (!readOnly) Migrate();
    }

    public int SchemaVersion => (int)(long)Scalar("PRAGMA user_version")!;

    /// <summary>Moves when something a person could see changed (see migration v7). Safe to poll.</summary>
    public long Revision => (long)Scalar("SELECT value FROM meta WHERE key='revision'")!;

    private void Migrate()
    {
        for (var v = SchemaVersion; v < Migrations.Length; v++)
        {
            using var tx = Conn.BeginTransaction();
            Exec(Migrations[v], tx);
            Exec($"PRAGMA user_version={v + 1}", tx);
            tx.Commit();
        }
    }

    public long Insert(Observation o)
    {
        if (Ambient is { } a) return Insert(o, a);
        using var tx = Conn.BeginTransaction();
        var id = Insert(o, tx);
        tx.Commit();
        return id;
    }

    /// <summary>One transaction for a whole scan.</summary>
    public void InsertMany(IEnumerable<Observation> all)
    {
        using var tx = Conn.BeginTransaction();
        InsertMany(all, tx);
        tx.Commit();
    }

    internal void InsertMany(IEnumerable<Observation> all, SqliteTransaction tx)
    {
        foreach (var o in all) Insert(o, tx);
    }

    internal List<object?[]> Rows(string sql, params (string, object?)[] p) => Rows(null, sql, p);

    /// <summary>Inside a transaction every command must carry it (the provider refuses otherwise).</summary>
    internal List<object?[]> Rows(SqliteTransaction? tx, string sql, params (string, object?)[] p)
    {
        using var c = Cmd(sql, tx, p);
        using var r = c.ExecuteReader();
        var rows = new List<object?[]>();
        while (r.Read())
        {
            var row = new object?[r.FieldCount];
            for (var i = 0; i < row.Length; i++) row[i] = r.IsDBNull(i) ? null : r.GetValue(i);
            rows.Add(row);
        }
        return rows;
    }

    private long Insert(Observation o, SqliteTransaction tx)
    {
        long? rawId = null;
        if (o.RawPayload is not null)
        {
            rawId = Insert("INSERT INTO raw_payload(data) VALUES($d) RETURNING id", tx, ("$d", o.RawPayload));
        }
        var id = Insert("""
            INSERT INTO observations(ts,schema_version,source,category,action,entity_key,exe_path,
              command_line,user,parent_key,hash,signer,signature_status,raw_id)
            VALUES($ts,$sv,$src,$cat,$act,$key,$path,$cmd,$user,$parent,$hash,$signer,$sig,$raw)
            RETURNING id
            """, tx,
            ("$ts", Iso(o.TimestampUtc)), ("$sv", o.SchemaVersion), ("$src", o.Source),
            ("$cat", o.Category.ToString()), ("$act", o.Action), ("$key", o.EntityKey),
            ("$path", o.ExecutablePath), ("$cmd", o.CommandLine), ("$user", o.User),
            ("$parent", o.ParentKey), ("$hash", o.Hash), ("$signer", o.Signer),
            ("$sig", o.SignatureStatus), ("$raw", rawId));
        Upsert(o, tx);
        return id;
    }

    private void Upsert(Observation o, SqliteTransaction tx) => Exec("""
        INSERT INTO entities(key,category,first_seen,last_seen,exe_path,hash,signer,signature_status)
        VALUES($key,$cat,$ts,$ts,$path,$hash,$signer,$sig)
        ON CONFLICT(key) DO UPDATE SET last_seen=$ts,
          exe_path=COALESCE($path,exe_path), hash=COALESCE($hash,hash),
          signer=COALESCE($signer,signer), signature_status=COALESCE($sig,signature_status)
        """, tx,
        ("$key", o.EntityKey), ("$cat", o.Category.ToString()), ("$ts", Iso(o.TimestampUtc)),
        ("$path", o.ExecutablePath), ("$hash", o.Hash), ("$signer", o.Signer), ("$sig", o.SignatureStatus));

    internal static string Iso(DateTime utc) => utc.ToUniversalTime().ToString("O");

    internal object? Scalar(string sql, SqliteTransaction? tx = null, params (string, object?)[] p)
    {
        using var c = Cmd(sql, tx, p);
        return c.ExecuteScalar();
    }

    internal long Insert(string sql, SqliteTransaction tx, params (string, object?)[] p) =>
        (long)Scalar(sql, tx, p)!;

    internal void Exec(string sql, SqliteTransaction? tx = null, params (string, object?)[] p)
    {
        using var c = Cmd(sql, tx, p);
        c.ExecuteNonQuery();
    }

    private SqliteCommand Cmd(string sql, SqliteTransaction? tx, (string, object?)[] p)
    {
        var c = Conn.CreateCommand();
        c.CommandText = sql;
        c.Transaction = tx ?? Ambient;
        foreach (var (n, v) in p) c.Parameters.AddWithValue(n, v ?? DBNull.Value);
        return c;
    }

    public void Dispose() => Conn.Dispose();
}
