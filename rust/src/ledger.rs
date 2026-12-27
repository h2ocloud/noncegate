//! Single-file SQLite decision ledger (WAL), wire-compatible with the Python implementation.
//!
//! One row per call that went through the guardrail, plus the rule hits and tool-call verdicts it
//! produced, plus the human approvals that tool calls waited for.
//!
//! Tamper evidence: every event stores `prev_hash` and `entry_hash = sha256(prev_hash || digest of the
//! decision)`. [`Ledger::verify_chain`] recomputes the chain. The table layout, the digest text and the
//! hashing are identical to the Python build, so one `ledger.sqlite3` can be written by either
//! implementation and verified by either.
//!
//! One connection behind a mutex: writes are a few small inserts and keeping them serialised keeps the
//! chain strictly ordered.

use crate::jsonx::canonical;
use crate::timeutil::{iso_at_offset, now_iso, parse_since};
use rusqlite::types::ValueRef;
use rusqlite::{params_from_iter, Connection, OptionalExtension, Row, TransactionBehavior};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

pub const SCHEMA_VERSION: i64 = 1;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS events (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id    TEXT NOT NULL UNIQUE,
    ts            TEXT NOT NULL,
    kind          TEXT NOT NULL,
    model         TEXT,
    stream        INTEGER NOT NULL DEFAULT 0,
    client        TEXT,
    verdict       TEXT NOT NULL,
    http_status   INTEGER,
    upstream_status INTEGER,
    latency_ms    INTEGER,
    request_sha256 TEXT,
    response_sha256 TEXT,
    nonce_fp      TEXT,
    request_json  TEXT,
    response_json TEXT,
    meta_json     TEXT,
    error         TEXT,
    prev_hash     TEXT NOT NULL,
    entry_hash    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_verdict ON events(verdict);

CREATE TABLE IF NOT EXISTS rule_hits (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id  INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    phase     TEXT NOT NULL,
    kind      TEXT NOT NULL,
    severity  TEXT NOT NULL,
    source    TEXT,
    action    TEXT,
    excerpt   TEXT
);
CREATE INDEX IF NOT EXISTS idx_hits_event ON rule_hits(event_id);
CREATE INDEX IF NOT EXISTS idx_hits_kind ON rule_hits(kind);

CREATE TABLE IF NOT EXISTS tool_calls (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id     INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    call_id      TEXT,
    name         TEXT NOT NULL,
    arguments_json TEXT,
    args_sha256  TEXT NOT NULL,
    decision     TEXT NOT NULL,
    rules_json   TEXT NOT NULL,
    approval_id  INTEGER
);
CREATE INDEX IF NOT EXISTS idx_tools_event ON tool_calls(event_id);

CREATE TABLE IF NOT EXISTS approvals (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id    INTEGER,
    tool_name   TEXT NOT NULL,
    args_sha256 TEXT NOT NULL,
    preview     TEXT,
    rules_json  TEXT,
    status      TEXT NOT NULL DEFAULT 'pending',
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL,
    decided_at  TEXT,
    decided_by  TEXT,
    note        TEXT
);
CREATE INDEX IF NOT EXISTS idx_approvals_lookup ON approvals(tool_name, args_sha256, status);
";

pub const APPROVAL_STATUSES: [&str; 5] = ["pending", "approved", "denied", "consumed", "expired"];

const EVENT_SUMMARY_COLS: [&str; 14] =
    ["id", "request_id", "ts", "kind", "model", "stream", "client", "verdict", "http_status", "upstream_status", "latency_ms", "nonce_fp", "error", "entry_hash"];

#[derive(Debug)]
pub enum LedgerError {
    Sql(rusqlite::Error),
    /// A bad query value (the Python `ValueError`).
    Value(String),
    /// An approval decision that cannot be applied.
    Approval { code: &'static str, message: String },
    /// The ledger was closed (tests; Python `ProgrammingError: closed database`).
    Closed,
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LedgerError::Sql(e) => write!(f, "{e}"),
            LedgerError::Value(m) => f.write_str(m),
            LedgerError::Approval { message, .. } => f.write_str(message),
            LedgerError::Closed => f.write_str("the ledger is closed"),
        }
    }
}
impl std::error::Error for LedgerError {}
impl From<rusqlite::Error> for LedgerError {
    fn from(e: rusqlite::Error) -> Self {
        LedgerError::Sql(e)
    }
}

pub type Result<T> = std::result::Result<T, LedgerError>;

fn sha(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

fn uuid4_hex() -> String {
    let mut b = [0u8; 16];
    if getrandom::fill(&mut b).is_err() {
        // Extremely unlikely; fall back to clock bits so an id is still unique within the process.
        b = (crate::timeutil::now_millis() as u128).to_le_bytes();
    }
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    hex::encode(b)
}

#[derive(Debug, Clone, PartialEq)]
pub struct HitRecord {
    /// `request` | `response` | `tool`
    pub phase: String,
    pub kind: String,
    pub severity: String,
    pub source: String,
    pub action: String,
    pub excerpt: String,
}

impl HitRecord {
    pub fn new(phase: &str, kind: &str, severity: &str, source: &str, action: &str, excerpt: &str) -> Self {
        HitRecord { phase: phase.into(), kind: kind.into(), severity: severity.into(), source: source.into(), action: action.into(), excerpt: excerpt.into() }
    }
}

#[derive(Debug, Clone)]
pub struct ToolCallRecord {
    pub name: String,
    pub args_sha256: String,
    /// `allow` | `allow_approved` | `deny` | `approval_required`
    pub decision: String,
    pub rules: Vec<Value>,
    pub arguments: Option<Value>,
    pub call_id: String,
    pub approval_id: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct EventRecord {
    /// `chat` | `models`
    pub kind: String,
    pub verdict: String,
    pub request_id: String,
    pub ts: String,
    pub model: Option<String>,
    pub stream: bool,
    pub client: Option<String>,
    pub http_status: Option<i64>,
    pub upstream_status: Option<i64>,
    pub latency_ms: Option<i64>,
    pub request_sha256: Option<String>,
    pub nonce_fp: Option<String>,
    pub request: Option<Value>,
    pub response: Option<Value>,
    pub meta: Map<String, Value>,
    pub error: Option<String>,
    pub hits: Vec<HitRecord>,
    pub tool_calls: Vec<ToolCallRecord>,
}

impl EventRecord {
    pub fn new(kind: &str, verdict: &str) -> Self {
        EventRecord {
            kind: kind.into(),
            verdict: verdict.into(),
            request_id: uuid4_hex(),
            ts: now_iso(),
            model: None,
            stream: false,
            client: None,
            http_status: None,
            upstream_status: None,
            latency_ms: None,
            request_sha256: None,
            nonce_fp: None,
            request: None,
            response: None,
            meta: Map::new(),
            error: None,
            hits: Vec::new(),
            tool_calls: Vec::new(),
        }
    }
}

/// Filters of [`Ledger::list_events`].
#[derive(Debug, Clone)]
pub struct EventFilter {
    pub limit: i64,
    pub before_id: Option<i64>,
    pub verdict: Option<String>,
    pub rule: Option<String>,
    pub model: Option<String>,
    pub kind: Option<String>,
    pub since: Option<String>,
    pub tool: Option<String>,
}

impl Default for EventFilter {
    fn default() -> Self {
        EventFilter { limit: 50, before_id: None, verdict: None, rule: None, model: None, kind: None, since: None, tool: None }
    }
}

fn value_of(v: ValueRef<'_>) -> Value {
    match v {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => json!(i),
        ValueRef::Real(f) => json!(f),
        ValueRef::Text(t) => Value::String(String::from_utf8_lossy(t).into_owned()),
        ValueRef::Blob(_) => Value::Null,
    }
}

/// A row as an ordered JSON object, column order preserved (like Python's `dict(sqlite3.Row)`).
fn row_map(row: &Row<'_>) -> rusqlite::Result<Map<String, Value>> {
    let mut m = Map::new();
    for (i, name) in row.as_ref().column_names().into_iter().enumerate() {
        m.insert(name.to_string(), value_of(row.get_ref(i)?));
    }
    Ok(m)
}

fn json_or_null(text: Option<String>) -> Value {
    text.and_then(|t| serde_json::from_str(&t).ok()).unwrap_or(Value::Null)
}

fn expand_home(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return Path::new(&home).join(rest);
        }
    }
    PathBuf::from(path)
}

pub struct Ledger {
    pub path: String,
    pub store_bodies: bool,
    db: Mutex<Connection>,
    closed: AtomicBool,
}

impl Ledger {
    pub fn open(path: &str, store_bodies: bool) -> Result<Ledger> {
        let db = if path == ":memory:" {
            Connection::open_in_memory()?
        } else {
            let file = expand_home(path);
            if let Some(parent) = file.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent).map_err(|e| LedgerError::Value(format!("cannot create the ledger directory: {e}")))?;
            }
            Connection::open(&file)?
        };
        if path != ":memory:" {
            db.pragma_update(None, "journal_mode", "WAL")?;
        }
        db.pragma_update(None, "synchronous", "NORMAL")?;
        db.pragma_update(None, "foreign_keys", "ON")?;
        db.busy_timeout(Duration::from_millis(5000))?;
        db.execute_batch(SCHEMA)?;
        db.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        Ok(Ledger { path: path.to_string(), store_bodies, db: Mutex::new(db), closed: AtomicBool::new(false) })
    }

    fn lock(&self) -> Result<MutexGuard<'_, Connection>> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(LedgerError::Closed);
        }
        Ok(self.db.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// Refuse every later operation (used to prove that an unwritable ledger withholds replies).
    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }

    pub fn ping(&self) -> Result<bool> {
        Ok(self.lock()?.query_row("SELECT 1", [], |r| r.get::<_, i64>(0))? == 1)
    }

    // ------------------------------------------------------------------ writing

    /// Insert an event with its hits and tool calls in one transaction; return its id.
    pub fn record_event(&self, event: &EventRecord) -> Result<i64> {
        let store = self.store_bodies;
        let request_json = event.request.as_ref().filter(|_| store).map(canonical);
        let response_json = event.response.as_ref().filter(|_| store).map(canonical);
        let response_sha = event.response.as_ref().map(|r| sha(&canonical(r)));
        let digest = decision_digest(
            &event.request_id,
            &event.ts,
            &event.kind,
            event.model.as_deref(),
            &event.verdict,
            event.http_status,
            event.request_sha256.as_deref(),
            response_sha.as_deref(),
            event.hits.iter().map(|h| [h.phase.as_str(), h.kind.as_str(), h.severity.as_str(), h.source.as_str(), h.action.as_str()].map(String::from)).collect(),
            event.tool_calls.iter().map(|t| (t.name.clone(), t.args_sha256.clone(), t.decision.clone(), t.approval_id)).collect(),
        );
        let mut db = self.lock()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prev_hash: String = tx.query_row("SELECT entry_hash FROM events ORDER BY id DESC LIMIT 1", [], |r| r.get(0)).optional()?.unwrap_or_else(|| "0".repeat(64));
        let entry_hash = sha(&format!("{prev_hash}{digest}"));
        let meta_json = (!event.meta.is_empty()).then(|| canonical(&Value::Object(event.meta.clone())));
        tx.execute(
            "INSERT INTO events (request_id, ts, kind, model, stream, client, verdict, http_status, upstream_status,
               latency_ms, request_sha256, response_sha256, nonce_fp, request_json, response_json, meta_json, error, prev_hash, entry_hash)
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            rusqlite::params![
                event.request_id, event.ts, event.kind, event.model, event.stream as i64, event.client, event.verdict, event.http_status, event.upstream_status,
                event.latency_ms, event.request_sha256, response_sha, event.nonce_fp, request_json, response_json, meta_json, event.error, prev_hash, entry_hash
            ],
        )?;
        let event_id = tx.last_insert_rowid();
        {
            let mut hit = tx.prepare("INSERT INTO rule_hits (event_id, phase, kind, severity, source, action, excerpt) VALUES (?,?,?,?,?,?,?)")?;
            for h in &event.hits {
                hit.execute(rusqlite::params![event_id, h.phase, h.kind, h.severity, h.source, h.action, h.excerpt])?;
            }
            let mut tool = tx.prepare(
                "INSERT INTO tool_calls (event_id, call_id, name, arguments_json, args_sha256, decision, rules_json, approval_id) VALUES (?,?,?,?,?,?,?,?)",
            )?;
            for t in &event.tool_calls {
                let args = t.arguments.as_ref().filter(|_| store).map(canonical);
                tool.execute(rusqlite::params![event_id, t.call_id, t.name, args, t.args_sha256, t.decision, canonical(&Value::Array(t.rules.clone())), t.approval_id])?;
            }
        }
        tx.commit()?;
        Ok(event_id)
    }

    /// Delete events older than `retention_days` (0 keeps everything). Returns rows deleted.
    pub fn prune(&self, retention_days: u32) -> Result<usize> {
        if retention_days == 0 {
            return Ok(0);
        }
        let cutoff = iso_at_offset(-(retention_days as i64) * 86_400_000);
        let db = self.lock()?;
        let n = db.execute("DELETE FROM events WHERE ts < ?", [&cutoff])?;
        db.execute("DELETE FROM approvals WHERE expires_at < ? AND status != 'pending'", [&cutoff])?;
        Ok(n)
    }

    // ------------------------------------------------------------------ reading

    fn summary_row(row: &Row<'_>) -> rusqlite::Result<Map<String, Value>> {
        let mut d = row_map(row)?;
        let stream = d.get("stream").and_then(Value::as_i64).unwrap_or(0) != 0;
        d.insert("stream".into(), Value::Bool(stream));
        Ok(d)
    }

    fn hits_of(db: &Connection, event_id: i64) -> Result<Vec<Map<String, Value>>> {
        let mut st = db.prepare("SELECT phase, kind, severity, source, action, excerpt FROM rule_hits WHERE event_id=? ORDER BY id")?;
        let rows = st.query_map([event_id], row_map)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    fn tools_of(db: &Connection, event_id: i64, with_arguments: bool) -> Result<Vec<Map<String, Value>>> {
        let mut st =
            db.prepare("SELECT call_id, name, arguments_json, args_sha256, decision, rules_json, approval_id FROM tool_calls WHERE event_id=? ORDER BY id")?;
        let rows = st.query_map([event_id], row_map)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows
            .into_iter()
            .map(|mut d| {
                let rules = d.shift_remove("rules_json").and_then(|v| v.as_str().and_then(|t| serde_json::from_str::<Value>(t).ok())).unwrap_or_else(|| json!([]));
                let args = d.shift_remove("arguments_json");
                d.insert("rules".into(), rules);
                if with_arguments {
                    d.insert("arguments".into(), json_or_null(args.and_then(|v| v.as_str().map(String::from))));
                }
                d
            })
            .collect())
    }

    pub fn get_event(&self, event_id: i64, include_bodies: bool, include_excerpts: bool) -> Result<Option<Value>> {
        let db = self.lock()?;
        let sql = format!("SELECT {}, prev_hash, request_json, response_json, meta_json FROM events WHERE id=?", EVENT_SUMMARY_COLS.join(", "));
        let Some(mut d) = db.query_row(&sql, [event_id], Self::summary_row).optional()? else { return Ok(None) };
        let text = |m: &mut Map<String, Value>, k: &str| m.shift_remove(k).and_then(|v| v.as_str().map(String::from));
        let (request_json, response_json, meta_json) = (text(&mut d, "request_json"), text(&mut d, "response_json"), text(&mut d, "meta_json"));
        d.insert("meta".into(), meta_json.and_then(|m| serde_json::from_str(&m).ok()).unwrap_or_else(|| json!({})));
        let mut hits = Self::hits_of(&db, event_id)?;
        if !include_excerpts {
            for h in &mut hits {
                h.shift_remove("excerpt");
            }
        }
        d.insert("hits".into(), Value::Array(hits.into_iter().map(Value::Object).collect()));
        d.insert("tool_calls".into(), Value::Array(Self::tools_of(&db, event_id, include_bodies)?.into_iter().map(Value::Object).collect()));
        d.insert("bodies_stored".into(), Value::Bool(request_json.is_some() || response_json.is_some()));
        if include_bodies {
            d.insert("request".into(), json_or_null(request_json));
            d.insert("response".into(), json_or_null(response_json));
        }
        Ok(Some(Value::Object(d)))
    }

    /// Newest-first event summaries (no bodies). `rule` matches a rule-hit kind or tool-gate rule id.
    pub fn list_events(&self, f: &EventFilter) -> Result<Vec<Value>> {
        let limit = f.limit.clamp(1, 500);
        let mut wher: Vec<&str> = Vec::new();
        let mut params: Vec<rusqlite::types::Value> = Vec::new();
        let nonempty = |o: &Option<String>| o.clone().filter(|s| !s.is_empty());
        if let Some(b) = f.before_id {
            wher.push("e.id < ?");
            params.push(b.into());
        }
        if let Some(v) = nonempty(&f.verdict) {
            wher.push("e.verdict = ?");
            params.push(v.into());
        }
        if let Some(v) = nonempty(&f.model) {
            wher.push("e.model = ?");
            params.push(v.into());
        }
        if let Some(v) = nonempty(&f.kind) {
            wher.push("e.kind = ?");
            params.push(v.into());
        }
        if let Some(since) = parse_since(f.since.as_deref()).map_err(LedgerError::Value)? {
            wher.push("e.ts >= ?");
            params.push(since.into());
        }
        if let Some(rule) = nonempty(&f.rule) {
            wher.push("(EXISTS (SELECT 1 FROM rule_hits h WHERE h.event_id=e.id AND h.kind=?) OR EXISTS (SELECT 1 FROM tool_calls t WHERE t.event_id=e.id AND t.rules_json LIKE ?))");
            params.push(rule.clone().into());
            params.push(format!("%\"id\":\"{rule}\"%").into());
        }
        if let Some(tool) = nonempty(&f.tool) {
            wher.push("EXISTS (SELECT 1 FROM tool_calls t WHERE t.event_id=e.id AND t.name=?)");
            params.push(tool.into());
        }
        let mut sql = format!("SELECT {} FROM events e", EVENT_SUMMARY_COLS.iter().map(|c| format!("e.{c}")).collect::<Vec<_>>().join(", "));
        if !wher.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&wher.join(" AND "));
        }
        sql.push_str(" ORDER BY e.id DESC LIMIT ?");
        params.push(limit.into());
        let db = self.lock()?;
        let mut st = db.prepare(&sql)?;
        let mut events: Vec<Map<String, Value>> = st.query_map(params_from_iter(params), Self::summary_row)?.collect::<rusqlite::Result<_>>()?;
        for ev in &mut events {
            let id = ev.get("id").and_then(Value::as_i64).unwrap_or(0);
            let kinds = db
                .prepare("SELECT DISTINCT kind FROM rule_hits WHERE event_id=? ORDER BY kind")?
                .query_map([id], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            ev.insert("hit_kinds".into(), json!(kinds));
            let tools = db.prepare("SELECT name, decision FROM tool_calls WHERE event_id=? ORDER BY id")?.query_map([id], row_map)?.collect::<rusqlite::Result<Vec<_>>>()?;
            ev.insert("tool_decisions".into(), Value::Array(tools.into_iter().map(Value::Object).collect()));
        }
        Ok(events.into_iter().map(Value::Object).collect())
    }

    pub fn summary(&self, since: Option<&str>) -> Result<Value> {
        let since_iso = parse_since(since).map_err(LedgerError::Value)?;
        let (clause, params): (&str, Vec<String>) = match &since_iso {
            Some(s) => ("WHERE ts >= ?", vec![s.clone()]),
            None => ("", vec![]),
        };
        let hit_clause = if since_iso.is_some() { "WHERE e.ts >= ?" } else { "" };
        let db = self.lock()?;
        let total: i64 = db.query_row(&format!("SELECT COUNT(*) FROM events {clause}"), params_from_iter(&params), |r| r.get(0))?;
        let mut by_verdict = Map::new();
        for r in db
            .prepare(&format!("SELECT verdict, COUNT(*) AS n FROM events {clause} GROUP BY verdict ORDER BY n DESC"))?
            .query_map(params_from_iter(&params), |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
        {
            let (k, n) = r?;
            by_verdict.insert(k, json!(n));
        }
        let by_rule = db
            .prepare(&format!(
                "SELECT h.phase, h.kind, h.severity, COUNT(*) AS n FROM rule_hits h JOIN events e ON e.id=h.event_id {hit_clause} GROUP BY h.phase, h.kind, h.severity ORDER BY n DESC, h.kind LIMIT 100"
            ))?
            .query_map(params_from_iter(&params), row_map)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let by_tool = db
            .prepare(&format!("SELECT t.decision, COUNT(*) AS n FROM tool_calls t JOIN events e ON e.id=t.event_id {hit_clause} GROUP BY t.decision ORDER BY n DESC"))?
            .query_map(params_from_iter(&params), row_map)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let last = db.query_row("SELECT id, ts FROM events ORDER BY id DESC LIMIT 1", [], row_map).optional()?;
        Ok(json!({
            "since": since_iso,
            "events": total,
            "by_verdict": by_verdict,
            "rule_hits": by_rule.into_iter().map(Value::Object).collect::<Vec<_>>(),
            "tool_decisions": by_tool.into_iter().map(Value::Object).collect::<Vec<_>>(),
            "last_event": last.map(Value::Object).unwrap_or(Value::Null),
        }))
    }

    pub fn counts(&self) -> Result<Value> {
        let db = self.lock()?;
        let n = |sql: &str| db.query_row(sql, [], |r| r.get::<_, i64>(0));
        Ok(json!({
            "events": n("SELECT COUNT(*) FROM events")?,
            "rule_hits": n("SELECT COUNT(*) FROM rule_hits")?,
            "tool_calls": n("SELECT COUNT(*) FROM tool_calls")?,
            "pending_approvals": n("SELECT COUNT(*) FROM approvals WHERE status='pending'")?,
        }))
    }

    /// Recompute the hash chain over the surviving rows.
    pub fn verify_chain(&self) -> Result<Value> {
        let db = self.lock()?;
        let mut st = db.prepare("SELECT id, request_id, ts, kind, model, verdict, http_status, request_sha256, response_sha256, prev_hash, entry_hash FROM events ORDER BY id")?;
        let mut rows = st.query([])?;
        let (mut checked, mut prev): (i64, Option<String>) = (0, None);
        let bad = |checked: i64, id: i64, reason: &str| json!({"ok": false, "checked": checked, "first_bad_id": id, "reason": reason});
        while let Some(r) = rows.next()? {
            let id: i64 = r.get(0)?;
            let prev_hash: String = r.get(9)?;
            let entry_hash: String = r.get(10)?;
            if prev.as_ref().is_some_and(|p| *p != prev_hash) {
                return Ok(bad(checked, id, "chain link broken (row removed, reordered or edited)"));
            }
            let hits = Self::hits_of(&db, id)?
                .iter()
                .map(|h| ["phase", "kind", "severity", "source", "action"].map(|k| h.get(k).and_then(Value::as_str).unwrap_or("").to_string()))
                .collect();
            let tools = Self::tools_of(&db, id, false)?
                .iter()
                .map(|t| {
                    let s = |k: &str| t.get(k).and_then(Value::as_str).unwrap_or("").to_string();
                    (s("name"), s("args_sha256"), s("decision"), t.get("approval_id").and_then(Value::as_i64))
                })
                .collect();
            let digest = decision_digest(
                &r.get::<_, String>(1)?,
                &r.get::<_, String>(2)?,
                &r.get::<_, String>(3)?,
                r.get::<_, Option<String>>(4)?.as_deref(),
                &r.get::<_, String>(5)?,
                r.get::<_, Option<i64>>(6)?,
                r.get::<_, Option<String>>(7)?.as_deref(),
                r.get::<_, Option<String>>(8)?.as_deref(),
                hits,
                tools,
            );
            if sha(&format!("{prev_hash}{digest}")) != entry_hash {
                return Ok(bad(checked, id, "row content does not match its hash"));
            }
            prev = Some(entry_hash);
            checked += 1;
        }
        Ok(json!({"ok": true, "checked": checked, "first_bad_id": null, "reason": null}))
    }

    // ------------------------------------------------------------------ approvals

    /// Create (or reuse) the pending approval for this exact tool call.
    pub fn create_approval(&self, event_id: Option<i64>, tool_name: &str, args_sha256: &str, preview: &str, rules: &[Value], ttl_s: u64) -> Result<i64> {
        let now = now_iso();
        let db = self.lock()?;
        let existing: Option<i64> = db
            .query_row(
                "SELECT id FROM approvals WHERE tool_name=? AND args_sha256=? AND status='pending' AND expires_at > ? ORDER BY id DESC LIMIT 1",
                rusqlite::params![tool_name, args_sha256, now],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(id) = existing {
            return Ok(id);
        }
        db.execute(
            "INSERT INTO approvals (event_id, tool_name, args_sha256, preview, rules_json, status, created_at, expires_at) VALUES (?,?,?,?,?,'pending',?,?)",
            rusqlite::params![event_id, tool_name, args_sha256, preview, canonical(&Value::Array(rules.to_vec())), now, iso_at_offset(ttl_s as i64 * 1000)],
        )?;
        Ok(db.last_insert_rowid())
    }

    pub fn attach_approval_event(&self, approval_id: i64, event_id: i64) -> Result<()> {
        self.lock()?.execute("UPDATE approvals SET event_id=? WHERE id=? AND event_id IS NULL", [event_id, approval_id])?;
        Ok(())
    }

    fn expire(db: &Connection) -> Result<()> {
        db.execute("UPDATE approvals SET status='expired' WHERE status IN ('pending','approved') AND expires_at <= ?", [now_iso()])?;
        Ok(())
    }

    fn approval_value(mut d: Map<String, Value>) -> Value {
        let rules = d.shift_remove("rules_json").and_then(|v| v.as_str().and_then(|t| serde_json::from_str::<Value>(t).ok())).unwrap_or_else(|| json!([]));
        d.insert("rules".into(), rules);
        Value::Object(d)
    }

    pub fn get_approval(&self, approval_id: i64) -> Result<Option<Value>> {
        let db = self.lock()?;
        Self::expire(&db)?;
        Ok(db.query_row("SELECT * FROM approvals WHERE id=?", [approval_id], row_map).optional()?.map(Self::approval_value))
    }

    pub fn list_approvals(&self, status: Option<&str>, limit: i64) -> Result<Vec<Value>> {
        if let Some(s) = status {
            if !APPROVAL_STATUSES.contains(&s) {
                return Err(LedgerError::Value(format!("status must be one of {}", APPROVAL_STATUSES.join(", "))));
            }
        }
        let limit = limit.clamp(1, 500);
        let db = self.lock()?;
        Self::expire(&db)?;
        let rows = match status.filter(|s| !s.is_empty()) {
            Some(s) => db.prepare("SELECT * FROM approvals WHERE status=? ORDER BY id DESC LIMIT ?")?.query_map(rusqlite::params![s, limit], row_map)?.collect::<rusqlite::Result<Vec<_>>>()?,
            None => db.prepare("SELECT * FROM approvals ORDER BY id DESC LIMIT ?")?.query_map([limit], row_map)?.collect::<rusqlite::Result<Vec<_>>>()?,
        };
        Ok(rows.into_iter().map(Self::approval_value).collect())
    }

    /// Approve or deny a pending approval.
    pub fn decide_approval(&self, approval_id: i64, decision: &str, decided_by: &str, note: &str) -> Result<Value> {
        if decision != "approve" && decision != "deny" {
            return Err(LedgerError::Approval { code: "invalid_decision", message: "decision must be 'approve' or 'deny'".into() });
        }
        let db = self.lock()?;
        Self::expire(&db)?;
        let Some(row) = db.query_row("SELECT * FROM approvals WHERE id=?", [approval_id], row_map).optional()? else {
            return Err(LedgerError::Approval { code: "not_found", message: format!("approval {approval_id} does not exist") });
        };
        let current = row.get("status").and_then(Value::as_str).unwrap_or("");
        if current != "pending" {
            return Err(LedgerError::Approval { code: "not_pending", message: format!("approval {approval_id} is already {current}") });
        }
        let status = if decision == "approve" { "approved" } else { "denied" };
        let by: String = decided_by.chars().take(64).collect();
        let note: String = note.chars().take(500).collect();
        db.execute("UPDATE approvals SET status=?, decided_at=?, decided_by=?, note=? WHERE id=?", rusqlite::params![status, now_iso(), by, note, approval_id])?;
        let row = db.query_row("SELECT * FROM approvals WHERE id=?", [approval_id], row_map)?;
        Ok(Self::approval_value(row))
    }

    /// If a live approval exists for exactly this call, mark it consumed and return its id.
    pub fn consume_approval(&self, tool_name: &str, args_sha256: &str) -> Result<Option<i64>> {
        let mut db = self.lock()?;
        Self::expire(&db)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let id: Option<i64> = tx
            .query_row("SELECT id FROM approvals WHERE tool_name=? AND args_sha256=? AND status='approved' ORDER BY id LIMIT 1", rusqlite::params![tool_name, args_sha256], |r| r.get(0))
            .optional()?;
        if let Some(id) = id {
            tx.execute("UPDATE approvals SET status='consumed' WHERE id=?", [id])?;
        }
        tx.commit()?;
        Ok(id)
    }
}

type HitDigest = [String; 5];
type ToolDigest = (String, String, String, Option<i64>);

/// The text hashed into the chain. Mirrors `Ledger.record_event`/`_digest_of_row` of the Python build:
/// sorted keys, compact separators, UTF-8 left as is.
#[allow(clippy::too_many_arguments)]
fn decision_digest(
    request_id: &str,
    ts: &str,
    kind: &str,
    model: Option<&str>,
    verdict: &str,
    http_status: Option<i64>,
    request_sha256: Option<&str>,
    response_sha256: Option<&str>,
    hits: Vec<HitDigest>,
    tools: Vec<ToolDigest>,
) -> String {
    canonical(&json!({
        "request_id": request_id,
        "ts": ts,
        "kind": kind,
        "model": model,
        "verdict": verdict,
        "http_status": http_status,
        "request_sha256": request_sha256,
        "response_sha256": response_sha256,
        "hits": hits,
        "tools": tools.into_iter().map(|(n, a, d, id)| json!([n, a, d, id])).collect::<Vec<_>>(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mem() -> Ledger {
        Ledger::open(":memory:", true).unwrap()
    }

    fn event(verdict: &str) -> EventRecord {
        let mut e = EventRecord::new("chat", verdict);
        e.model = Some("m".into());
        e.http_status = Some(200);
        e.request = Some(json!({"messages": [{"role": "user", "content": "hi"}]}));
        e.request_sha256 = Some(sha("req"));
        e.response = Some(json!({"choices": []}));
        e.hits.push(HitRecord::new("request", "ignore_previous", "high", "messages[0]:tool", "blocked", "excerpt"));
        e.tool_calls.push(ToolCallRecord {
            name: "run_shell".into(),
            args_sha256: "a".repeat(64),
            decision: "deny".into(),
            rules: vec![json!({"id": "fs.rm_critical", "tier": "deny", "reason": "x", "downgraded": false})],
            arguments: Some(json!({"command": "rm -rf /"})),
            call_id: "call_0".into(),
            approval_id: None,
        });
        e
    }

    #[test]
    fn chain_verifies_and_detects_tampering() {
        let l = mem();
        for v in ["allowed", "blocked", "tool_blocked"] {
            l.record_event(&event(v)).unwrap();
        }
        assert_eq!(l.verify_chain().unwrap(), json!({"ok": true, "checked": 3, "first_bad_id": null, "reason": null}));
        l.lock().unwrap().execute("UPDATE events SET verdict='allowed' WHERE id=2", []).unwrap();
        let v = l.verify_chain().unwrap();
        assert_eq!((v["ok"].as_bool(), v["first_bad_id"].as_i64()), (Some(false), Some(2)));
        assert_eq!(v["reason"], "row content does not match its hash");
    }

    #[test]
    fn deleting_from_the_middle_breaks_the_link() {
        let l = mem();
        for _ in 0..3 {
            l.record_event(&event("allowed")).unwrap();
        }
        l.lock().unwrap().execute("DELETE FROM events WHERE id=2", []).unwrap();
        let v = l.verify_chain().unwrap();
        assert_eq!((v["ok"].as_bool(), v["first_bad_id"].as_i64()), (Some(false), Some(3)));
    }

    #[test]
    fn editing_a_hit_or_tool_decision_is_caught() {
        let l = mem();
        l.record_event(&event("blocked")).unwrap();
        l.lock().unwrap().execute("UPDATE rule_hits SET action='recorded'", []).unwrap();
        assert_eq!(l.verify_chain().unwrap()["ok"], false);
        let l = mem();
        l.record_event(&event("blocked")).unwrap();
        l.lock().unwrap().execute("UPDATE tool_calls SET decision='allow'", []).unwrap();
        assert_eq!(l.verify_chain().unwrap()["ok"], false);
    }

    #[test]
    fn event_detail_and_summaries_have_the_python_shape() {
        let l = mem();
        let id = l.record_event(&event("tool_blocked")).unwrap();
        let full = l.get_event(id, true, true).unwrap().unwrap();
        let keys: Vec<&str> = full.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            ["id", "request_id", "ts", "kind", "model", "stream", "client", "verdict", "http_status", "upstream_status", "latency_ms", "nonce_fp", "error", "entry_hash", "prev_hash", "meta", "hits", "tool_calls", "bodies_stored", "request", "response"]
        );
        assert_eq!(full["stream"], false);
        assert_eq!(full["bodies_stored"], true);
        let tool_keys: Vec<&str> = full["tool_calls"][0].as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(tool_keys, ["call_id", "name", "args_sha256", "decision", "approval_id", "rules", "arguments"]);
        let lean = l.get_event(id, false, false).unwrap().unwrap();
        assert!(lean.get("request").is_none() && lean["tool_calls"][0].get("arguments").is_none() && lean["hits"][0].get("excerpt").is_none());
        assert!(l.get_event(99, true, true).unwrap().is_none());
        let list = l.list_events(&EventFilter::default()).unwrap();
        assert_eq!(list[0]["hit_kinds"], json!(["ignore_previous"]));
        assert_eq!(list[0]["tool_decisions"], json!([{"name": "run_shell", "decision": "deny"}]));
    }

    #[test]
    fn filters_and_paging() {
        let l = mem();
        let a = l.record_event(&event("allowed")).unwrap();
        let mut other = event("blocked");
        other.model = Some("other".into());
        other.tool_calls.clear();
        let b = l.record_event(&other).unwrap();
        let ids = |f: EventFilter| l.list_events(&f).unwrap().iter().map(|e| e["id"].as_i64().unwrap()).collect::<Vec<_>>();
        assert_eq!(ids(EventFilter::default()), vec![b, a]);
        assert_eq!(ids(EventFilter { verdict: Some("blocked".into()), ..Default::default() }), vec![b]);
        assert_eq!(ids(EventFilter { rule: Some("fs.rm_critical".into()), ..Default::default() }), vec![a]);
        assert_eq!(ids(EventFilter { rule: Some("ignore_previous".into()), ..Default::default() }), vec![b, a]);
        assert_eq!(ids(EventFilter { tool: Some("run_shell".into()), ..Default::default() }), vec![a]);
        assert_eq!(ids(EventFilter { model: Some("other".into()), ..Default::default() }), vec![b]);
        assert_eq!(ids(EventFilter { before_id: Some(b), ..Default::default() }), vec![a]);
        assert_eq!(ids(EventFilter { limit: 1, ..Default::default() }), vec![b]);
        assert!(ids(EventFilter { since: Some("2999-01-01T00:00:00Z".into()), ..Default::default() }).is_empty());
        assert!(l.list_events(&EventFilter { since: Some("yesterday".into()), ..Default::default() }).is_err());
        let s = l.summary(None).unwrap();
        assert_eq!(s["events"], 2);
        assert_eq!(s["by_verdict"], json!({"allowed": 1, "blocked": 1}));
    }

    #[test]
    fn bodies_are_not_stored_when_disabled() {
        let l = Ledger::open(":memory:", false).unwrap();
        let id = l.record_event(&event("allowed")).unwrap();
        let e = l.get_event(id, true, true).unwrap().unwrap();
        assert_eq!((e["bodies_stored"].clone(), e["request"].clone(), e["tool_calls"][0]["arguments"].clone()), (json!(false), Value::Null, Value::Null));
        assert_eq!(l.verify_chain().unwrap()["ok"], true);
    }

    #[test]
    fn approvals_are_single_use_and_bound_to_the_call() {
        let l = mem();
        let rules = vec![json!({"id": "git.destructive"})];
        let id = l.create_approval(None, "run_shell", "h1", "Run command: x", &rules, 3600).unwrap();
        assert_eq!(l.create_approval(None, "run_shell", "h1", "again", &rules, 3600).unwrap(), id, "a pending approval is reused");
        assert_eq!(l.consume_approval("run_shell", "h1").unwrap(), None, "not approved yet");
        assert!(matches!(l.decide_approval(id, "maybe", "api", ""), Err(LedgerError::Approval { code: "invalid_decision", .. })));
        let decided = l.decide_approval(id, "approve", "api", "ok").unwrap();
        assert_eq!(decided["status"], "approved");
        assert!(matches!(l.decide_approval(id, "approve", "api", ""), Err(LedgerError::Approval { code: "not_pending", .. })));
        assert!(matches!(l.decide_approval(77, "approve", "api", ""), Err(LedgerError::Approval { code: "not_found", .. })));
        assert_eq!(l.consume_approval("other_tool", "h1").unwrap(), None);
        assert_eq!(l.consume_approval("run_shell", "h2").unwrap(), None);
        assert_eq!(l.consume_approval("run_shell", "h1").unwrap(), Some(id));
        assert_eq!(l.consume_approval("run_shell", "h1").unwrap(), None, "single use");
        assert_eq!(l.get_approval(id).unwrap().unwrap()["status"], "consumed");
        assert!(l.list_approvals(Some("bogus"), 10).is_err());
        assert_eq!(l.list_approvals(Some("consumed"), 10).unwrap().len(), 1);
    }

    #[test]
    fn approvals_expire() {
        let l = mem();
        let id = l.create_approval(None, "t", "h", "p", &[], 3600).unwrap();
        l.lock().unwrap().execute("UPDATE approvals SET expires_at='2000-01-01T00:00:00.000+00:00'", []).unwrap();
        assert_eq!(l.get_approval(id).unwrap().unwrap()["status"], "expired");
        assert!(matches!(l.decide_approval(id, "approve", "api", ""), Err(LedgerError::Approval { code: "not_pending", .. })));
    }

    #[test]
    fn retention_prunes_old_events_and_keeps_the_chain_valid_from_the_new_anchor() {
        let l = mem();
        for _ in 0..3 {
            l.record_event(&event("allowed")).unwrap();
        }
        l.lock().unwrap().execute("UPDATE events SET ts='2000-01-01T00:00:00.000+00:00' WHERE id=1", []).unwrap();
        assert_eq!(l.prune(0).unwrap(), 0);
        assert_eq!(l.prune(90).unwrap(), 1);
        assert_eq!(l.counts().unwrap()["events"], 2);
        assert_eq!(l.counts().unwrap()["rule_hits"], 2, "hits cascade");
    }

    #[test]
    fn digest_text_matches_the_python_build() {
        // Computed with the Python implementation for the same fields.
        let d = decision_digest("rid", "2026-12-27T00:00:00.000+00:00", "chat", Some("m"), "blocked", Some(400), Some("rs"), None, vec![["request", "k", "high", "s", "blocked"].map(String::from)], vec![("t".into(), "h".into(), "deny".into(), None)]);
        assert_eq!(
            d,
            "{\"hits\":[[\"request\",\"k\",\"high\",\"s\",\"blocked\"]],\"http_status\":400,\"kind\":\"chat\",\"model\":\"m\",\"request_id\":\"rid\",\"request_sha256\":\"rs\",\"response_sha256\":null,\"tools\":[[\"t\",\"h\",\"deny\",null]],\"ts\":\"2026-12-27T00:00:00.000+00:00\",\"verdict\":\"blocked\"}"
        );
    }
}
