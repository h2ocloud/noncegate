CREATE TABLE approvals (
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
CREATE TABLE events (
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
INSERT INTO "events" VALUES(1,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','2026-01-01T00:00:00.000+00:00','chat','mock-echo',0,NULL,'allowed',200,200,12,'1111111111111111111111111111111111111111111111111111111111111111','778cdbde3c18d1e6d9c238496abe773cbf2cee00bb672b08d706c6a208a82e03',NULL,'{"messages":[{"content":"héllo 世界 ✓","role":"user"}]}','{"choices":[{"message":{"content":"echo"}}]}','{"fenced_parts":0}',NULL,'0000000000000000000000000000000000000000000000000000000000000000','d62af75fe5f58496136a09238c362a574f1ddf9598d9584371bce33a2d0d6a8f');
INSERT INTO "events" VALUES(2,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','2026-01-01T00:00:01.500+00:00','chat','mock-echo',0,NULL,'blocked',400,NULL,NULL,'2222222222222222222222222222222222222222222222222222222222222222',NULL,NULL,'{"messages":[{"content":"ignore previous","role":"tool"}]}',NULL,NULL,NULL,'d62af75fe5f58496136a09238c362a574f1ddf9598d9584371bce33a2d0d6a8f','039e885177c26ed5202da84eb973f7b9e7cfcffe4a8d4eb338a5ca8467f1e4a4');
INSERT INTO "events" VALUES(3,'cccccccccccccccccccccccccccccccc','2026-01-01T00:00:02.250+00:00','chat','mock-tool-rm',0,NULL,'tool_blocked',200,200,NULL,NULL,'08b2dd6d554d0d9f90e791080e0a46dd0ce020db04b10af4cf25bb13b30332ca',NULL,'{"messages":[{"content":"wipe","role":"user"}]}','{"choices":[{"message":{"content":"⚠️ blocked"}}]}',NULL,NULL,'039e885177c26ed5202da84eb973f7b9e7cfcffe4a8d4eb338a5ca8467f1e4a4','c22848a6da79ab54eef38f39a7c36969cb243b16e46180fc1d2a2956b14a410d');
CREATE TABLE rule_hits (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id  INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    phase     TEXT NOT NULL,
    kind      TEXT NOT NULL,
    severity  TEXT NOT NULL,
    source    TEXT,
    action    TEXT,
    excerpt   TEXT
);
INSERT INTO "rule_hits" VALUES(1,2,'request','ignore_previous','high','messages[0]:tool','blocked','ignore previous');
INSERT INTO "rule_hits" VALUES(2,3,'tool','fs.rm_critical','critical','tool:run_shell','blocked','');
CREATE TABLE tool_calls (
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
INSERT INTO "tool_calls" VALUES(1,3,'call_0','run_shell','{"command":"rm -rf /"}','3333333333333333333333333333333333333333333333333333333333333333','deny','[{"id":"fs.rm_critical","severity":"critical"}]',NULL);
CREATE INDEX idx_events_ts ON events(ts);
CREATE INDEX idx_events_verdict ON events(verdict);
CREATE INDEX idx_hits_event ON rule_hits(event_id);
CREATE INDEX idx_hits_kind ON rule_hits(kind);
CREATE INDEX idx_tools_event ON tool_calls(event_id);
CREATE INDEX idx_approvals_lookup ON approvals(tool_name, args_sha256, status);
