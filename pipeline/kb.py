#!/usr/bin/env python3
"""
kb.py -- the persistent knowledge layer for the fuzzing/disclosure pipeline.

Everything else in the pipeline was STATELESS: each overnight run and each
analysis package was processed in isolation, then reduced to flat files. That one
gap is why the pipeline (a) can't tell a target has plateaued, (b) re-reports bugs
that are already known upstream, and (c) shows you isolated packages instead of a
single ranked worklist. This module is the shared memory that fixes all three.

Design rules (match the rest of the pipeline):
  - stdlib only (sqlite3) -- runs in a bare WSL python3, no pip.
  - safe by construction: never sends, never deletes source data; the DB is an
    additive log. Parameterized queries only.
  - path-agnostic core: the KB takes an explicit db path, so it unit-tests off a
    temp file and the CLI layer wires in the real hub path.

Tables
  targets      one row per target we've ever fuzzed (lifecycle mirror of targets.json)
  runs         one row per overnight cycle -- the coverage trajectory lives here
  findings     one row per distinct crash signature, PERSISTENT across runs
               (re-finding the same bug bumps times_seen instead of making noise).
               This is also the portfolio DB (IDEAS_data_assets.md #4).
  known_bugs   cache of upstream/advisory hits per target (novelty gate; IDEAS #1)
  repo_meta    per-repo disclosure preferences cache (IDEAS #5)
"""
import os
import sqlite3
import time
from contextlib import contextmanager

SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS targets (
    name       TEXT PRIMARY KEY,
    repo       TEXT,
    status     TEXT,
    entry      TEXT,
    engine     TEXT DEFAULT 'native',  -- native (AFL/ASan) | web | deps | secrets | ...
    first_seen REAL,
    last_seen  REAL
);

CREATE TABLE IF NOT EXISTS runs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    target        TEXT NOT NULL,
    engine        TEXT DEFAULT 'native',
    started_at    REAL,
    ended_at      REAL,
    fuzz_seconds  INTEGER,
    raw_crashes   INTEGER,
    -- coverage telemetry lifted from AFL++ fuzzer_stats (previously discarded):
    edges_found   INTEGER,   -- edges_found / count of covered edges
    map_density   REAL,      -- % of the coverage bitmap touched
    corpus_count  INTEGER,   -- paths_total / corpus size
    pending_favs  INTEGER,   -- favored paths still unexplored (0 => little left to do)
    execs_done    INTEGER,
    exec_per_sec  REAL,
    last_find_at  REAL,      -- wall-clock of AFL's last_find (epoch)
    secs_since_find INTEGER, -- ended_at - last_find at record time (plateau signal)
    plateau       INTEGER DEFAULT 0,  -- 1 if this run was judged plateaued
    strategy      TEXT,      -- what strategy produced this run (baseline/dict/cmplog/...)
    note          TEXT
);
CREATE INDEX IF NOT EXISTS idx_runs_target ON runs(target, id);

CREATE TABLE IF NOT EXISTS findings (
    sig_hash         TEXT PRIMARY KEY,
    target           TEXT NOT NULL,
    engine           TEXT DEFAULT 'native',
    etype            TEXT,
    access           TEXT,
    top_frame        TEXT,
    top_loc          TEXT,
    cwe              TEXT,
    severity         TEXT,
    dos_only         INTEGER,
    first_seen       REAL,
    last_seen        REAL,
    times_seen       INTEGER DEFAULT 1,
    min_path         TEXT,
    min_len          INTEGER,
    repro_rate       REAL,
    verdict          TEXT,     -- confirmed/needs_human/reject/unanalyzed
    confidence       REAL,
    novelty          TEXT,     -- new/possibly_known/known/unchecked
    novelty_refs     TEXT,     -- json list of {source,url,title}
    disclosed        INTEGER DEFAULT 0,
    disclosure_date  TEXT,
    cve              TEXT,
    package          TEXT,     -- inbox package this finding is staged under
    notes            TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_target ON findings(target);

CREATE TABLE IF NOT EXISTS known_bugs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    target     TEXT NOT NULL,
    source     TEXT,     -- ghsa/osv/oss-fuzz/nvd/upstream-commit/issue
    ref        TEXT,     -- advisory id / commit sha / issue number
    url        TEXT,
    title      TEXT,
    matched_on TEXT,     -- what we matched (file:line, cwe, keyword)
    fetched_at REAL,
    UNIQUE(target, source, ref)
);
CREATE INDEX IF NOT EXISTS idx_known_target ON known_bugs(target);

CREATE TABLE IF NOT EXISTS repo_meta (
    target           TEXT PRIMARY KEY,
    security_md      INTEGER,  -- 1 if a SECURITY.md exists
    private_reporting INTEGER, -- 1 if GitHub private vuln reporting is on
    contact          TEXT,
    fetched_at       REAL
);
"""


class KB:
    """Thin wrapper over a sqlite3 connection. One instance per process is fine;
    the pipeline's runs are serial (8h apart), so write contention is a non-issue.
    """

    def __init__(self, db_path):
        self.path = str(db_path)
        parent = os.path.dirname(self.path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        # isolation_level=None -> autocommit; we wrap multi-step writes in tx().
        self.conn = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA foreign_keys=ON;")
        self.conn.executescript(_SCHEMA)
        cur = self.conn.execute("SELECT value FROM meta WHERE key='schema_version'")
        row = cur.fetchone()
        if row is None:
            self.conn.execute(
                "INSERT INTO meta(key,value) VALUES('schema_version',?)",
                (str(SCHEMA_VERSION),),
            )

    # ---- lifecycle ----------------------------------------------------------
    def close(self):
        try:
            self.conn.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    @contextmanager
    def tx(self):
        self.conn.execute("BEGIN")
        try:
            yield
            self.conn.execute("COMMIT")
        except Exception:
            self.conn.execute("ROLLBACK")
            raise

    # ---- targets ------------------------------------------------------------
    def upsert_target(self, name, repo=None, status=None, entry=None, engine="native"):
        now = time.time()
        self.conn.execute(
            """INSERT INTO targets(name,repo,status,entry,engine,first_seen,last_seen)
               VALUES(?,?,?,?,?,?,?)
               ON CONFLICT(name) DO UPDATE SET
                 repo=COALESCE(excluded.repo,targets.repo),
                 status=COALESCE(excluded.status,targets.status),
                 entry=COALESCE(excluded.entry,targets.entry),
                 engine=COALESCE(excluded.engine,targets.engine),
                 last_seen=excluded.last_seen""",
            (name, repo, status, entry, engine, now, now),
        )

    def get_target(self, name):
        r = self.conn.execute("SELECT * FROM targets WHERE name=?", (name,)).fetchone()
        return dict(r) if r else None

    # ---- runs ---------------------------------------------------------------
    def record_run(self, target, **cols):
        """Insert one run row. Unknown keys are ignored so callers can pass a
        superset. Returns the new run id."""
        allowed = {
            "engine", "started_at", "ended_at", "fuzz_seconds", "raw_crashes",
            "edges_found", "map_density", "corpus_count", "pending_favs",
            "execs_done", "exec_per_sec", "last_find_at", "secs_since_find",
            "plateau", "strategy", "note",
        }
        data = {k: v for k, v in cols.items() if k in allowed}
        data["target"] = target
        keys = ",".join(data.keys())
        qs = ",".join("?" for _ in data)
        cur = self.conn.execute(
            f"INSERT INTO runs({keys}) VALUES({qs})", tuple(data.values())
        )
        return cur.lastrowid

    def recent_runs(self, target, limit=10):
        rows = self.conn.execute(
            "SELECT * FROM runs WHERE target=? ORDER BY id DESC LIMIT ?",
            (target, limit),
        ).fetchall()
        return [dict(r) for r in rows]

    # ---- findings -----------------------------------------------------------
    def upsert_finding(self, sig_hash, target, **cols):
        """Create or update a finding. On re-find (same sig_hash) we bump
        times_seen and refresh last_seen + any provided fields, but we NEVER
        silently downgrade a human-confirmed verdict (callers gate that)."""
        now = time.time()
        existing = self.get_finding(sig_hash)
        fields = {
            "engine", "etype", "access", "top_frame", "top_loc", "cwe", "severity",
            "dos_only", "min_path", "min_len", "repro_rate", "verdict",
            "confidence", "novelty", "novelty_refs", "disclosed",
            "disclosure_date", "cve", "package", "notes",
        }
        data = {k: v for k, v in cols.items() if k in fields and v is not None}
        if existing is None:
            data.update({
                "sig_hash": sig_hash, "target": target,
                "first_seen": now, "last_seen": now, "times_seen": 1,
            })
            keys = ",".join(data.keys())
            qs = ",".join("?" for _ in data)
            self.conn.execute(
                f"INSERT INTO findings({keys}) VALUES({qs})", tuple(data.values())
            )
        else:
            sets = ["last_seen=?", "times_seen=times_seen+1"]
            vals = [now]
            for k, v in data.items():
                sets.append(f"{k}=?")
                vals.append(v)
            vals.append(sig_hash)
            self.conn.execute(
                f"UPDATE findings SET {','.join(sets)} WHERE sig_hash=?", vals
            )
        return self.get_finding(sig_hash)

    def get_finding(self, sig_hash):
        r = self.conn.execute(
            "SELECT * FROM findings WHERE sig_hash=?", (sig_hash,)
        ).fetchone()
        return dict(r) if r else None

    def all_findings(self, include_disclosed=True, include_rejected=False):
        q = "SELECT * FROM findings WHERE 1=1"
        if not include_disclosed:
            q += " AND disclosed=0"
        if not include_rejected:
            q += " AND (verdict IS NULL OR verdict!='reject')"
        rows = self.conn.execute(q).fetchall()
        return [dict(r) for r in rows]

    # ---- known bugs (novelty cache) ----------------------------------------
    def cache_known_bug(self, target, source, ref, url=None, title=None, matched_on=None):
        self.conn.execute(
            """INSERT OR IGNORE INTO known_bugs(target,source,ref,url,title,matched_on,fetched_at)
               VALUES(?,?,?,?,?,?,?)""",
            (target, source, ref, url, title, matched_on, time.time()),
        )

    def get_known_bugs(self, target):
        rows = self.conn.execute(
            "SELECT * FROM known_bugs WHERE target=? ORDER BY id", (target,)
        ).fetchall()
        return [dict(r) for r in rows]

    # ---- repo disclosure prefs ---------------------------------------------
    def set_repo_meta(self, target, security_md=None, private_reporting=None, contact=None):
        self.conn.execute(
            """INSERT INTO repo_meta(target,security_md,private_reporting,contact,fetched_at)
               VALUES(?,?,?,?,?)
               ON CONFLICT(target) DO UPDATE SET
                 security_md=COALESCE(excluded.security_md,repo_meta.security_md),
                 private_reporting=COALESCE(excluded.private_reporting,repo_meta.private_reporting),
                 contact=COALESCE(excluded.contact,repo_meta.contact),
                 fetched_at=excluded.fetched_at""",
            (target, security_md, private_reporting, contact, time.time()),
        )

    def get_repo_meta(self, target):
        r = self.conn.execute(
            "SELECT * FROM repo_meta WHERE target=?", (target,)
        ).fetchone()
        return dict(r) if r else None


def open_kb(db_path):
    return KB(db_path)


if __name__ == "__main__":
    # Smoke test: exercise every table against a temp DB and print a summary.
    import tempfile, json
    tmp = os.path.join(tempfile.mkdtemp(prefix="kb_"), "kb.sqlite3")
    kb = open_kb(tmp)
    kb.upsert_target("demo", repo="https://example/demo", status="ready", entry="load")
    rid = kb.record_run("demo", started_at=1.0, ended_at=2.0, fuzz_seconds=60,
                        raw_crashes=3, edges_found=1200, map_density=12.5,
                        corpus_count=40, pending_favs=0, secs_since_find=4000,
                        plateau=1, strategy="baseline")
    kb.upsert_finding("abc123", "demo", etype="heap-buffer-overflow", access="WRITE",
                      cwe="CWE-787", severity="high", repro_rate=1.0, verdict="needs_human")
    kb.upsert_finding("abc123", "demo", confidence=0.9)  # re-find -> times_seen=2
    kb.cache_known_bug("demo", "ghsa", "GHSA-xxxx", url="http://x", title="old bug")
    kb.set_repo_meta("demo", security_md=1, private_reporting=1, contact="sec@x")
    f = kb.get_finding("abc123")
    assert f["times_seen"] == 2, f["times_seen"]
    assert f["confidence"] == 0.9
    assert kb.recent_runs("demo")[0]["plateau"] == 1
    assert len(kb.get_known_bugs("demo")) == 1
    assert kb.get_repo_meta("demo")["private_reporting"] == 1
    print("kb.py smoke test OK ->", tmp)
    print(json.dumps(f, indent=2, default=str))
