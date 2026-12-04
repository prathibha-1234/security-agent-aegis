"""AEGIS storage: SQLite dual-graph (asset graph + exploration graph), evidence,
activity audit trail and LLM usage ledger.

Mirrors ARTEX's architecture in a single-embeddable file:
  * asset graph      — what exists (root_domain/subdomain/ip/service/app/endpoint)
  * exploration graph— goal/intent/fact/finding/hint + edges (spawns/yields/derived_from/proves)
  * anchors          — link exploration nodes to concrete assets
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS tasks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  goal TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'created',
  targets_json TEXT NOT NULL DEFAULT '[]',
  scope_json TEXT NOT NULL DEFAULT '[]',
  config_json TEXT NOT NULL DEFAULT '{}',
  planner_rounds INTEGER NOT NULL DEFAULT 0,
  graph_seq INTEGER NOT NULL DEFAULT 0,
  last_planner_seq INTEGER NOT NULL DEFAULT -1,
  created_at TEXT, updated_at TEXT
);
CREATE TABLE IF NOT EXISTS assets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  type TEXT NOT NULL,
  value TEXT NOT NULL,
  parent_id INTEGER,
  first_seen TEXT, last_seen TEXT,
  UNIQUE(type, value)
);
CREATE TABLE IF NOT EXISTS nodes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id INTEGER NOT NULL,
  type TEXT NOT NULL,
  title TEXT NOT NULL,
  body TEXT DEFAULT '',
  status TEXT DEFAULT 'open',
  severity TEXT,
  asset_id INTEGER,
  data_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT
);
CREATE TABLE IF NOT EXISTS edges (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id INTEGER,
  src INTEGER NOT NULL,
  dst INTEGER NOT NULL,
  edge_type TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS anchors (
  node_id INTEGER NOT NULL,
  asset_id INTEGER NOT NULL,
  PRIMARY KEY(node_id, asset_id)
);
CREATE TABLE IF NOT EXISTS evidence (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id INTEGER NOT NULL,
  kind TEXT NOT NULL,
  title TEXT,
  request TEXT, response TEXT,
  sha256 TEXT, created_at TEXT
);
CREATE TABLE IF NOT EXISTS activity (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id INTEGER NOT NULL,
  ts TEXT, role TEXT, message TEXT, data_json TEXT
);
CREATE TABLE IF NOT EXISTS llm_usage (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id INTEGER, ts TEXT, role TEXT, model TEXT,
  prompt_tokens INTEGER DEFAULT 0, completion_tokens INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_nodes_task ON nodes(task_id, type);
CREATE INDEX IF NOT EXISTS idx_activity_task ON activity(task_id);
CREATE INDEX IF NOT EXISTS idx_usage_task ON llm_usage(task_id);
"""


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class DB:
    def __init__(self, path: str | Path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(SCHEMA)
        self._lock = threading.Lock()

    def close(self) -> None:
        self._conn.close()

    def _exec(self, sql: str, args: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self._conn.execute(sql, args)
            self._conn.commit()
            return cur

    def query(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, args).fetchall()

    def one(self, sql: str, args: tuple = ()) -> sqlite3.Row | None:
        rows = self.query(sql, args)
        return rows[0] if rows else None

    # ---------- tasks ----------
    def create_task(self, name: str, goal: str, targets: list[str], scope: list[str],
                    config: dict | None = None) -> int:
        cur = self._exec(
            "INSERT INTO tasks(name, goal, targets_json, scope_json, config_json, status, created_at, updated_at)"
            " VALUES(?,?,?,?,?,'created',?,?)",
            (name, goal, json.dumps(targets), json.dumps(scope), json.dumps(config or {}),
             utcnow(), utcnow()))
        return cur.lastrowid

    def task(self, task_id: int) -> sqlite3.Row | None:
        return self.one("SELECT * FROM tasks WHERE id=?", (task_id,))

    def update_task(self, task_id: int, **fields) -> None:
        if not fields:
            return
        cols, vals = [], []
        for k, v in fields.items():
            if k.endswith("_json") and not isinstance(v, str):
                v = json.dumps(v)
            cols.append(f"{k}=?")
            vals.append(v)
        cols.append("updated_at=?")
        vals.append(utcnow())
        self._exec(f"UPDATE tasks SET {', '.join(cols)} WHERE id=?", (*vals, task_id))

    def set_task_config(self, task_id: int, patch: dict) -> None:
        row = self.task(task_id)
        cfg = json.loads(row["config_json"] or "{}")
        cfg.update(patch)
        self.update_task(task_id, config_json=cfg)

    def tasks(self) -> list[sqlite3.Row]:
        return self.query("SELECT * FROM tasks ORDER BY id")

    def bump_graph(self, task_id: int) -> None:
        self._exec("UPDATE tasks SET graph_seq=graph_seq+1, updated_at=? WHERE id=?", (utcnow(), task_id))

    # ---------- assets ----------
    def add_asset(self, type_: str, value: str, parent_id: int | None = None) -> int:
        value = value.strip().lower()
        row = self.one("SELECT id FROM assets WHERE type=? AND value=?", (type_, value))
        if row:
            self._exec("UPDATE assets SET last_seen=? WHERE id=?", (utcnow(), row["id"]))
            return row["id"]
        cur = self._exec("INSERT INTO assets(type, value, parent_id, first_seen, last_seen)"
                         " VALUES(?,?,?,?,?)", (type_, value, parent_id, utcnow(), utcnow()))
        return cur.lastrowid

    def assets(self) -> list[sqlite3.Row]:
        return self.query("SELECT * FROM assets ORDER BY id")

    def asset(self, asset_id: int) -> sqlite3.Row | None:
        return self.one("SELECT * FROM assets WHERE id=?", (asset_id,))

    def find_asset(self, type_: str, value: str) -> sqlite3.Row | None:
        return self.one("SELECT * FROM assets WHERE type=? AND value=?", (type_, value.strip().lower()))

    # ---------- exploration graph ----------
    def add_node(self, task_id: int, type_: str, title: str, body: str = "", *,
                 status: str = "open", severity: str | None = None,
                 asset_id: int | None = None, data: dict | None = None) -> int:
        cur = self._exec(
            "INSERT INTO nodes(task_id, type, title, body, status, severity, asset_id, data_json, created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            (task_id, type_, title, body, status, severity, asset_id, json.dumps(data or {}), utcnow()))
        self.bump_graph(task_id)
        return cur.lastrowid

    def node(self, node_id: int) -> sqlite3.Row | None:
        return self.one("SELECT * FROM nodes WHERE id=?", (node_id,))

    def update_node(self, node_id: int, **fields) -> None:
        if not fields:
            return
        cols, vals = [], []
        for k, v in fields.items():
            if k == "data" and not isinstance(v, str):
                v = json.dumps(v)
            k = "data_json" if k == "data" else k
            cols.append(f"{k}=?")
            vals.append(v)
        self._exec(f"UPDATE nodes SET {', '.join(cols)} WHERE id=?", (*vals, node_id))

    def nodes(self, task_id: int, type_: str | None = None) -> list[sqlite3.Row]:
        if type_:
            return self.query("SELECT * FROM nodes WHERE task_id=? AND type=? ORDER BY id", (task_id, type_))
        return self.query("SELECT * FROM nodes WHERE task_id=? ORDER BY id", (task_id,))

    def add_edge(self, src: int, dst: int, edge_type: str, task_id: int | None = None) -> None:
        if task_id is None:
            row = self.node(src)
            task_id = row["task_id"] if row else None
        self._exec("INSERT INTO edges(task_id, src, dst, edge_type) VALUES(?,?,?,?)",
                   (task_id, src, dst, edge_type))
        if task_id:
            self.bump_graph(task_id)

    def edges(self, task_id: int) -> list[sqlite3.Row]:
        return self.query("SELECT * FROM edges WHERE task_id=? ORDER BY id", (task_id,))

    def anchor(self, node_id: int, asset_id: int) -> None:
        self._exec("INSERT OR IGNORE INTO anchors(node_id, asset_id) VALUES(?,?)", (node_id, asset_id))

    # ---------- evidence / activity / usage ----------
    def add_evidence(self, task_id: int, kind: str, title: str, request: str, response: str) -> int:
        sha = hashlib.sha256(f"{request}\n{response}".encode("utf-8", "replace")).hexdigest()
        cur = self._exec(
            "INSERT INTO evidence(task_id, kind, title, request, response, sha256, created_at)"
            " VALUES(?,?,?,?,?,?,?)",
            (task_id, kind, title, request, response, sha, utcnow()))
        return cur.lastrowid

    def evidence(self, evidence_id: int) -> sqlite3.Row | None:
        return self.one("SELECT * FROM evidence WHERE id=?", (evidence_id,))

    def evidence_for(self, task_id: int) -> list[sqlite3.Row]:
        return self.query("SELECT * FROM evidence WHERE task_id=? ORDER BY id", (task_id,))

    def log(self, task_id: int, role: str, message: str, data: dict | None = None) -> None:
        self._exec("INSERT INTO activity(task_id, ts, role, message, data_json) VALUES(?,?,?,?,?)",
                   (task_id, utcnow(), role, message[:2000], json.dumps(data or {})))

    def activity(self, task_id: int, limit: int = 500) -> list[sqlite3.Row]:
        return self.query("SELECT * FROM activity WHERE task_id=? ORDER BY id LIMIT ?",
                          (task_id, limit))

    def usage(self, task_id: int | None = None) -> list[sqlite3.Row]:
        if task_id is None:
            return self.query("SELECT * FROM llm_usage ORDER BY id")
        return self.query("SELECT * FROM llm_usage WHERE task_id=? ORDER BY id", (task_id,))

    def task_spend(self, task_id: int) -> tuple[int, int]:
        row = self.one("SELECT COALESCE(SUM(prompt_tokens),0) p, COALESCE(SUM(completion_tokens),0) c"
                       " FROM llm_usage WHERE task_id=?", (task_id,))
        return int(row["p"]), int(row["c"])

    def task_turns(self, task_id: int) -> int:
        row = self.one("SELECT COUNT(*) n FROM llm_usage WHERE task_id=? AND role='worker'", (task_id,))
        return int(row["n"])
