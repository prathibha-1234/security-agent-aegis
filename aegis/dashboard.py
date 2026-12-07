"""AEGIS live dashboard.

Serves a single-page UI over the same SQLite database the CLI writes to.
Supports token or username/password auth, read-only demo mode, and safe defaults.
"""

from __future__ import annotations

import json
import hmac
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .config import Config
from .db import DB


def _now() -> float:
    return time.time()


class Dashboard:
    """Application state: DB access and auth/session settings."""

    def __init__(
        self,
        cfg: Config,
        allow_launch: bool = False,
        auth_token: str | None = None,
        auth_user: str | None = None,
        auth_password: str | None = None,
        db_path: Path | None = None,
        read_only: bool = False,
        users: dict[str, dict] | None = None,
    ):
        cfg.data_dir.mkdir(parents=True, exist_ok=True)
        self.cfg = cfg
        self.auth_token = (auth_token or "").strip() or None
        # users: {username: {"password": str, "role": "admin"|"viewer"}}
        self.users: dict[str, dict] = {}
        if users:
            for name, spec in users.items():
                if not name:
                    continue
                pw = str((spec or {}).get("password") or "")
                role = str((spec or {}).get("role") or "viewer").lower()
                if role not in ("admin", "viewer"):
                    role = "viewer"
                if pw:
                    self.users[str(name)] = {"password": pw, "role": role}
        # backward compat: single auth_user/auth_password is treated as admin
        self.auth_user = (auth_user or "") or None
        self.auth_password = (auth_password or "") or None
        if bool(self.auth_user) != bool(self.auth_password):
            raise ValueError("auth_user and auth_password must be provided together")
        if self.auth_user and self.auth_password:
            self.users.setdefault(self.auth_user, {"password": self.auth_password, "role": "admin"})
        self.read_only = bool(read_only)
        self.allow_launch = bool(allow_launch) and not self.read_only
        self.db_path = Path(db_path) if db_path is not None else (Path(cfg.data_dir) / "aegis.db")
        self.db = DB(self.db_path)
        # sessions: sid -> {"ts": float, "role": str, "user": str}
        self.sessions: dict[str, dict] = {}
        self._sessions_lock = threading.Lock()
        self._session_ttl = 12 * 60 * 60

    def close(self) -> None:
        self.db.close()

    # -------------------------------------------------------------- launch/cancel
    def _running(self) -> dict[int, dict]:
        if not hasattr(self, "_runs"):
            self._runs = {}
        return self._runs

    def launch_task(self, payload: dict) -> dict:
        if self.read_only or not self.allow_launch:
            raise PermissionError("scan launch is disabled on this dashboard")
        targets = payload.get("targets") or []
        if isinstance(targets, str):
            targets = [t.strip() for t in targets.replace(",", "\n").splitlines() if t.strip()]
        targets = [str(t).strip() for t in targets if str(t).strip()]
        if not targets:
            raise ValueError("at least one target is required")

        goal = str(payload.get("goal") or "Assess the target for security issues with evidence").strip()
        noise = str(payload.get("noise") or self.cfg.noise.profile or "quiet")
        model = str(payload.get("model") or self.cfg.llm.model or "").strip() or self.cfg.llm.model
        allow_private = bool(payload.get("allow_private", self.cfg.scope.allow_private))
        mock = bool(payload.get("mock", self.cfg.mock))

        # build a per-run config (shallow copy)
        import copy
        cfg = copy.deepcopy(self.cfg)
        cfg.noise.profile = noise
        cfg.scope.allow_private = allow_private
        cfg.mock = mock
        if model:
            cfg.llm.model = model

        # scope defaults to target hosts
        from urllib.parse import urlparse
        scope = []
        for t in targets:
            try:
                u = urlparse(t if "://" in t else "http://" + t)
                host = u.hostname or t
                if host:
                    scope.append(host)
            except Exception:
                scope.append(t)
        if not scope:
            scope = targets[:]

        name = targets[0]
        task_id = self.db.create_task(name=name, goal=goal, targets=targets, scope=scope)
        self.db.update_task(task_id, status="queued")
        self.db.log(task_id, "dashboard", f"scan queued: targets={targets} mock={mock} noise={noise}")

        stop_event = threading.Event()
        rec = {"thread": None, "stop_event": stop_event}
        self._running()[task_id] = rec

        def _run():
            try:
                from .engine import Engine
                eng = Engine(cfg, self.db, task_id, mock=mock, stop_event=stop_event)
                eng.run()
            except Exception as exc:
                try:
                    self.db.update_task(task_id, status="failed")
                    self.db.log(task_id, "engine", f"dashboard launch failed: {type(exc).__name__}: {exc}")
                except Exception:
                    pass
            finally:
                self._running().pop(task_id, None)

        th = threading.Thread(target=_run, daemon=True, name=f"aegis-task-{task_id}")
        rec["thread"] = th
        th.start()
        return {"task_id": task_id}

    def cancel_task(self, task_id: int) -> dict:
        if self.read_only:
            raise PermissionError("read-only dashboard")
        rec = self._running().get(task_id)
        if not rec:
            # best effort: mark cancel requested in logs
            self.db.log(task_id, "dashboard", "cancel requested (no active runner)")
            return {"ok": True, "running": False}
        rec["stop_event"].set()
        self.db.log(task_id, "dashboard", "cancel requested")
        return {"ok": True, "running": True}

    @property
    def auth_required(self) -> bool:
        return bool(self.auth_token or self.users)

    def _prune_sessions(self) -> None:
        cutoff = _now() - self._session_ttl
        stale = [sid for sid, s in self.sessions.items() if float((s or {}).get("ts", 0)) < cutoff]
        for sid in stale:
            self.sessions.pop(sid, None)

    def issue_session(self, role: str = "viewer", user: str = "") -> str:
        sid = secrets.token_urlsafe(24)
        with self._sessions_lock:
            self._prune_sessions()
            self.sessions[sid] = {"ts": _now(), "role": role, "user": user}
        return sid

    def session_info(self, sid: str | None) -> dict | None:
        if not sid:
            return None
        with self._sessions_lock:
            self._prune_sessions()
            s = self.sessions.get(sid)
            if not s:
                return None
            s["ts"] = _now()
            return dict(s)

    def check_session(self, sid: str | None) -> bool:
        return self.session_info(sid) is not None

    def revoke_session(self, sid: str | None) -> None:
        if not sid:
            return
        with self._sessions_lock:
            self.sessions.pop(sid, None)

    def check_token(self, token: str | None) -> bool:
        if not token or not self.auth_token:
            return False
        return hmac.compare_digest(token, self.auth_token)

    def authenticate_user(self, username: str | None, password: str | None) -> dict | None:
        uname = str(username or "")
        pw = str(password or "")
        spec = self.users.get(uname)
        if not spec:
            return None
        if not hmac.compare_digest(pw, str(spec.get("password") or "")):
            return None
        return {"user": uname, "role": str(spec.get("role") or "viewer")}

    def check_password(self, username: str | None, password: str | None) -> bool:
        # backward compat
        return self.authenticate_user(username, password) is not None

    def info(self) -> dict:
        return {
            "launch_enabled": self.allow_launch,
            "read_only": self.read_only,
            "auth_required": self.auth_required,
            "model": self.cfg.llm.model,
            "base_url": self.cfg.llm.base_url,
            "mock": self.cfg.mock,
            "noise": self.cfg.noise.profile,
            "allow_private": self.cfg.scope.allow_private,
            "version": "1.0",
        }

    def tasks(self) -> list[dict]:
        rows = self.db.tasks()
        out = []
        for row in rows:
            t = dict(row)
            findings = [dict(x) for x in self.db.nodes(t["id"], "finding")]
            evidence = [dict(x) for x in self.db.evidence_for(t["id"])]
            assets = [dict(x) for x in self.db.assets()]
            sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
            for f in findings:
                sv = (f.get("severity") or "info").lower()
                if sv in sev:
                    sev[sv] += 1
            goal = t.get("goal") or ""
            name = t.get("name") or (goal[:60] + ("..." if len(goal) > 60 else "")) or f"Task {t['id']}"
            out.append({
                "id": t["id"],
                "name": name,
                "goal": goal,
                "targets": json.loads(t.get("targets") or "[]"),
                "status": t.get("status"),
                "phase": t.get("phase"),
                "created_at": t.get("created_at"),
                "updated_at": t.get("updated_at"),
                "graph_seq": t.get("graph_seq", 0),
                "findings": len(findings),
                "assets": len(assets),
                "severity": sev,
                "evidence_count": len(evidence),
            })
        return out

    def snapshot(self, task_id: int) -> dict | None:
        row = self.db.task(task_id)
        if not row:
            return None
        t = dict(row)
        evidence = [dict(x) for x in self.db.evidence_for(task_id)]
        assets = [dict(x) for x in self.db.assets()]
        nodes = [dict(x) for x in self.db.nodes(task_id)]
        edges = [dict(x) for x in self.db.edges(task_id)]
        counts: dict[str, int] = {}
        sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        norm_nodes = []
        for item in nodes:
            raw = item.get("data")
            if raw is None and "data_json" in item:
                raw = item.get("data_json")
            if isinstance(raw, str):
                try:
                    item["data"] = json.loads(raw)
                except Exception:
                    item["data"] = raw
            elif raw is not None:
                item["data"] = raw
            elif "data" not in item:
                item["data"] = {}
            norm_nodes.append(item)
            typ = item.get("type") or "unknown"
            counts[typ] = counts.get(typ, 0) + 1
        for n in norm_nodes:
            if n.get("type") == "finding":
                sv = (n.get("severity") or "info").lower()
                if sv in sev:
                    sev[sv] += 1
        norm_findings = [n for n in norm_nodes if n.get("type") == "finding"]
        task = dict(t)
        task["targets"] = json.loads(task.get("targets") or "[]")
        task["scope"] = json.loads(task.get("scope") or "[]")
        goal = task.get("goal") or ""
        task["name"] = task.get("name") or (goal[:60] + ("..." if len(goal) > 60 else "")) or f"Task {task_id}"
        task["running_here"] = False
        task["planner_rounds"] = task.get("planner_rounds") or 0
        counts["finding"] = counts.get("finding", 0)
        counts["facts"] = counts.get("fact", 0)
        counts["hint"] = counts.get("hint", 0)
        counts["intent"] = counts.get("intent", 0)
        counts["intents_done"] = len([n for n in norm_nodes if n.get("type") == "intent" and str(n.get("status")).lower() in ("done","completed","closed")])
        spend_total = 0
        spend_calls = 0
        try:
            for u in self.db.usage(task_id):
                ud = dict(u)
                spend_total += int(ud.get("total_tokens") or 0)
                spend_calls += 1
        except Exception:
            pass
        return {
            "task": task,
            "nodes": norm_nodes,
            "edges": edges,
            "findings": norm_findings,
            "assets": assets,
            "evidence": evidence,
            "evidence_count": len(evidence),
            "counts": counts,
            "severity": sev,
            "spend": {"total": spend_total, "calls": spend_calls},
        }

    def activity(self, task_id: int, after: int = 0) -> list[dict]:
        # DB.activity takes (task_id, limit) in this codebase; support after filter here.
        rows = self.db.query("SELECT * FROM activity WHERE task_id=? AND id>? ORDER BY id", (task_id, after))
        return [dict(r) for r in rows]

    def graph(self, task_id: int) -> dict | None:
        t = self.db.task(task_id)
        if not t:
            return None
        nodes = []
        for n in self.db.nodes(task_id):
            item = dict(n)
            raw = item.get("data")
            if raw is None and "data_json" in item:
                raw = item.get("data_json")
            if isinstance(raw, str):
                try:
                    item["data"] = json.loads(raw)
                except Exception:
                    item["data"] = raw
            elif raw is not None:
                item["data"] = raw
            elif "data" not in item:
                item["data"] = {}
            nodes.append(item)
        node_ids = {n.get("id") for n in nodes}
        anchors = []
        try:
            for a in self.db.anchors():
                ad = dict(a)
                if ad.get("node_id") in node_ids:
                    anchors.append(ad)
        except Exception:
            # fallback: read anchors table directly if DB helper differs
            try:
                for a in self.db.query("SELECT node_id, asset_id FROM anchors"):
                    ad = dict(a)
                    if ad.get("node_id") in node_ids:
                        anchors.append(ad)
            except Exception:
                anchors = []
        return {"nodes": nodes, "edges": [dict(e) for e in self.db.edges(task_id)], "assets": [dict(a) for a in self.db.assets()], "anchors": anchors}

    def evidence(self, task_id: int, evidence_id: int) -> dict | None:
        ev = self.db.evidence(evidence_id)
        if not ev:
            return None
        evd = dict(ev)
        if int(evd.get("task_id")) != int(task_id):
            return None
        return evd


def _login_html(app: Dashboard) -> str:
    token_mode = bool(app.auth_token) and not bool(app.auth_user)
    if token_mode:
        return """<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>
<title>AEGIS Login</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#070a11;color:#e7eefc;font:14px/1.4 Segoe UI,system-ui,sans-serif}.card{width:min(420px,92vw);background:#0e1523;border:1px solid #1d2942;border-radius:14px;padding:24px}h1{margin:0 0 6px;font-size:20px}p{margin:0 0 18px;color:#8b9bb8;font-size:12px}label{display:block;font-size:12px;color:#8b9bb8;margin:8px 0 6px}input{width:100%;box-sizing:border-box;background:#0b101c;border:1px solid #1d2942;border-radius:9px;padding:10px 12px;color:#e7eefc}button{margin-top:14px;width:100%;padding:10px 12px;border-radius:9px;border:1px solid #0ea5e9;background:#38bdf8;color:#04131f;font-weight:700;cursor:pointer}.err{margin-top:12px;color:#fda4af;font-size:12px;min-height:1.2em}</style></head>
<body><form class='card' id='f'><h1>AEGIS</h1><p>Enter the access token to view the dashboard.</p>
<label for='token'>Access token</label><input id='token' name='token' type='password' autocomplete='off' required>
<button type='submit'>Sign in</button><div class='err' id='msg'></div></form>
<script>const f=document.getElementById('f'),m=document.getElementById('msg');f.addEventListener('submit',async(e)=>{e.preventDefault();m.textContent='';try{const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({token:document.getElementById('token').value})});const b=await r.json().catch(()=>({}));if(!r.ok){m.textContent=b.error||('Login failed ('+r.status+')');return;}location.href='/';}catch(ex){m.textContent=String(ex.message||ex);}});</script></body></html>"""
    return """<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>
<title>AEGIS Login</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#070a11;color:#e7eefc;font:14px/1.4 Segoe UI,system-ui,sans-serif}.card{width:min(420px,92vw);background:#0e1523;border:1px solid #1d2942;border-radius:14px;padding:24px}h1{margin:0 0 6px;font-size:20px}p{margin:0 0 18px;color:#8b9bb8;font-size:12px}label{display:block;font-size:12px;color:#8b9bb8;margin:8px 0 6px}input{width:100%;box-sizing:border-box;background:#0b101c;border:1px solid #1d2942;border-radius:9px;padding:10px 12px;color:#e7eefc}button{margin-top:14px;width:100%;padding:10px 12px;border-radius:9px;border:1px solid #0ea5e9;background:#38bdf8;color:#04131f;font-weight:700;cursor:pointer}.err{margin-top:12px;color:#fda4af;font-size:12px;min-height:1.2em}small{display:block;margin-top:14px;color:#5f6f8c;font-size:11px}</style></head>
<body><form class='card' id='f'><h1>AEGIS</h1><p>Sign in to view the dashboard.</p>
<label for='username'>Username</label><input id='username' name='username' type='text' autocomplete='username' required>
<label for='password'>Password</label><input id='password' name='password' type='password' autocomplete='current-password' required>
<button type='submit'>Sign in</button><div class='err' id='msg'></div><small>Read-only demo. Use authorized local testing only.</small></form>
<script>const f=document.getElementById('f'),m=document.getElementById('msg');f.addEventListener('submit',async(e)=>{e.preventDefault();m.textContent='';try{const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:document.getElementById('username').value,password:document.getElementById('password').value})});const b=await r.json().catch(()=>({}));if(!r.ok){m.textContent=b.error||('Login failed ('+r.status+')');return;}location.href='/';}catch(ex){m.textContent=String(ex.message||ex);}});</script></body></html>"""


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "AEGISDashboard/1.0"

    def log_message(self, fmt, *args):
        pass

    @property
    def app(self) -> Dashboard:
        return self.server.dashboard  # type: ignore[attr-defined]

    def _send(self, status: int, body: bytes, content_type: str = "application/json; charset=utf-8", headers: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, obj: dict | list, headers: dict | None = None) -> None:
        h = {"Cache-Control": "no-store"}
        if headers:
            h.update(headers)
        self._send(status, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8", h)

    def _html(self, status: int, html: str, headers: dict | None = None) -> None:
        self._send(status, html.encode("utf-8"), "text/html; charset=utf-8", headers)

    def _read_json(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return {}
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception:
            return {}
        return obj if isinstance(obj, dict) else {}

    def _cookie(self, name: str) -> str | None:
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                if k.strip() == name:
                    return v.strip()
        return None

    def _bearer(self) -> str | None:
        auth = (self.headers.get("Authorization") or "").strip()
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return None

    def _auth_ctx(self) -> dict | None:
        app = self.app
        if not app.auth_required:
            return {"role": "admin", "user": "local"}
        if app.check_token(self._bearer()):
            return {"role": "admin", "user": "token"}
        sess = app.session_info(self._cookie("aegis_session"))
        if sess:
            return {"role": sess.get("role", "viewer"), "user": sess.get("user", "")}
        return None

    def _authed(self) -> bool:
        return self._auth_ctx() is not None

    def _require_api_auth(self) -> bool:
        ctx = self._auth_ctx()
        if ctx:
            self._auth = ctx
            return True
        self._json(401, {"error": "authentication required"})
        return False

    def _require_admin(self) -> bool:
        if not self._require_api_auth():
            return False
        ctx = getattr(self, "_auth", None) or {"role": "viewer"}
        if ctx.get("role") != "admin":
            self._json(403, {"error": "admin access required"})
            return False
        return True

    def _serve_static(self, name: str) -> None:
        web_dir = Path(__file__).resolve().parent / "web"
        path = (web_dir / name).resolve()
        if not str(path).startswith(str(web_dir.resolve())):
            return self._json(404, {"error": "not found"})
        if not path.exists() or not path.is_file():
            return self._json(404, {"error": "not found"})
        data = path.read_bytes()
        ctype = "text/plain; charset=utf-8"
        if name.endswith(".html"):
            ctype = "text/html; charset=utf-8"
        elif name.endswith(".js"):
            ctype = "application/javascript; charset=utf-8"
        elif name.endswith(".css"):
            ctype = "text/css; charset=utf-8"
        self._send(200, data, ctype)

    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        app = self.app

        if path in ("/", "/index.html"):
            if not self._authed():
                return self._html(401, _login_html(app))
            return self._serve_static("index.html")

        if path == "/healthz":
            return self._json(200, {"ok": True, "read_only": app.read_only})

        if path in ("/app.js", "/styles.css"):
            if not self._authed():
                return self._json(401, {"error": "authentication required"})
            return self._serve_static(path.lstrip("/"))

        if path == "/api/info":
            if not self._require_api_auth():
                return
            info = app.info()
            ctx = getattr(self, "_auth", None) or {}
            info["role"] = ctx.get("role", "viewer")
            info["user"] = ctx.get("user", "")
            return self._json(200, info)

        if path == "/api/tasks":
            if not self._require_api_auth():
                return
            return self._json(200, {"tasks": app.tasks()})

        if path.startswith("/api/tasks/"):
            if not self._require_api_auth():
                return
            parts = [p for p in path.split("/") if p]
            if len(parts) == 3:
                try:
                    tid = int(parts[2])
                except ValueError:
                    return self._json(404, {"error": "not found"})
                snap = app.snapshot(tid)
                if not snap:
                    return self._json(404, {"error": "task not found"})
                return self._json(200, snap)
            if len(parts) == 4 and parts[3] == "activity":
                try:
                    tid = int(parts[2]); after = int((qs.get("after") or ["0"])[0])
                except ValueError:
                    return self._json(400, {"error": "bad request"})
                if not app.db.task(tid):
                    return self._json(404, {"error": "task not found"})
                return self._json(200, {"activity": app.activity(tid, after=after)})
            if len(parts) == 4 and parts[3] == "graph":
                try:
                    tid = int(parts[2])
                except ValueError:
                    return self._json(404, {"error": "not found"})
                g = app.graph(tid)
                if not g:
                    return self._json(404, {"error": "task not found"})
                return self._json(200, g)
            if len(parts) == 5 and parts[3] == "evidence":
                try:
                    tid = int(parts[2]); eid = int(parts[4])
                except ValueError:
                    return self._json(404, {"error": "not found"})
                ev = app.evidence(tid, eid)
                if not ev:
                    return self._json(404, {"error": "evidence not found"})
                return self._json(200, ev)
            return self._json(404, {"error": "not found"})

        if path == "/api/stream":
            if not self._require_api_auth():
                return
            try:
                tid = int((qs.get("task_id") or ["0"])[0])
            except ValueError:
                return self._json(400, {"error": "bad task_id"})
            return self._stream(tid)

        return self._json(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        app = self.app
        body = self._read_json()

        if path == "/api/login":
            token = body.get("token")
            username = body.get("username")
            password = body.get("password")
            role = "viewer"
            user = ""
            ok = False
            if token is not None and app.auth_token:
                ok = app.check_token(str(token))
                if ok:
                    role = "admin"
                    user = "token"
            if not ok and (username is not None or password is not None) and app.users:
                auth = app.authenticate_user(str(username or ""), str(password or ""))
                if auth:
                    ok = True
                    role = auth.get("role", "viewer")
                    user = auth.get("user", "")
            if not ok:
                return self._json(401, {"error": "invalid token or credentials"})
            sid = app.issue_session(role=role, user=user)
            return self._json(200, {"ok": True, "role": role, "user": user}, headers={"Set-Cookie": f"aegis_session={sid}; HttpOnly; SameSite=Lax; Path=/; Max-Age=43200"})

        if path == "/api/logout":
            app.revoke_session(self._cookie("aegis_session"))
            return self._json(200, {"ok": True}, headers={"Set-Cookie": "aegis_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"})

        if not self._require_api_auth():
            return

        if path == "/api/tasks":
            if not self._require_admin():
                return
            try:
                result = app.launch_task(body)
                return self._json(200, result)
            except PermissionError as e:
                return self._json(403, {"error": str(e)})
            except ValueError as e:
                return self._json(400, {"error": str(e)})
            except Exception as e:
                return self._json(500, {"error": f"failed to start scan: {e}"})
        if path.startswith("/api/tasks/") and path.endswith("/cancel"):
            if not self._require_admin():
                return
            try:
                parts = [p for p in path.split("/") if p]
                tid = int(parts[2])
            except Exception:
                return self._json(400, {"error": "bad task id"})
            try:
                return self._json(200, app.cancel_task(tid))
            except PermissionError as e:
                return self._json(403, {"error": str(e)})
            except Exception as e:
                return self._json(500, {"error": str(e)})

        return self._json(404, {"error": "not found"})

    def _stream(self, task_id: int) -> None:
        app = self.app
        if not app.db.task(task_id):
            return self._json(404, {"error": "task not found"})
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        def send_event(event: str, data: dict) -> None:
            payload = json.dumps(data, ensure_ascii=False)
            self.wfile.write(f"event: {event}\ndata: {payload}\n\n".encode("utf-8"))
            self.wfile.flush()
        def make_tick(snap: dict, last_act: int) -> dict:
            t = snap.get("task") or {}
            return {
                "id": t.get("id"),
                "status": t.get("status"),
                "graph_seq": t.get("graph_seq", 0),
                "findings": (snap.get("counts") or {}).get("finding", 0),
                "activity_last": last_act,
                "assets": len(snap.get("assets") or []),
            }
        last_activity = 0
        last_seq = -1
        try:
            snap = app.snapshot(task_id)
            if snap:
                send_event("snapshot", snap)
                # compute last activity id
                acts = app.activity(task_id, after=0)
                if acts:
                    last_activity = int(acts[-1].get("id") or 0)
                send_event("tick", make_tick(snap, last_activity))
                last_seq = int(snap["task"].get("graph_seq") or 0)
            while True:
                time.sleep(1.0)
                snap = app.snapshot(task_id)
                if not snap:
                    break
                acts = app.activity(task_id, after=last_activity)
                for a in acts:
                    aid = int(a.get("id") or 0)
                    if aid > last_activity:
                        last_activity = aid
                    send_event("activity", a)
                seq = int(snap["task"].get("graph_seq") or 0)
                if seq != last_seq or acts:
                    send_event("snapshot", snap)
                    send_event("tick", make_tick(snap, last_activity))
                    last_seq = seq
                status = (snap.get("task") or {}).get("status")
                if status in ("completed", "failed", "cancelled", "done"):
                    send_event("tick", make_tick(snap, last_activity))
                    break
        except Exception:
            return


class DashboardServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(self, server_address, app: Dashboard):
        self.dashboard = app
        super().__init__(server_address, DashboardHandler)


def serve(
    cfg: Config,
    host: str = "127.0.0.1",
    port: int = 8787,
    allow_launch: bool = False,
    auth_token: str | None = None,
    auth_user: str | None = None,
    auth_password: str | None = None,
    db_path: Path | None = None,
    read_only: bool = False,
    allow_public_launch: bool = False,
    admin_user: str | None = None,
    admin_password: str | None = None,
    viewer_user: str | None = None,
    viewer_password: str | None = None,
) -> int:
    # backward compat: --auth-user/--auth-password means admin
    if auth_user and not admin_user:
        admin_user = auth_user
        admin_password = auth_password
    if bool(admin_user) != bool(admin_password):
        raise ValueError("admin_user and admin_password must be provided together")
    if bool(viewer_user) != bool(viewer_password):
        raise ValueError("viewer_user and viewer_password must be provided together")

    users: dict[str, dict] = {}
    if admin_user and admin_password:
        users[admin_user] = {"password": admin_password, "role": "admin"}
    if viewer_user and viewer_password:
        users[viewer_user] = {"password": viewer_password, "role": "viewer"}

    loopback = host in ("127.0.0.1", "localhost", "::1")
    if allow_launch and not loopback and not allow_public_launch:
        # explicit hard stop (tests expect SystemExit)
        raise SystemExit("Refusing to enable scan launch on a non-loopback host without --allow-public-launch")

    app = Dashboard(
        cfg,
        allow_launch=allow_launch,
        auth_token=auth_token,
        users=users,
        db_path=db_path,
        read_only=read_only,
    )

    server = DashboardServer((host, port), app)
    actual_port = server.server_address[1]
    shown_host = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    url = f"http://{shown_host}:{actual_port}/"
    print(f"  AEGIS dashboard  ->  {url}")
    print(f"  database         ->  {app.db_path}")
    print(f"  mode             ->  {'read-only' if app.read_only else 'live'}")
    auth_modes = []
    if app.users:
        auth_modes.append("username/password")
    if auth_token:
        auth_modes.append("token")
    print(f"  auth             ->  {', '.join(auth_modes) if auth_modes else 'disabled'}")
    if app.users:
        roles = ", ".join([f"{u}({v.get('role')})" for u, v in app.users.items()])
        print(f"  users            ->  {roles}")
    print(f"  launch scans     ->  {'enabled' if app.allow_launch else 'disabled'}")
    if not loopback and not app.auth_required:
        print("  [warn] bound beyond loopback without auth — use --auth-user/--auth-token")
    if app.allow_launch:
        print("  [warn] launch enabled — anyone with dashboard access can start scans")
    print("  press Ctrl+C to stop")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n  dashboard stopped")
    finally:
        server.server_close()
        app.close()
    return 0
