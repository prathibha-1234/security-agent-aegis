"""Dashboard API tests: snapshot, activity, evidence, graph, launch gate."""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from aegis.config import Config
from aegis.dashboard import Dashboard, DashboardServer
from aegis.db import DB


class DashboardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.cfg = Config()
        self.cfg.data_dir = self.root

        self.db = DB(self.root / "aegis.db")
        self.tid = self.db.create_task(
            "http://127.0.0.1:8099", "prove exposure",
            ["http://127.0.0.1:8099"], ["http://127.0.0.1:8099"])
        self.db.log(self.tid, "engine", "run started (mode=llm)")
        self.db.add_asset("endpoint", "http://127.0.0.1:8099/.env")
        self.eid = self.db.add_evidence(
            self.tid, "http", "GET /.env -> 200",
            "GET /.env HTTP/1.1\nHost: 127.0.0.1:8099",
            "HTTP/1.1 200 OK\n\nSECRET_KEY=abc")
        self.fid = self.db.add_node(
            self.tid, "finding", "Exposed environment file", "The .env file is readable.",
            severity="high",
            data={"cwe": "CWE-532", "poe": "curl -i http://127.0.0.1:8099/.env",
                  "recommendation": "Block dotfiles.", "evidence_ids": [self.eid]})
        self.db.log(self.tid, "worker", "wrote finding #%d" % self.fid)

        self.app = Dashboard(self.cfg, allow_launch=False)
        self.server = DashboardServer(("127.0.0.1", 0), self.app)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.app.close()
        self.db.close()
        self.tmp.cleanup()

    # ------------------------------------------------------------------ helpers
    def get(self, path: str) -> tuple[int, str, str]:
        req = urllib.request.Request(self.base + path)
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.headers.get("Content-Type", ""), resp.read().decode()

    def get_json(self, path: str) -> dict:
        status, _, body = self.get(path)
        self.assertEqual(status, 200)
        return json.loads(body)

    def post(self, path: str, payload: dict) -> tuple[int, dict]:
        req = urllib.request.Request(
            self.base + path, data=json.dumps(payload).encode(), method="POST",
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode())
        except urllib.error.HTTPError as err:
            return err.code, json.loads(err.read().decode() or "{}")

    # -------------------------------------------------------------------- tests
    def test_index_is_served(self) -> None:
        status, ctype, body = self.get("/")
        self.assertEqual(status, 200)
        self.assertIn("text/html", ctype)
        self.assertIn("AEGIS", body)

    def test_static_assets(self) -> None:
        for path in ("/app.js", "/styles.css"):
            status, ctype, body = self.get(path)
            self.assertEqual(status, 200, path)
            self.assertTrue(body, path)

    def test_info_reports_read_only(self) -> None:
        info = self.get_json("/api/info")
        self.assertFalse(info["launch_enabled"])
        self.assertIn("model", info)

    def test_task_list(self) -> None:
        data = self.get_json("/api/tasks")
        self.assertEqual(len(data["tasks"]), 1)
        task = data["tasks"][0]
        self.assertEqual(task["id"], self.tid)
        self.assertEqual(task["findings"], 1)
        self.assertEqual(task["status"], "created")

    def test_snapshot(self) -> None:
        snap = self.get_json(f"/api/tasks/{self.tid}")
        self.assertEqual(snap["task"]["id"], self.tid)
        self.assertEqual(snap["counts"]["finding"], 1)
        self.assertEqual(snap["severity"]["high"], 1)
        self.assertEqual(snap["evidence_count"], 1)
        self.assertEqual(snap["findings"][0]["data"]["cwe"], "CWE-532")
        self.assertEqual(len(snap["assets"]), 1)
        self.assertIn("graph_seq", snap["task"])

    def test_activity_incremental(self) -> None:
        full = self.get_json(f"/api/tasks/{self.tid}/activity?after=0")["activity"]
        self.assertEqual(len(full), 2)
        last = full[-1]["id"]
        self.db.log(self.tid, "engine", "run finished")
        delta = self.get_json(f"/api/tasks/{self.tid}/activity?after={last}")["activity"]
        self.assertEqual(len(delta), 1)
        self.assertEqual(delta[0]["message"], "run finished")

    def test_evidence(self) -> None:
        ev = self.get_json(f"/api/tasks/{self.tid}/evidence/{self.eid}")
        self.assertIn("GET /.env", ev["request"])
        self.assertIn("200 OK", ev["response"])
        self.assertEqual(len(ev["sha256"]), 64)

    def test_evidence_wrong_task_is_404(self) -> None:
        other = self.db.create_task("other", "goal", ["other"], ["other"])
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.get(f"/api/tasks/{other}/evidence/{self.eid}")
        self.assertEqual(ctx.exception.code, 404)

    def test_graph(self) -> None:
        graph = self.get_json(f"/api/tasks/{self.tid}/graph")
        types = {n["type"] for n in graph["nodes"]}
        self.assertIn("finding", types)
        self.assertEqual(len(graph["assets"]), 1)

    def test_launch_is_gated(self) -> None:
        status, body = self.post("/api/tasks", {"targets": ["http://127.0.0.1:8099"],
                                               "allow_private": True, "mock": True})
        self.assertEqual(status, 403)
        self.assertIn("disabled", body["error"])

    def test_unknown_route_is_404(self) -> None:
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.get("/api/nope")
        self.assertEqual(ctx.exception.code, 404)



class DashboardAuthTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.cfg = Config()
        self.cfg.data_dir = self.root
        self.db = DB(self.root / "aegis.db")
        self.tid = self.db.create_task("http://127.0.0.1:8099", "prove exposure",
                                       ["http://127.0.0.1:8099"], ["http://127.0.0.1:8099"])
        self.db.log(self.tid, "engine", "run started")
        self.app = Dashboard(self.cfg, allow_launch=False, auth_token="secret-token")
        self.server = DashboardServer(("127.0.0.1", 0), self.app)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.app.close()
        self.db.close()
        self.tmp.cleanup()

    def get(self, path: str, headers=None):
        req = urllib.request.Request(self.base + path, headers=headers or {})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, dict(resp.headers), resp.read().decode()
        except urllib.error.HTTPError as err:
            return err.code, dict(err.headers), err.read().decode()

    def post(self, path: str, payload: dict, headers=None):
        h = {"Content-Type": "application/json"}
        h.update(headers or {})
        req = urllib.request.Request(self.base + path, data=json.dumps(payload).encode(),
                                     method="POST", headers=h)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, dict(resp.headers), json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as err:
            return err.code, dict(err.headers), json.loads(err.read().decode() or "{}")

    def test_api_requires_auth(self):
        status, _, body = self.get("/api/tasks")
        self.assertEqual(status, 401)
        self.assertIn("authentication required", body)

    def test_index_shows_login_when_unauthenticated(self):
        status, _, body = self.get("/")
        self.assertEqual(status, 401)
        self.assertIn("access token", body.lower())

    def test_login_sets_session_cookie(self):
        status, headers, body = self.post("/api/login", {"token": "secret-token"})
        self.assertEqual(status, 200)
        self.assertTrue(body.get("ok"))
        cookie = headers.get("Set-Cookie", "")
        self.assertIn("aegis_session=", cookie)
        # use cookie to access API
        status2, _, body2 = self.get("/api/tasks", headers={"Cookie": cookie.split(";")[0]})
        self.assertEqual(status2, 200)
        data = json.loads(body2)
        self.assertEqual(len(data["tasks"]), 1)

    def test_wrong_token_rejected(self):
        status, _, body = self.post("/api/login", {"token": "wrong"})
        self.assertEqual(status, 401)
        self.assertIn("invalid", body["error"].lower())

    def test_bearer_token_works(self):
        status, _, body = self.get("/api/tasks", headers={"Authorization": "Bearer secret-token"})
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertEqual(data["tasks"][0]["id"], self.tid)


class DashboardSafetyTests(unittest.TestCase):
    def test_read_only_disables_launch(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        cfg = Config()
        cfg.data_dir = root
        app = Dashboard(cfg, allow_launch=True, read_only=True)
        self.addCleanup(app.close)
        self.assertTrue(app.read_only)
        self.assertFalse(app.allow_launch)
        info = app.info()
        self.assertFalse(info["launch_enabled"])
        self.assertTrue(info["read_only"])

    def test_public_launch_refused(self):
        from aegis.dashboard import serve
        cfg = Config()
        with self.assertRaises(SystemExit):
            serve(cfg, host="0.0.0.0", port=0, allow_launch=True, allow_public_launch=False)

    def test_demo_db_path_used(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        demo = root / "demo.db"
        db = DB(demo)
        tid = db.create_task("demo", "goal", ["http://127.0.0.1:1"], ["http://127.0.0.1:1"])
        db.close()
        cfg = Config()
        cfg.data_dir = root / "other"
        app = Dashboard(cfg, allow_launch=False, db_path=demo, read_only=True)
        self.addCleanup(app.close)
        self.assertEqual(app.db_path, demo)
        self.assertEqual(len(app.tasks()), 1)
        self.assertEqual(app.tasks()[0]["id"], tid)


class DashboardPasswordAuthTests(unittest.TestCase):
    def test_password_login_and_gate(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        cfg = Config()
        cfg.data_dir = root
        db = DB(root / "aegis.db")
        db.create_task("demo", "goal", ["http://127.0.0.1:1"], ["http://127.0.0.1:1"])
        db.close()
        app = Dashboard(cfg, auth_user="testing@123567", auth_password="ASBNHF",
                        read_only=True)
        server = DashboardServer(("127.0.0.1", 0), app)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            req = urllib.request.Request(base + "/api/tasks")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req, timeout=10)
            self.assertEqual(ctx.exception.code, 401)

            bad = urllib.request.Request(
                base + "/api/login", data=json.dumps({"username": "testing@123567", "password": "wrong"}).encode(),
                method="POST", headers={"Content-Type": "application/json"})
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(bad, timeout=10)
            self.assertEqual(ctx.exception.code, 401)

            good = urllib.request.Request(
                base + "/api/login",
                data=json.dumps({"username": "testing@123567", "password": "ASBNHF"}).encode(),
                method="POST", headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(good, timeout=10) as resp:
                self.assertEqual(resp.status, 200)
                cookie = (resp.headers.get("Set-Cookie") or "").split(";")[0]

            req = urllib.request.Request(base + "/api/tasks", headers={"Cookie": cookie})
            with urllib.request.urlopen(req, timeout=10) as resp:
                self.assertEqual(resp.status, 200)
                self.assertIn("tasks", json.loads(resp.read().decode()))
            self.assertTrue(app.info()["auth_required"])
            self.assertTrue(app.read_only)
            self.assertFalse(app.allow_launch)
        finally:
            server.shutdown()
            server.server_close()
            app.close()


if __name__ == "__main__":
    unittest.main()

