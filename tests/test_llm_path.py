"""Integration test for the REAL LLM code path using a local fake OpenAI endpoint.

No API key or internet needed: the fake server returns planner JSON, a tool call,
then the worker's final write-back JSON. Validates llm.py, the OpenAI SDK wiring,
tool-call loop, evidence-bound findings and budget accounting.
"""
from __future__ import annotations

import json
import re
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from aegis.config import Config
from aegis.db import DB
from aegis.engine import Engine

PLACEHOLDER = "__TARGET__"


class FakeOpenAI(BaseHTTPRequestHandler):
    planner_calls = 0

    def log_message(self, fmt, *args):
        pass

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        messages = body.get("messages", [])
        system = str(messages[0].get("content", "")) if messages else ""
        target = self.server.target  # type: ignore[attr-defined]
        completion: dict
        if "AEGIS-Planner" in system:
            type(self).planner_calls += 1
            if type(self).planner_calls == 1:
                content = json.dumps({
                    "rationale": "first round: audit headers",
                    "goal_status": "exploring",
                    "todolist": ["header audit"],
                    "intents": [{"title": "Header audit", "target": target, "kind": "surface",
                                 "description": "check_security_headers on the target"}],
                })
            else:
                content = json.dumps({"rationale": "done", "goal_status": "proven",
                                      "todolist": ["header audit"], "intents": []})
            message = {"role": "assistant", "content": content}
            finish = "stop"
        elif any(m.get("role") == "tool" for m in messages):
            raw = str(next(m.get("content", "") for m in messages if m.get("role") == "tool"))
            m = re.search(r'"evidence_id"\s*:\s*(\d+)', raw)
            evid = int(m.group(1)) if m else None
            content = json.dumps({
                "summary": "header audit complete",
                "status": "done",
                "facts": [{"title": "server header", "body": "VulnShop/0.9", "asset": target}],
                "findings": [{"title": "Missing CSP (verified via fake LLM)", "severity": "medium",
                              "cwe": "CWE-693", "description": "CSP header missing",
                              "recommendation": "Add a Content-Security-Policy",
                              "evidence_ids": [evid] if evid else [], "poe": "proven",
                              "asset": target}],
                "assets": [], "hints": [],
            })
            message = {"role": "assistant", "content": content}
            finish = "stop"
        else:
            message = {"role": "assistant", "content": None,
                       "tool_calls": [{"id": "call_llm_test_1", "type": "function",
                                       "function": {"name": "check_security_headers",
                                                    "arguments": json.dumps({"url": target})}}]}
            finish = "tool_calls"

        payload = {"id": "chatcmpl-fake", "object": "chat.completion", "created": 0,
                   "model": "fake-model",
                   "choices": [{"index": 0, "message": message, "finish_reason": finish}],
                   "usage": {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150}}
        data = json.dumps(payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class TestRealLLMPath(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import sys
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "examples"))
        from vulnerable_app import VulnerableHandler  # noqa: PLC0415
        cls.vuln = ThreadingHTTPServer(("127.0.0.1", 0), VulnerableHandler)
        threading.Thread(target=cls.vuln.serve_forever, daemon=True).start()
        cls.llm = ThreadingHTTPServer(("127.0.0.1", 0), FakeOpenAI)
        cls.llm.target = f"http://127.0.0.1:{cls.vuln.server_port}"  # type: ignore[attr-defined]
        threading.Thread(target=cls.llm.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.vuln.shutdown(); cls.vuln.server_close()
        cls.llm.shutdown(); cls.llm.server_close()

    def test_llm_driven_campaign(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = Config()
            cfg.data_dir = Path(td)
            cfg.scope.allow_private = True
            cfg.noise.profile = "off"
            cfg.llm.base_url = f"http://127.0.0.1:{self.llm.server_port}/v1"
            cfg.llm.api_key = "fake-key-for-test"
            cfg.llm.model = "fake-model"
            cfg.llm.max_retries = 0
            cfg.engine.max_planner_rounds = 6
            db = DB(Path(td) / "llm.db")
            tid = db.create_task("llm-path", "prove the LLM path works",
                                 [self.llm.target], ["127.0.0.1"])
            try:
                status = Engine(cfg, db, tid, mock=False).run()
                self.assertEqual(status, "done", status)
                findings = db.nodes(tid, "finding")
                self.assertEqual(len(findings), 1)
                data = json.loads(findings[0]["data_json"])
                self.assertTrue(data["evidence_ids"])
                self.assertTrue(db.evidence(data["evidence_ids"][0]))
                self.assertGreater(db.task_spend(tid)[0], 0, "usage must be recorded")
                roles = {r["role"] for r in db.activity(tid)}
                self.assertIn("tool", roles)
                self.assertIn("planner", roles)
                self.assertIn("worker", roles)
            finally:
                db.close()


if __name__ == "__main__":
    import unittest
    unittest.main()
