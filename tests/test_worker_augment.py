"""Deterministic evidence-to-finding safety net for the LLM worker."""
from __future__ import annotations

import unittest

from aegis.worker import Worker


class TestWorkerAugment(unittest.TestCase):
    def test_tool_evidence_becomes_findings_when_llm_omits_them(self):
        partial = [
            {"tool": "check_security_headers", "result": {
                "url": "http://127.0.0.1:8099", "failed_count": 1, "evidence_id": 41,
                "checks": [{"id": "csp", "status": "fail",
                            "detail": "Content-Security-Policy missing "
                                      "(severity hint: medium)",
                            "recommendation": "Add a CSP."}],
            }},
            {"tool": "enum_paths", "result": {
                "base": "http://127.0.0.1:8099/", "probed": 1,
                "hits": [{"path": ".env", "status": 200,
                          "final_url": "http://127.0.0.1:8099/.env",
                          "evidence_id": 42}],
            }},
            {"tool": "probe_sqli", "result": {
                "url": "http://127.0.0.1:8099/login?user=x", "param": "user",
                "vulnerable": True, "evidence_ids": [43],
                "matches": [{"payload": "'", "signature": "sqlite error"}],
            }},
        ]
        wb = {"summary": "observed some issues", "status": "done",
              "facts": [], "findings": [], "assets": [], "hints": []}

        out = Worker._augment_findings(partial, wb)
        titles = [f["title"] for f in out["findings"]]
        self.assertTrue(any("header" in t.lower() for t in titles), titles)
        self.assertTrue(any(".env" in t.lower() or "environment" in t.lower()
                            for t in titles), titles)
        self.assertTrue(any("SQL" in t for t in titles), titles)
        self.assertTrue(all(f["evidence_ids"] for f in out["findings"]), out["findings"])

    def test_generic_header_finding_does_not_hide_exposed_file(self):
        partial = [
            {"tool": "check_security_headers", "result": {
                "url": "http://127.0.0.1:8099", "evidence_id": 51,
                "checks": [{"id": "csp", "status": "fail",
                            "detail": "missing CSP (severity hint: medium)"}],
            }},
            {"tool": "enum_paths", "result": {
                "hits": [{"path": ".env", "status": 200,
                          "final_url": "http://127.0.0.1:8099/.env",
                          "evidence_id": 52}],
            }},
        ]
        wb = {"summary": "done", "status": "done", "facts": [], "assets": [], "hints": [],
              "findings": [{"title": "Missing Security Headers", "severity": "medium",
                            "description": "various checks failed",
                            "evidence_ids": [51, 52]}]}
        out = Worker._augment_findings(partial, wb)
        titles = [f["title"].lower() for f in out["findings"]]
        self.assertTrue(any("environment" in t for t in titles), titles)

    def test_llm_findings_are_not_duplicated(self):
        partial = [{"tool": "check_security_headers", "result": {
            "url": "http://127.0.0.1:8099", "evidence_id": 7,
            "checks": [{"id": "csp", "status": "fail",
                        "detail": "missing CSP (severity hint: medium)",
                        "recommendation": "Add a CSP."}],
        }}]
        wb = {"summary": "done", "status": "done", "facts": [], "assets": [], "hints": [],
              "findings": [{"title": "Missing CSP", "severity": "medium",
                            "description": "CSP absent", "evidence_ids": [7]}]}
        out = Worker._augment_findings(partial, wb)
        self.assertEqual(len(out["findings"]), 1)


if __name__ == "__main__":
    unittest.main()
