"""Reports: evidence-backed findings, coverage graph, mermaid diagram, exports."""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone

from .db import DB


class Reporter:
    def __init__(self, db: DB, task_id: int):
        self.db = db
        self.task_id = task_id
        self.task = db.task(task_id)
        if not self.task:
            raise ValueError(f"task {task_id} does not exist")

    # ------------------------------------------------------------- markdown
    def markdown(self) -> str:
        db, tid = self.db, self.task_id
        t = self.task
        findings = db.nodes(tid, "finding")
        facts = db.nodes(tid, "fact")
        intents = db.nodes(tid, "intent")
        assets = db.assets()
        sev = Counter(n["severity"] or "info" for n in findings)
        p, c = db.task_spend(tid)

        out: list[str] = [
            "# AEGIS — Security Assessment Report", "",
            f"**Task:** #{t['id']} — {t['name']}", "",
            f"- **Status:** `{t['status']}`",
            f"- **Generated:** {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
            f"- **Goal:** {t['goal']}",
            f"- **Targets:** {', '.join(json.loads(t['targets_json']))}",
            f"- **Scope:** {', '.join(json.loads(t['scope_json'])) or '(unrestricted)'}",
            f"- **Spend:** {p + c} tokens ({p} prompt / {c} completion)",
            "", "## Summary", "",
            f"- Assets discovered: **{len(assets)}**",
            f"- Intents executed: **{len([n for n in intents if n['status'] == 'done'])}**"
            f" / {len(intents)}",
            f"- Facts recorded: **{len(facts)}**",
            f"- Findings: **{len(findings)}** "
            f"(critical {sev['critical']}, high {sev['high']}, medium {sev['medium']}, "
            f"low {sev['low']}, info {sev['info']})",
            "",
        ]

        if findings:
            out += ["## Findings", "",
                    "| # | Severity | Finding | CWE | POE | Status |",
                    "|---|----------|---------|-----|-----|--------|"]
            order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
            for n in sorted(findings, key=lambda x: order.get(x["severity"], 9)):
                d = json.loads(n["data_json"] or "{}")
                out.append(f"| {n['id']} | {n['severity'] or 'info'} | {n['title']} "
                           f"| {d.get('cwe') or '-'} | {d.get('poe') or '-'} | {n['status']} |")
            out.append("")
            for n in sorted(findings, key=lambda x: order.get(x["severity"], 9)):
                d = json.loads(n["data_json"] or "{}")
                out += [f"### {n['id']}. {n['title']} — {n['severity'] or 'info'}", "",
                        n["body"] or "(no description)", "",
                        f"- **CWE:** {d.get('cwe') or '-'}",
                        f"- **Proof of exploitability:** {d.get('poe') or '-'}",
                        f"- **Asset:** {d.get('asset') or '-'}",
                        f"- **Recommendation:** {d.get('recommendation') or '-'}", ""]
                for evid in (d.get("evidence_ids") or []):
                    e = db.evidence(evid)
                    if not e:
                        continue
                    out += [f"**Evidence #{e['id']} — {e['kind']}: {e['title']}**", "",
                            "```http", (e["request"] or "")[:2500], "```", "",
                            "```http", (e["response"] or "")[:2500], "```", ""]
        else:
            out += ["## Findings", "", "_No findings recorded._", ""]

        out += ["## Facts", ""]
        if facts:
            for n in facts:
                out.append(f"- **{n['title']}** — {(n['body'] or '')[:700]}")
        else:
            out.append("_None._")
        out.append("")

        out += ["## Asset coverage", "",
                "| Asset ID | Type | Value | Linked exploration nodes |",
                "|----------|------|-------|--------------------------|"]
        coverage = {}
        for row in db.query("SELECT a.asset_id, COUNT(*) n FROM anchors a"
                            " JOIN nodes nd ON nd.id=a.node_id WHERE nd.task_id=? GROUP BY a.asset_id",
                            (tid,)):
            coverage[row["asset_id"]] = row["n"]
        for a in assets:
            out.append(f"| {a['id']} | {a['type']} | {a['value']} | "
                       f"{coverage.get(a['id'], 0)} |")
        out += ["", "## Exploration graph", "", "```mermaid", self.mermaid(), "```", ""]

        out += ["## Activity (last 60 events)", ""]
        for r in db.activity(tid, limit=60)[-60:]:
            out.append(f"- `{r['ts']}` **[{r['role']}]** {r['message'][:400]}")
        return "\n".join(out)

    # ---------------------------------------------------------------- mermaid
    def mermaid(self) -> str:
        db, tid = self.db, self.task_id
        ids = set()
        lines = ["flowchart TD"]
        for n in db.nodes(tid):
            label = n["title"].replace('"', "'").replace("\n", " ")[:80]
            shapes = {"goal": ("([\"GOAL", "\"])"),
                      "intent": ("[\"INTENT", "\"]"),
                      "fact": ("(\"FACT", "\")"),
                      "finding": ("{{\"FINDING", "}}"),
                      "hint": ("(\"HINT", "\")")}
            prefix, suffix = shapes.get(n["type"], ("[\"", "\"]"))
            status = f" [{n['status']}]" if n["status"] not in ("open", "done") else ""
            lines.append(f'  n{n["id"]}{prefix} {label}{status}{suffix}')
            ids.add(n["id"])
        style = {"spawns": "-->", "yields": "-->", "derived_from": "-.->",
                 "proves": "==>", "anchor": "-.-"}
        for e in db.edges(tid):
            if e["src"] in ids and e["dst"] in ids:
                lines.append(f'  n{e["src"]} {style.get(e["edge_type"], "-->")} n{e["dst"]}')
        for row in db.query("SELECT an.node_id, an.asset_id FROM anchors an"
                            " JOIN nodes nd ON nd.id=an.node_id WHERE nd.task_id=?", (tid,)):
            if row["node_id"] in ids:
                lines.append(f'  n{row["node_id"]} -.- asset{row["asset_id"]}')
        for a in db.assets():
            val = a["value"].replace('"', "'")[:60]
            lines.append(f'  asset{a["id"]}("[{a["type"]}] {val}")')
        return "\n".join(lines)

    # ------------------------------------------------------------------- json
    def json(self) -> str:
        db, tid = self.db, self.task_id
        t = dict(self.task)
        data = {
            "task": {k: (json.loads(v) if k.endswith("_json") else v) for k, v in t.items()},
            "assets": [dict(a) for a in db.assets()],
            "nodes": [dict(n) for n in db.nodes(tid)],
            "edges": [dict(e) for e in db.edges(tid)],
            "anchors": [dict(r) for r in db.query(
                "SELECT an.* FROM anchors an JOIN nodes nd ON nd.id=an.node_id"
                " WHERE nd.task_id=?", (tid,))],
            "evidence": [dict(e) for e in db.evidence_for(tid)],
            "activity": [dict(a) for a in db.activity(tid, limit=5000)],
            "usage": [dict(u) for u in db.usage(tid)],
        }
        return json.dumps(data, ensure_ascii=False, indent=2)
