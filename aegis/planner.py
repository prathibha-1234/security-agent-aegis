"""Planner: builds the situation (dual-graph state) from SQLite, asks the LLM —
or the offline heuristic planner — for the next round of intents, and persists them.

ARTEX equivalent: planner reads graph_overview + coverage, dispatches 0..N intents.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from .config import Config
from .db import DB
from .guard import Budget
from .llm import LLM

PROMPTS = Path(__file__).parent / "prompts"


def load_prompt(name: str) -> str:
    return (PROMPTS / f"{name}.md").read_text(encoding="utf-8")


def build_situation(db: DB, task_id: int, budget: Budget, cfg: Config) -> str:
    """Human/model readable snapshot of both graphs + budgets (graph_overview prefetch)."""
    task = db.task(task_id)
    lines: list[str] = []
    lines.append("## Goal")
    lines.append(task["goal"])
    lines.append("")
    lines.append("## Targets")
    lines.append(", ".join(json.loads(task["targets_json"])))
    lines.append("")
    lines.append("## Scope")
    scope = json.loads(task["scope_json"])
    lines.append(", ".join(scope) if scope else
                 f"(unrestricted — allow_private={cfg.scope.allow_private})")
    lines.append("")

    lines.append("## Budget")
    b = cfg.budgets
    lines.append(f"tokens {budget.task_tokens_used}/{b.task_tokens}, "
                 f"llm turns {budget.task_turns_used}/{b.task_turns}, "
                 f"wrap-up needed: {budget.wrapup_needed()}")
    lines.append("")

    lines.append("## Asset graph (what exists)")
    assets = db.assets()
    if not assets:
        lines.append("(empty)")
    anchors = {}
    for row in db.query("SELECT a.asset_id, COUNT(*) n FROM anchors a"
                        " JOIN nodes nd ON nd.id=a.node_id WHERE nd.task_id=?"
                        " GROUP BY a.asset_id", (task_id,)):
        anchors[row["asset_id"]] = row["n"]
    for a in assets:
        tested = anchors.get(a["id"], 0)
        lines.append(f"- [{a['id']}] {a['type']}: {a['value']} "
                     f"({'tested' if tested else 'untested'}, {tested} linked nodes)")
    lines.append("")

    lines.append("## Exploration graph (what was tried)")
    for n in db.nodes(task_id, "intent"):
        extra = f" [{n['severity']}]" if n["severity"] else ""
        lines.append(f"- intent {n['id']}{extra} ({n['status']}): {n['title']}")
    lines.append("")
    lines.append("### Facts")
    facts = db.nodes(task_id, "fact")
    if not facts:
        lines.append("(none yet)")
    for n in facts[-40:]:
        body = (n["body"] or "").replace("\n", " ")[:300]
        lines.append(f"- fact {n['id']}: {n['title']} — {body}")
    lines.append("")
    lines.append("### Findings")
    findings = db.nodes(task_id, "finding")
    if not findings:
        lines.append("(none yet)")
    for n in findings:
        lines.append(f"- finding {n['id']} [{n['severity']}] ({n['status']}): {n['title']}")
    lines.append("")
    lines.append("### Hints (unverified leads)")
    hints = db.nodes(task_id, "hint")
    if not hints:
        lines.append("(none)")
    for n in hints[-20:]:
        lines.append(f"- hint {n['id']}: {n['title']}")

    rows = db.activity(task_id, limit=25)
    lines.append("")
    lines.append("## Recent activity (last 25 events)")
    for r in rows[-25:]:
        lines.append(f"- {r['ts']} [{r['role']}] {r['message'][:200]}")
    return "\n".join(lines)


def extract_json(text: str) -> dict:
    """Tolerant JSON extraction: strip fences, find first {...} block."""
    if not text:
        raise ValueError("empty planner response")
    t = text.strip()
    t = re.sub(r"^```(?:json)?\s*|\s*```$", "", t.strip(), flags=re.M)
    try:
        data = json.loads(t)
        if isinstance(data, dict):
            return data
    except ValueError:
        pass
    start = t.find("{")
    if start >= 0:
        depth = 0
        for i in range(start, len(t)):
            if t[i] == "{":
                depth += 1
            elif t[i] == "}":
                depth -= 1
                if depth == 0:
                    try:
                        data = json.loads(t[start:i + 1])
                        if isinstance(data, dict):
                            return data
                    except ValueError:
                        break
    raise ValueError(f"could not parse JSON from planner response: {text[:400]!r}")


class Planner:
    def __init__(self, cfg: Config, db: DB, budget: Budget, llm: LLM | None, mock: bool = False):
        self.cfg, self.db, self.budget, self.llm = cfg, db, budget, llm
        self.mock = mock
        self.system = load_prompt("planner")

    def round(self, task_id: int, goal_node_id: int) -> dict:
        """Run one planner round; persists new intents. Returns the parsed plan."""
        task = self.db.task(task_id)
        situation = build_situation(self.db, task_id, self.budget, self.cfg)

        if self.mock:
            from .mock import mock_plan
            plan = mock_plan(self.db, task_id, situation)
        else:
            prompt = self.system.replace("{{GOAL}}", task["goal"]).replace(
                "{{SCOPE}}", ", ".join(json.loads(task["scope_json"])) or "(unrestricted)")
            resp = self.llm.chat(
                [{"role": "system", "content": prompt},
                 {"role": "user", "content": "Current situation:\n\n" + situation}],
                role="planner")
            plan = extract_json(resp.content or "")

        plan = self._validate(plan)
        if not self.mock:
            plan = self._ensure_baseline(task_id, plan)
        self._persist(task_id, goal_node_id, plan)
        self.db.update_task(task_id, planner_rounds=(task["planner_rounds"] + 1),
                            last_planner_seq=task["graph_seq"])
        self.db.log(task_id, "planner",
                    f"round {task['planner_rounds'] + 1}: status={plan['goal_status']}, "
                    f"{len(plan['intents'])} intent(s), {len(plan['todolist'])} todolist step(s)",
                    plan)
        return plan

    @staticmethod
    def _validate(plan: dict) -> dict:
        status = str(plan.get("goal_status", "exploring")).lower()
        if status not in ("exploring", "proven", "stuck"):
            status = "exploring"
        intents = []
        for raw in (plan.get("intents") or []):
            if not isinstance(raw, dict):
                continue
            title = str(raw.get("title") or "").strip()
            if not title:
                continue
            intents.append({
                "title": title[:200],
                "target": str(raw.get("target") or "").strip()[:500],
                "kind": str(raw.get("kind") or "web")[:20],
                "description": str(raw.get("description") or "")[:4000],
                "based_on_fact": raw.get("based_on_fact"),
            })
        todo = [str(x)[:500] for x in (plan.get("todolist") or []) if isinstance(x, str)][:50]
        return {"rationale": str(plan.get("rationale") or "")[:2000],
                "goal_status": status, "todolist": todo, "intents": intents}

    def _ensure_baseline(self, task_id: int, plan: dict) -> dict:
        """Guarantee at least one useful intent before a task can converge.

        Small local models sometimes return a valid-looking plan with
        `goal_status: exploring` and an empty intent list (often just echoing
        discovered URLs into the todolist). If no finding or intent exists yet,
        dispatch one deterministic root audit so the worker can gather evidence.
        """
        if (plan["goal_status"] != "exploring"
                or self.db.nodes(task_id, "intent")
                or self.db.nodes(task_id, "finding")):
            return plan
        targets = json.loads(self.db.task(task_id)["targets_json"] or "[]")
        web = next((t for t in targets if "://" in str(t)), "")
        if not web:
            return plan
        parts = urlsplit(web)
        if not parts.scheme or not parts.netloc:
            return plan
        root = f"{parts.scheme}://{parts.netloc}/"
        baseline = {
            "title": "Baseline header and exposure audit",
            "target": root,
            "kind": "surface",
            "description": (
                "Call check_security_headers on the base URL, then call enum_paths "
                "once on the same base URL. Report every failed header check and "
                "every sensitive path hit as a finding with its evidence_id."
            ),
            "based_on_fact": None,
        }
        # Run the deterministic root audit first, then keep at most two of the
        # model's suggestions so a small local model cannot burn the whole budget
        # re-checking incidental pages from previous tasks.
        plan["intents"] = [baseline] + plan["intents"][:2]
        plan["todolist"] = ["root header audit", "root sensitive-path discovery"] + \
            plan["todolist"][:48]
        plan["rationale"] += (" Planner guard: exploring with no findings; running a "
                              "deterministic root baseline audit first.")
        return plan

    def _persist(self, task_id: int, goal_node_id: int, plan: dict) -> None:
        # retain todolist per task across wake-ups
        self.db.set_task_config(task_id, {"todolist": plan["todolist"],
                                          "goal_status": plan["goal_status"]})
        for intent in plan["intents"]:
            node_id = self.db.add_node(task_id, "intent", intent["title"], intent["description"],
                                       status="queued", data=intent)
            self.db.add_edge(goal_node_id, node_id, "spawns", task_id)
            base = intent.get("based_on_fact")
            if isinstance(base, int) and self.db.node(base):
                self.db.add_edge(base, node_id, "derived_from", task_id)
            # anchor to an asset whose value appears in target/title/description
            anchor_asset = self._match_asset(task_id, intent)
            if anchor_asset:
                self.db.anchor(node_id, anchor_asset)

    def _match_asset(self, task_id: int, intent: dict) -> int | None:
        haystack = f"{intent['target']} {intent['title']} {intent['description']}".lower()
        best: tuple[int, int] | None = None  # (len(value), id) -> longest match wins
        for a in self.db.assets():
            v = a["value"].lower()
            if v and v in haystack and (best is None or len(v) > best[0]):
                best = (len(v), a["id"])
        return best[1] if best else None
