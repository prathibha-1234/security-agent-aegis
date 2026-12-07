"""Engine: the event-driven closed loop.

graph change -> wake planner -> dispatch 0..N intents -> workers claim + execute
tools -> write-back into dual graphs -> graph change -> ... until the goal is
proven, the frontier is empty, or a budget/hard limit stops the run.

ARTEX equivalent: debounced graph-change wake-up, frontier intent queue,
worker claimNext, write-back triggers the next round.
"""
from __future__ import annotations

import json

from .config import Config
from .db import DB, utcnow
from .guard import ApprovalGate, Budget
from .llm import LLM
from .planner import Planner
from .scope import Scope
from .tools import ToolContext
from .worker import Worker


class Engine:
    def __init__(self, cfg: Config, db: DB, task_id: int, mock: bool = False,
                 stop_event=None):
        self.cfg, self.db, self.task_id, self.mock = cfg, db, task_id, mock
        self.stop_event = stop_event
        task = db.task(task_id)
        if not task:
            raise ValueError(f"task {task_id} does not exist")
        self.scope = Scope(cfg.scope, json.loads(task["scope_json"]))
        self.gate = ApprovalGate(cfg)
        self.budget = Budget(cfg, db, task_id)
        self.ctx = ToolContext(cfg, db, task_id, self.scope, self.gate)
        self.llm: LLM | None = None if mock else LLM(cfg, db, self.budget)
        self.planner = Planner(cfg, db, self.budget, self.llm, mock)
        self.worker = Worker(cfg, db, self.budget, self.llm, self.ctx, mock)

    # ------------------------------------------------------------------ run
    def run(self) -> str:
        db, tid = self.db, self.task_id
        db.update_task(tid, status="running")
        db.log(tid, "engine", f"run started (mode={'mock' if self.mock else 'llm'}, "
                              f"model={self.cfg.llm.model if not self.mock else '-'})")
        goal_id = self._ensure_goal_node()
        rounds = 0
        status = "timeout"

        while True:
            if self.stop_event is not None and self.stop_event.is_set():
                status = "cancelled"
                db.log(tid, "engine", "stopped: cancellation requested")
                break
            task = db.task(tid)
            if self.budget.exhausted():
                status = "budget_exhausted"
                db.log(tid, "engine", f"stopped: task budget exhausted "
                                      f"({self.budget.task_tokens_used} tokens, "
                                      f"{self.budget.task_turns_used} turns)")
                break
            if self.budget.wrapup_needed():
                status = "timeout"
                db.log(tid, "engine", "stopped: entered wrap-up reserve")
                break

            queued = [n for n in db.nodes(tid, "intent") if n["status"] == "queued"]
            graph_changed = task["graph_seq"] != task["last_planner_seq"]

            # planner wakes on a graph change or when the frontier is empty
            if graph_changed or not queued:
                if rounds >= self.cfg.engine.max_planner_rounds:
                    status = "timeout"
                    db.log(tid, "engine", "stopped: max planner rounds reached")
                    break
                plan = self.planner.round(tid, goal_id)
                rounds += 1
                queued = [n for n in db.nodes(tid, "intent") if n["status"] == "queued"]
                self._enforce_intent_cap(queued)
                queued = [n for n in db.nodes(tid, "intent") if n["status"] == "queued"]

                if not queued:
                    status = self._settle(plan["goal_status"])
                    break
                if plan["goal_status"] in ("proven", "stuck") and not queued:
                    status = self._settle(plan["goal_status"])
                    break

            if not queued:
                if rounds >= self.cfg.engine.max_planner_rounds:
                    status = "timeout"
                    break
                continue  # planner will be woken again on the next iteration

            # claim + execute queued intents (sequential MVP; concurrency-safe DB)
            ran_any = False
            for intent in queued:
                if self.stop_event is not None and self.stop_event.is_set():
                    break
                live = db.node(intent["id"])
                if not live or live["status"] != "queued":
                    continue
                if self.budget.exhausted() or self.budget.wrapup_needed():
                    break
                if not self.budget.can_start_worker():
                    status = "timeout"
                    db.log(tid, "engine", "stopped: remaining budget cannot cover another worker")
                    break
                try:
                    self.worker.run(tid, live)
                    ran_any = True
                except Exception as exc:  # noqa: BLE001 — one failed worker must not kill the task
                    db.update_node(live["id"], status="failed")
                    db.log(tid, "engine", f"worker #{live['id']} crashed: "
                                          f"{type(exc).__name__}: {exc}")
            if status == "timeout" and self.budget.exhausted():
                break
            if not ran_any and not [n for n in db.nodes(tid, "intent") if n["status"] == "queued"]:
                if rounds >= self.cfg.engine.max_planner_rounds:
                    break

        db.update_task(tid, status=status, updated_at=utcnow())
        db.log(tid, "engine", f"run finished: status={status}, rounds={rounds}, "
                              f"tokens={self.budget.task_tokens_used}")
        self.ctx.close()
        return status

    def _settle(self, planner_status: str) -> str:
        if planner_status == "proven":
            return "done"
        if planner_status == "stuck":
            return "stuck"
        return "done"  # frontier empty, no new direction => converged

    def _ensure_goal_node(self) -> int:
        goals = self.db.nodes(self.task_id, "goal")
        if goals:
            return goals[0]["id"]
        task = self.db.task(self.task_id)
        return self.db.add_node(self.task_id, "goal", task["goal"], task["goal"])

    def _enforce_intent_cap(self, queued: list) -> None:
        total = len(self.db.nodes(self.task_id, "intent"))
        excess = total - self.cfg.engine.max_intents
        if excess > 0:
            for n in queued[-excess:]:
                self.db.update_node(n["id"], status="skipped")
            self.db.log(self.task_id, "engine",
                        f"skipped {min(excess, len(queued))} intents: "
                        f"max_intents={self.cfg.engine.max_intents}")
