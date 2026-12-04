"""Tool registry: declarative tools with JSON-schema params, scope enforcement,
approval gate, per-host pacing (noise profile) and evidence capture.

Each tool is a function `(ctx: ToolContext, **params) -> dict`.
"""
from __future__ import annotations

import os
import random
import time
from dataclasses import dataclass, field
from typing import Callable

import httpx

from ..config import Config
from ..db import DB
from ..guard import ApprovalGate
from ..scope import Scope, host_of


@dataclass
class Tool:
    name: str
    description: str
    params: dict          # JSON schema "properties"
    required: list[str]
    fn: Callable
    mutating: bool = False


UA = os.environ.get("AEGIS_USER_AGENT", "AEGIS/0.1 (authorized security assessment)")


@dataclass
class ToolContext:
    cfg: Config
    db: DB
    task_id: int
    scope: Scope
    gate: ApprovalGate
    _host_last: dict = field(default_factory=dict)
    _clients: dict = field(default_factory=dict)

    def http(self, verify: bool = True, follow: bool = True) -> httpx.Client:
        """One reused client per (verify, redirects) combination — far faster."""
        key = (bool(verify), bool(follow))
        if key not in self._clients:
            self._clients[key] = httpx.Client(
                timeout=self.cfg.tools.request_timeout,
                follow_redirects=bool(follow),
                verify=bool(verify),
                headers={"User-Agent": UA},
            )
        return self._clients[key]

    def close(self) -> None:
        for c in self._clients.values():
            c.close()
        self._clients.clear()

    def throttle(self, target: str) -> None:
        """Per-host pacing from the noise profile (best effort, not a boundary)."""
        rate = self.cfg.noise.rate
        if rate <= 0:
            return
        host = host_of(target) or target
        interval = (1.0 / rate)
        if self.cfg.noise.jitter:
            interval += random.uniform(0, interval * 0.5)
        now = time.monotonic()
        last = self._host_last.get(host, 0.0)
        wait = last + interval - now
        if wait > 0:
            time.sleep(wait)
        self._host_last[host] = time.monotonic()

    def check_scope(self, target: str) -> tuple[bool, str]:
        return self.scope.allows(target)

    def add_asset(self, type_: str, value: str, parent_id: int | None = None) -> int:
        return self.db.add_asset(type_, value, parent_id)

    def record_evidence(self, kind: str, title: str, request: str, response: str) -> int:
        maxb = self.cfg.tools.max_body_bytes
        if len(response) > maxb:
            response = response[:maxb] + f"\n...[truncated at {maxb} bytes]"
        return self.db.add_evidence(self.task_id, kind, title, request, response)

    def log(self, message: str, role: str = "tool", data: dict | None = None) -> None:
        self.db.log(self.task_id, role, message, data)


REGISTRY: dict[str, Tool] = {}


def tool(name: str, description: str, params: dict, required: list[str] | None = None,
         mutating: bool = False):
    def wrap(fn: Callable):
        REGISTRY[name] = Tool(name=name, description=description, params=params,
                              required=required or [], fn=fn, mutating=mutating)
        return fn
    return wrap


def openai_schemas() -> list[dict]:
    """Tools exposed to the model in OpenAI function-calling format."""
    out = []
    for t in REGISTRY.values():
        out.append({
            "type": "function",
            "function": {
                "name": t.name,
                "description": t.description,
                "parameters": {
                    "type": "object",
                    "properties": t.params,
                    "required": t.required,
                    "additionalProperties": False,
                },
            },
        })
    return out


def describe_tools() -> list[dict]:
    return [{"name": t.name, "description": t.description, "required": t.required,
             "params": list(t.params)} for t in REGISTRY.values()]


def dispatch(name: str, args: dict, ctx: ToolContext) -> dict:
    """Validate, gate, run one tool. Always returns a dict (never raises)."""
    t = REGISTRY.get(name)
    if not t:
        return {"error": f"unknown tool {name!r}", "available": sorted(REGISTRY)}
    missing = [k for k in t.required if k not in args or args[k] in (None, "")]
    if missing:
        return {"error": f"missing required parameters: {', '.join(missing)}"}

    args_repr = " ".join(str(v) for v in (args.get("binary", ""), *args.values()))[:500]
    allowed, reason = ctx.gate.decide(name, args_repr)
    if not allowed:
        ctx.log(f"tool {name} denied: {reason}", role="gate")
        return {"error": f"tool call refused by approval gate: {reason}", "denied": True}

    started = time.monotonic()
    try:
        result = t.fn(ctx, **args)
    except TypeError as exc:
        return {"error": f"invalid parameters for {name}: {exc}"}
    except Exception as exc:  # noqa: BLE001 — tool failures go back to the model as data
        return {"error": f"{type(exc).__name__}: {exc}"}
    if not isinstance(result, dict):
        result = {"result": result}
    result.setdefault("ok", "error" not in result)
    result["_elapsed_ms"] = int((time.monotonic() - started) * 1000)
    ctx.log(f"tool {name} {args_repr[:120]} -> {'error' if 'error' in result else 'ok'}"
            f" ({result['_elapsed_ms']} ms)", role="tool")
    return result
