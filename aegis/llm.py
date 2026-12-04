"""OpenAI-compatible chat client with budget accounting and retries.

Works against any endpoint serving POST {base}/chat/completions
(OpenAI, Azure-compatible gateways, vLLM, LiteLLM, Ollama's OpenAI mode, ...).
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field

from .config import Config
from .db import DB
from .guard import Budget, BudgetExceeded


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: str


@dataclass
class LLMResult:
    content: str | None
    tool_calls: list[ToolCall] = field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    finish_reason: str = ""


class LLMError(Exception):
    pass


class LLM:
    def __init__(self, cfg: Config, db: DB, budget: Budget):
        from openai import OpenAI
        self.cfg = cfg
        self.model = cfg.llm.model
        self.budget = budget
        self.db = db
        if not cfg.llm.api_key:
            raise LLMError("no API key configured — set OPENAI_API_KEY / AEGIS_API_KEY in .env "
                           "(or run with --mock for offline mode)")
        self.client = OpenAI(
            base_url=cfg.llm.base_url or None,
            api_key=cfg.llm.api_key,
            timeout=cfg.llm.timeout,
            max_retries=0,  # we handle retries ourselves
        )

    def chat(self, messages: list[dict], role: str, tools: list[dict] | None = None) -> LLMResult:
        """One LLM turn. Charges the budget; raises BudgetExceeded when capped."""
        self.budget.check_before_call(role)
        kwargs: dict = {
            "model": self.model,
            "messages": messages,
            "temperature": self.cfg.llm.temperature,
        }
        if tools:
            kwargs["tools"] = tools
            kwargs["tool_choice"] = "auto"

        last_err: Exception | None = None
        for attempt in range(self.cfg.llm.max_retries + 1):
            try:
                resp = self.client.chat.completions.create(**kwargs)
                break
            except Exception as exc:  # noqa: BLE001 — surface as LLMError after retries
                last_err = exc
                if attempt < self.cfg.llm.max_retries:
                    time.sleep(2 ** attempt)
                    continue
                raise LLMError(f"LLM call failed after {attempt + 1} attempts: {exc}") from exc
        choice = resp.choices[0]
        msg = choice.message
        usage = getattr(resp, "usage", None)
        p = getattr(usage, "prompt_tokens", 0) or 0
        c = getattr(usage, "completion_tokens", 0) or 0
        self.budget.charge(role, self.model, p, c)

        calls: list[ToolCall] = []
        for tc in (getattr(msg, "tool_calls", None) or []):
            calls.append(ToolCall(id=tc.id or "", name=tc.function.name or "",
                                  arguments=tc.function.arguments or "{}"))
        return LLMResult(content=msg.content, tool_calls=calls,
                         prompt_tokens=p, completion_tokens=c,
                         finish_reason=getattr(choice, "finish_reason", "") or "")

    @staticmethod
    def parse_tool_args(raw: str) -> dict:
        try:
            data = json.loads(raw) if raw else {}
            return data if isinstance(data, dict) else {"_raw": raw}
        except ValueError:
            return {"_malformed": raw}
