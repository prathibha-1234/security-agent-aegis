"""AEGIS configuration loader.

Precedence: CLI overrides > environment / .env > YAML file > built-in defaults.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_dotenv(path: Path) -> None:
    """Minimal .env parser: KEY=VALUE lines, # comments, optional quotes.

    Real environment variables always win, but if a key is repeated inside the
    same file the *last* value wins (so a stale placeholder above the real key
    cannot silently shadow it).
    """
    if not path.exists():
        return
    present_before = set(os.environ)
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip().strip('"').strip("'")
        if not key:
            continue
        if key in present_before:
            continue  # an explicit environment variable always wins
        os.environ[key] = value  # later duplicates in the file override earlier ones


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "")
    try:
        return int(raw) if raw else default
    except ValueError:
        return default


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw not in ("0", "false", "no", "off")


@dataclass
class Budgets:
    task_tokens: int = 300_000
    task_turns: int = 60
    intent_tokens: int = 50_000
    intent_turns: int = 10


@dataclass
class EngineCfg:
    workers: int = 1
    max_planner_rounds: int = 20
    max_intents: int = 40
    max_tool_calls_per_intent: int = 25


@dataclass
class NoiseCfg:
    profile: str = "quiet"   # quiet | balanced | aggressive | off
    jitter: bool = True

    @property
    def rate(self) -> float:
        """Requests per second per host."""
        return {"off": 0.0, "quiet": 2.0, "balanced": 5.0, "aggressive": 20.0}.get(self.profile, 2.0)

    @property
    def inflight(self) -> int:
        return {"off": 64, "quiet": 1, "balanced": 2, "aggressive": 4}.get(self.profile, 1)


@dataclass
class ScopeCfg:
    allow_private: bool = False
    deny: list[str] = field(default_factory=list)


@dataclass
class ToolsCfg:
    external: bool = True
    request_timeout: float = 10.0
    port_scan_limit: int = 2000
    enum_path_limit: int = 150
    max_body_bytes: int = 524_288


@dataclass
class ApprovalsCfg:
    mode: str = "rules"          # auto | rules | interactive
    deny: list[str] = field(default_factory=lambda: ["--rm", "mkfs", "shutdown", "format "])


@dataclass
class LLMCfg:
    base_url: str = "https://api.openai.com/v1"
    api_key: str = ""
    model: str = "gpt-4o-mini"
    temperature: float = 0.2
    timeout: float = 180.0
    max_retries: int = 2


@dataclass
class Config:
    budgets: Budgets = field(default_factory=Budgets)
    engine: EngineCfg = field(default_factory=EngineCfg)
    noise: NoiseCfg = field(default_factory=NoiseCfg)
    scope: ScopeCfg = field(default_factory=ScopeCfg)
    tools: ToolsCfg = field(default_factory=ToolsCfg)
    approvals: ApprovalsCfg = field(default_factory=ApprovalsCfg)
    llm: LLMCfg = field(default_factory=LLMCfg)
    data_dir: Path = field(default_factory=lambda: Path(os.environ.get("AEGIS_DATA_DIR", ROOT / "data")))
    mock: bool = False           # deterministic offline planner/worker (no LLM calls)
    config_file: Path | None = None

    @classmethod
    def load(cls, config_file: str | Path | None = None,
             env_file: str | Path | None = None,
             **overrides) -> "Config":
        # 1) .env first so env-dependent defaults resolve
        load_dotenv(Path(env_file) if env_file else ROOT / ".env")

        cfg = cls()

        # 2) YAML file
        path = Path(config_file) if config_file else None
        if path is None and (ROOT / "config.yaml").exists():
            path = ROOT / "config.yaml"
        if path and path.exists():
            import yaml
            raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
            cfg._merge_yaml(raw)
            cfg.config_file = path

        # 3) environment
        cfg.llm.base_url = (os.environ.get("AEGIS_BASE_URL") or os.environ.get("OPENAI_BASE_URL")
                            or cfg.llm.base_url).rstrip("/")
        cfg.llm.api_key = os.environ.get("AEGIS_API_KEY") or os.environ.get("OPENAI_API_KEY") or cfg.llm.api_key
        cfg.llm.model = os.environ.get("AEGIS_MODEL") or cfg.llm.model
        cfg.llm.temperature = float(os.environ.get("AEGIS_LLM_TEMPERATURE", cfg.llm.temperature))
        cfg.budgets.task_tokens = _env_int("AEGIS_TASK_BUDGET_TOKENS", cfg.budgets.task_tokens)
        cfg.budgets.task_turns = _env_int("AEGIS_TASK_BUDGET_TURNS", cfg.budgets.task_turns)
        cfg.budgets.intent_tokens = _env_int("AEGIS_INTENT_BUDGET_TOKENS", cfg.budgets.intent_tokens)
        cfg.budgets.intent_turns = _env_int("AEGIS_INTENT_BUDGET_TURNS", cfg.budgets.intent_turns)
        cfg.noise.profile = os.environ.get("AEGIS_NOISE_PROFILE", cfg.noise.profile)
        cfg.scope.allow_private = _env_bool("AEGIS_ALLOW_PRIVATE", cfg.scope.allow_private)

        # 4) CLI overrides (only keys given win)
        for key, value in overrides.items():
            if value is None:
                continue
            if key == "scope_allow_private":
                cfg.scope.allow_private = bool(value)
            elif key == "noise_profile":
                cfg.noise.profile = str(value)
            elif key == "workers":
                cfg.engine.workers = int(value)
            elif hasattr(cfg, key):
                setattr(cfg, key, value)
        return cfg

    def _merge_yaml(self, raw: dict) -> None:
        def apply(obj, section: str, keys: tuple[str, ...]):
            data = raw.get(section) or {}
            for k in keys:
                if k in data and data[k] is not None:
                    setattr(obj, k, data[k])

        apply(self.budgets, "budgets",
              ("task_tokens", "task_turns", "intent_tokens", "intent_turns"))
        apply(self.engine, "engine",
              ("workers", "max_planner_rounds", "max_intents", "max_tool_calls_per_intent"))
        apply(self.noise, "noise", ("profile", "jitter"))
        apply(self.scope, "scope", ("allow_private", "deny"))
        apply(self.tools, "tools",
              ("external", "request_timeout", "port_scan_limit", "enum_path_limit", "max_body_bytes"))
        if "approvals" in raw:
            if "mode" in raw["approvals"]:
                self.approvals.mode = str(raw["approvals"]["mode"])
            if isinstance(raw["approvals"].get("deny"), list):
                self.approvals.deny = list(raw["approvals"]["deny"])
        if "llm" in raw:
            for k in ("base_url", "api_key", "model", "temperature", "timeout", "max_retries"):
                if k in raw["llm"] and raw["llm"][k]:
                    setattr(self.llm, k, raw["llm"][k])
