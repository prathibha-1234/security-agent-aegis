"""AEGIS command line interface."""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from .config import ROOT, Config
from .db import DB
from .engine import Engine
from .report import Reporter
from .scope import host_of
from .tools import describe_tools

console = Console()


def db_path(cfg: Config) -> Path:
    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    return cfg.data_dir / "aegis.db"


def derive_scope(targets: list[str]) -> list[str]:
    patterns = []
    for t in targets:
        host = host_of(t)
        if not host:
            continue
        if "://" in t and t.count("/") > 2:
            patterns.append(t.rstrip("/"))  # URL prefix
        elif host not in patterns:
            patterns.append(host)
    return patterns


def cmd_init(args: argparse.Namespace) -> int:
    created = []
    env = ROOT / ".env"
    if not env.exists():
        shutil.copy(ROOT / ".env.example", env)
        created.append(str(env))
    yml = ROOT / "config.yaml"
    if not yml.exists():
        shutil.copy(ROOT / "config.example.yaml", yml)
        created.append(str(yml))
    (ROOT / "data").mkdir(exist_ok=True)
    if created:
        for f in created:
            console.print(f"[green]created[/green] {f}")
        console.print("[yellow]Fill in your endpoint details in .env before a real run.[/yellow]")
    else:
        console.print("[green]already initialised[/green] (.env and config.yaml exist)")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    cfg = Config.load(
        config_file=args.config, env_file=args.env,
        mock=args.mock,
        scope_allow_private=args.allow_private or None,
        noise_profile=args.noise,
        workers=args.workers,
    )
    if args.model:
        cfg.llm.model = args.model
    if args.intent_tokens:
        cfg.budgets.intent_tokens = args.intent_tokens
    if args.task_tokens:
        cfg.budgets.task_tokens = args.task_tokens
    if args.interactive:
        cfg.approvals.mode = "interactive"
    if args.no_external:
        cfg.tools.external = False
    if not cfg.llm.api_key and not cfg.mock:
        console.print("[red]No API key found.[/red] Add OPENAI_API_KEY / AEGIS_API_KEY to .env "
                      "or run with --mock for an offline demo.")
        return 2

    targets = list(dict.fromkeys(args.target))
    scope = list(dict.fromkeys(args.scope)) if args.scope else derive_scope(targets)
    goal = args.goal or ("Enumerate the in-scope surface, then find and evidence exploitable "
                         "vulnerabilities with captured request/response proof.")
    db = DB(db_path(cfg))
    try:
        cli_args = {k: v for k, v in vars(args).items() if not callable(v)}
        task_id = db.create_task(name=targets[0], goal=goal, targets=targets, scope=scope,
                                 config={"cli_args": cli_args})
        db.log(task_id, "system", f"task created: targets={targets}, scope={scope}, "
                                  f"mock={cfg.mock}, model={cfg.llm.model if not cfg.mock else '-'}")
        console.print(Panel(
            f"[bold]AEGIS task #{task_id}[/bold]\n"
            f"targets: {', '.join(targets)}\n"
            f"scope: {', '.join(scope)}\n"
            f"mode: {'OFFLINE MOCK' if cfg.mock else cfg.llm.model} @ {cfg.llm.base_url if not cfg.mock else '-'}",
            title="Starting security test", border_style="magenta"))

        engine = Engine(cfg, db, task_id, mock=cfg.mock)
        try:
            status = engine.run()
        except KeyboardInterrupt:
            db.update_task(task_id, status="interrupted")
            console.print("[yellow]Interrupted by user.[/yellow]")
            return 130
        except Exception as exc:  # noqa: BLE001
            db.update_task(task_id, status="failed")
            db.log(task_id, "engine", f"fatal error: {type(exc).__name__}: {exc}")
            console.print(f"[red]Run failed:[/red] {type(exc).__name__}: {exc}")
            return 1

        _print_summary(db, task_id, status)
        reporter = Reporter(db, task_id)
        if args.report:
            Path(args.report).write_text(reporter.markdown(), encoding="utf-8")
            console.print(f"[green]report saved:[/green] {args.report}")
        if args.json:
            Path(args.json).write_text(reporter.json(), encoding="utf-8")
            console.print(f"[green]JSON saved:[/green] {args.json}")
        return 0 if status in ("done", "stuck") else 1
    finally:
        db.close()


def _print_summary(db: DB, task_id: int, status: str) -> None:
    t = db.task(task_id)
    findings = db.nodes(task_id, "finding")
    p, c = db.task_spend(task_id)
    console.print(Panel(
        f"status: [bold]{status}[/bold]\n"
        f"assets: {len(db.assets())} | intents: {len(db.nodes(task_id, 'intent'))} | "
        f"facts: {len(db.nodes(task_id, 'fact'))} | findings: {len(findings)}\n"
        f"tokens: {p + c} | llm calls: {len(db.usage(task_id))}",
        title=f"Task #{task_id} complete", border_style="green" if status == "done" else "yellow"))
    if findings:
        table = Table(title="Findings")
        table.add_column("ID"); table.add_column("Severity"); table.add_column("Finding")
        table.add_column("POE")
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        for f in sorted(findings, key=lambda x: order.get(x["severity"], 9)):
            d = json.loads(f["data_json"] or "{}")
            table.add_row(str(f["id"]), str(f["severity"]), f["title"], str(d.get("poe") or "-"))
        console.print(table)


def cmd_tasks(args: argparse.Namespace) -> int:
    cfg = Config.load(config_file=args.config, env_file=args.env)
    db = DB(db_path(cfg))
    try:
        rows = db.tasks()
        if not rows:
            console.print("[yellow]No tasks yet. Run `aegis run ...` first.[/yellow]")
            return 0
        table = Table(title="AEGIS tasks")
        for col in ("ID", "Name", "Status", "Rounds", "Created"):
            table.add_column(col)
        for r in rows:
            table.add_row(str(r["id"]), r["name"], r["status"], str(r["planner_rounds"]), r["created_at"])
        console.print(table)
        return 0
    finally:
        db.close()


def cmd_status(args: argparse.Namespace) -> int:
    cfg = Config.load(config_file=args.config, env_file=args.env)
    db = DB(db_path(cfg))
    try:
        t = db.task(args.task_id)
        if not t:
            console.print(f"[red]task {args.task_id} not found[/red]")
            return 1
        p, c = db.task_spend(args.task_id)
        console.print(Panel(
            f"goal: {t['goal']}\nstatus: {t['status']}\n"
            f"targets: {', '.join(json.loads(t['targets_json']))}\n"
            f"scope: {', '.join(json.loads(t['scope_json']))}\n"
            f"rounds: {t['planner_rounds']} | graph_seq: {t['graph_seq']}\n"
            f"tokens: {p}/{c} (prompt/completion)",
            title=f"Task #{t['id']}", border_style="cyan"))
        for typ in ("goal", "intent", "fact", "finding", "hint"):
            rows = db.nodes(args.task_id, typ)
            if rows:
                table = Table(title=f"{typ.title()} nodes")
                table.add_column("ID"); table.add_column("Title"); table.add_column("Status")
                table.add_column("Severity")
                for r in rows:
                    table.add_row(str(r["id"]), r["title"][:110], r["status"], r["severity"] or "-")
                console.print(table)
        return 0
    finally:
        db.close()


def cmd_report(args: argparse.Namespace) -> int:
    cfg = Config.load(config_file=args.config, env_file=args.env)
    db = DB(db_path(cfg))
    try:
        r = Reporter(db, args.task_id)
        out = r.json() if args.json else r.markdown()
        if args.output:
            Path(args.output).write_text(out, encoding="utf-8")
            console.print(f"[green]saved[/green] {args.output}")
        else:
            sys.stdout.write(out + "\n")
        return 0
    finally:
        db.close()


def cmd_graph(args: argparse.Namespace) -> int:
    cfg = Config.load(config_file=args.config, env_file=args.env)
    db = DB(db_path(cfg))
    try:
        print(Reporter(db, args.task_id).mermaid())
        return 0
    finally:
        db.close()


def cmd_tools(args: argparse.Namespace) -> int:
    table = Table(title="AEGIS built-in tools")
    table.add_column("Name"); table.add_column("Parameters"); table.add_column("Description")
    for t in describe_tools():
        table.add_row(t["name"], ", ".join(t["params"]), t["description"][:180])
    console.print(table)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="aegis", description="AEGIS — autonomous security testing agent")
    p.add_argument("--config", help="path to config.yaml")
    p.add_argument("--env", help="path to .env file")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="create .env and config.yaml from examples").set_defaults(fn=cmd_init)

    r = sub.add_parser("run", help="run a security test against in-scope targets")
    r.add_argument("--target", action="append", required=True,
                   help="target URL or host (repeatable)")
    r.add_argument("--goal", help="what the planner should prove")
    r.add_argument("--scope", action="append", help="in-scope pattern (repeatable); default derives from targets")
    r.add_argument("--allow-private", action="store_true",
                   help="permit localhost/RFC1918 targets (required for a local test lab)")
    r.add_argument("--mock", action="store_true", help="offline mode: real tools, heuristic planner")
    r.add_argument("--noise", choices=["off", "quiet", "balanced", "aggressive"],
                   help="request pacing profile (default quiet)")
    r.add_argument("--workers", type=int, help="worker count (default 1)")
    r.add_argument("--model", help="override LLM model name")
    r.add_argument("--task-tokens", dest="task_tokens", type=int)
    r.add_argument("--intent-tokens", dest="intent_tokens", type=int)
    r.add_argument("--interactive", action="store_true", help="ask for approval before tool calls")
    r.add_argument("--no-external", action="store_true", help="disable external scanners")
    r.add_argument("--report", help="write markdown report to this path")
    r.add_argument("--json", help="write full JSON export to this path")
    r.set_defaults(fn=cmd_run)

    t = sub.add_parser("tasks", help="list tasks")
    t.set_defaults(fn=cmd_tasks)

    s = sub.add_parser("status", help="show a task's graph state")
    s.add_argument("task_id", type=int)
    s.set_defaults(fn=cmd_status)

    rep = sub.add_parser("report", help="print/save a task report")
    rep.add_argument("task_id", type=int)
    rep.add_argument("-o", "--output")
    rep.add_argument("--json", action="store_true", help="output JSON instead of markdown")
    rep.set_defaults(fn=cmd_report)

    g = sub.add_parser("graph", help="print mermaid graph for a task")
    g.add_argument("task_id", type=int)
    g.set_defaults(fn=cmd_graph)

    sub.add_parser("tools", help="list built-in tools").set_defaults(fn=cmd_tools)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.fn(args))


if __name__ == "__main__":
    raise SystemExit(main())
