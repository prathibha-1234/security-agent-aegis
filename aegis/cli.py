"""Minimal CLI for AEGIS."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .config import Config


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="aegis", description="AEGIS - Autonomous Security Testing Agent")
    sub = p.add_subparsers(dest="cmd")

    dash = sub.add_parser("dashboard", help="Run the live dashboard")
    dash.add_argument("--host", default="127.0.0.1")
    dash.add_argument("--port", type=int, default=8787)
    dash.add_argument("--config", default=None, help="Path to config YAML")
    dash.add_argument("--allow-launch", action="store_true", help="Allow launching scans from dashboard")
    dash.add_argument("--allow-public-launch", action="store_true", help="DANGEROUS: allow launch on non-loopback host")
    dash.add_argument("--auth-token", default=None, help="Bearer/session token required for dashboard access")
    dash.add_argument("--auth-user", default=None, help="Admin username for dashboard login (backward compat)")
    dash.add_argument("--auth-password", default=None, help="Admin password for dashboard login (backward compat)")
    dash.add_argument("--admin-user", default=None, help="Admin username (can run/manage scans)")
    dash.add_argument("--admin-password", default=None, help="Admin password")
    dash.add_argument("--viewer-user", default=None, help="Viewer username (read-only access)")
    dash.add_argument("--viewer-password", default=None, help="Viewer password")
    dash.add_argument("--db", dest="db_path", default=None, help="Path to aegis.db")
    dash.add_argument("--demo-db", dest="demo_db", default=None, help="Path to sanitized demo aegis.db (implies read-only)")
    dash.add_argument("--read-only", action="store_true", help="Disable scan launch and mutating actions")

    # Keep a minimal placeholder for other commands to avoid import errors in --help contexts
    runp = sub.add_parser("run", help="Run a scan (not restored in this minimal CLI)")
    runp.add_argument("target", nargs="?")
    runp.add_argument("--config", default=None)
    return p


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.cmd == "dashboard":
        cfg = Config.load(args.config) if getattr(args, "config", None) else Config()
        # If config path passed but Config.load signature differs, fallback
        try:
            if getattr(args, "config", None):
                cfg = Config.load(args.config)
        except Exception:
            try:
                cfg = Config()
            except Exception:
                cfg = Config()
        db_path = args.demo_db or args.db_path
        read_only = bool(args.read_only or args.demo_db)
        from .dashboard import serve
        return serve(
            cfg,
            host=args.host,
            port=args.port,
            allow_launch=bool(args.allow_launch),
            auth_token=args.auth_token,
            auth_user=args.auth_user,
            auth_password=args.auth_password,
            admin_user=args.admin_user,
            admin_password=args.admin_password,
            viewer_user=args.viewer_user,
            viewer_password=args.viewer_password,
            db_path=Path(db_path) if db_path else None,
            read_only=read_only,
            allow_public_launch=bool(args.allow_public_launch),
        )

    if args.cmd == "run":
        print("The full 'run' CLI is not restored in this environment. Use the existing project CLI from git history or run scans via the original setup.")
        return 2

    parser.print_help()
    return 0
