"""External scanner bridge: run allowlisted tools from PATH (nmap, nuclei, httpx, ffuf,
whatweb, ...) with scope validation on every host-like argument, approval gating,
timeout and captured output as evidence."""
from __future__ import annotations

import re
import shutil
import subprocess

from .registry import ToolContext, tool

ALLOWED_BINARIES = {
    "nmap", "nuclei", "httpx", "ffuf", "feroxbuster", "whatweb", "nikto",
    "sqlmap", "subfinder", "dnsrecon", "curl", "dirsearch", "wpscan", "testssl.sh",
}

DOMAIN_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?$")
FILE_SUFFIXES = (".txt", ".json", ".xml", ".html", ".log", ".gz", ".zip", ".yaml", ".yml",
                 ".js", ".css", ".png", ".jpg", ".csv", ".md", ".conf", ".cfg", ".db")


def _candidate_hosts(args: list[str]) -> list[str]:
    hosts: list[str] = []
    for a in args:
        a = str(a)
        if "://" in a:
            m = re.match(r"^https?://([^/:?#]+)", a)
            if m:
                hosts.append(m.group(1))
        elif "/" not in a and "\\" not in a and a.count(".") == 3 and a.replace(".", "").isdigit():
            hosts.append(a)  # dotted quad
        elif (DOMAIN_RE.match(a) and "." in a
              and not a.lower().endswith(FILE_SUFFIXES)
              and not any(ch in a for ch in "*%{}$")):
            hosts.append(a)
    return list(dict.fromkeys(hosts))


@tool(
    name="run_scanner",
    description=("Run an allowlisted external scanner from PATH (nmap, nuclei, httpx, ffuf, "
                 "whatweb, ...) and return its output. Every host argument is scope-checked. "
                 "Example: binary='nmap', args=['-sV','-p','80,443','target.example']"),
    params={
        "binary": {"type": "string", "description": "allowlisted binary name"},
        "args": {"type": "array", "items": {"type": "string"},
                 "description": "arguments (never use a shell)"},
        "timeout": {"type": "integer", "description": "seconds (default 120)"},
    },
    required=["binary", "args"],
)
def run_scanner(ctx: ToolContext, binary: str, args: list[str], timeout: int = 120) -> dict:
    if not ctx.cfg.tools.external:
        return {"error": "external scanners disabled (tools.external=false)"}
    binary = binary.strip().lower()
    if binary.endswith(".exe"):
        binary = binary[:-4]
    if binary not in ALLOWED_BINARIES:
        return {"error": f"{binary!r} is not in the allowlist", "allowlist": sorted(ALLOWED_BINARIES)}
    resolved = shutil.which(binary)
    if not resolved:
        return {"error": f"{binary} not installed / not on PATH", "hint": "install it or use built-in tools"}

    argv = [resolved] + [str(a) for a in args]
    for host in _candidate_hosts([str(a) for a in args]):
        ok, reason = ctx.check_scope(host)
        if not ok:
            return {"error": f"scope refusal for host {host!r}: {reason}"}

    cmd_str = " ".join([binary] + [str(a) for a in args])
    if not ctx.gate.decide("run_scanner", cmd_str)[0]:
        return {"error": "refused by approval gate", "denied": True}

    ctx.log(f"run_scanner: {cmd_str[:300]}", role="tool")
    workspace = ctx.cfg.data_dir / "tasks" / str(ctx.task_id)
    workspace.mkdir(parents=True, exist_ok=True)
    try:
        proc = subprocess.run(argv, capture_output=True, timeout=timeout, cwd=str(workspace),
                              shell=False, text=True, encoding="utf-8", errors="replace")
    except subprocess.TimeoutExpired:
        return {"error": f"{binary} timed out after {timeout}s"}
    except OSError as exc:
        return {"error": f"failed to launch {binary}: {exc}"}

    stdout = proc.stdout or ""
    stderr = proc.stderr or ""
    evidence_id = ctx.record_evidence(
        "tool", f"{binary} run",
        f"$ {cmd_str}",
        f"exit={proc.returncode}\n--- stdout ({len(stdout)} bytes) ---\n{stdout[:60000]}"
        f"\n--- stderr ---\n{stderr[:8000]}")
    return {"binary": binary, "returncode": proc.returncode,
            "stdout": stdout[:32_000], "stderr": stderr[:4_000],
            "truncated": len(stdout) > 32_000, "evidence_id": evidence_id}
