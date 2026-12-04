"""Offline heuristic planner + worker (mock mode).

Lets AEGIS run end-to-end with zero LLM calls: the planner stages a fixed
recon→audit→discovery→probe campaign, and the worker executes the *real* tools,
converting raw results into facts/findings with deterministic rules. Used by
`--mock`, by tests, and as a fallback demo path.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from .db import DB
from .scope import host_of
from .tools import dispatch, ToolContext

DANGEROUS_PATHS = [
    (".git/HEAD", "high", "Exposed Git repository metadata", "CWE-527"),
    (".git/config", "high", "Exposed Git repository configuration", "CWE-527"),
    (".env", "high", "Exposed environment file (likely secrets)", "CWE-532"),
    (".svn/entries", "medium", "Exposed SVN metadata", "CWE-527"),
    ("backup.zip", "medium", "Exposed backup archive", "CWE-530"),
    ("dump.sql", "high", "Exposed SQL dump", "CWE-532"),
    ("db.sql", "high", "Exposed SQL dump", "CWE-532"),
    ("phpinfo.php", "medium", "phpinfo() exposed (version/paths disclosure)", "CWE-200"),
    ("server-status", "medium", "Apache server-status exposed", "CWE-200"),
    ("actuator/env", "high", "Spring Actuator env endpoint exposed", "CWE-200"),
    ("actuator", "medium", "Spring Actuator endpoints exposed", "CWE-200"),
    (".well-known/security.txt", "info", None, None),
    ("admin", "medium", "Admin panel reachable", "CWE-425"),
    ("console", "medium", "Management console path reachable", "CWE-425"),
    ("phpmyadmin", "high", "phpMyAdmin reachable", "CWE-425"),
    ("manager/html", "medium", "Tomcat manager reachable", "CWE-425"),
]

HEADER_FINDING_SEV = {"critical": "critical", "high": "high", "medium": "medium",
                      "low": "low", "info": "info"}


def _first_web_target(data: dict) -> str:
    t = (data.get("target") or "").strip()
    if t:
        return t
    return ""


# --------------------------------------------------------------- planner
def mock_plan(db: DB, task_id: int, situation: str) -> dict:
    task = db.task(task_id)
    targets = json.loads(task["targets_json"])
    web_target = next((t for t in targets if "://" in t), "")
    host = host_of(web_target or (targets[0] if targets else ""))

    intents = db.nodes(task_id, "intent")
    findings = db.nodes(task_id, "finding")
    facts = db.nodes(task_id, "fact")
    n = len(intents)
    kinds = {json.loads(x["data_json"] or "{}").get("kind") for x in intents}
    todo = ["recon + port discovery",
            "surface audit (headers, fingerprint, TLS)",
            "content discovery (sensitive paths)",
            "targeted probes on discovered parameters",
            "triage + report"]

    def intent(title, kind, target, description, base=None):
        return {"title": title, "kind": kind, "target": target,
                "description": description, "based_on_fact": base}

    out: list[dict] = []
    status = "exploring"

    # Stage by the *kinds* already executed — never repeat a completed stage.
    if "recon" not in kinds or "network" not in kinds:
        if "recon" not in kinds and web_target:
            out.append(intent("Web reconnaissance on primary target", "recon", web_target,
                              "Call recon_web on the base URL; record endpoints and robots paths."))
        if "network" not in kinds and host:
            out.append(intent("Port/service discovery on host", "network", host,
                              f"Call resolve_dns and scan_ports on {host} with ports='top'."))
    elif "surface" not in kinds:
        if web_target:
            out.append(intent("Security header + technology audit", "surface", web_target,
                              "Call check_security_headers and tech_fingerprint on the root URL; "
                              "report every fail as a finding with its evidence_id."))
            if urlsplit(web_target).scheme == "https":
                out.append(intent("TLS certificate inspection", "surface", host,
                                  f"Call tls_info on {host}:443; report expired/short-lived certs."))
        else:
            status = "stuck"
    elif "enum" not in kinds:
        if web_target:
            out.append(intent("Sensitive path discovery", "enum", web_target,
                              "Call enum_paths on the base URL with the default wordlist; "
                              "record hits as facts, dangerous hits as findings."))
        else:
            status = "stuck"
    else:
        # vuln stage: probe as many distinct parameterised endpoints as we find
        param_urls: list[str] = []
        for a in db.assets():
            if a["type"] == "endpoint" and "?" in a["value"]:
                param_urls.append(a["value"])
        for f in facts:
            for m in re.finditer(r"https?://[^\s\"'<>]+?\?[^\s\"'<>]+", f["body"] or ""):
                if m.group(0) not in param_urls:
                    param_urls.append(m.group(0))
        already_probed = {j["target"] for j in (json.loads(x["data_json"] or "{}")
                                                for x in intents) if j.get("kind") == "vuln"}
        fresh = [u for u in param_urls if u not in already_probed][:2]
        for i, url in enumerate(fresh, 1):
            out.append(intent(f"Vulnerability probe on parameter #{i}", "vuln", url,
                              "Call probe_sqli, probe_xss and probe_open_redirect on this URL; "
                              "report matches as findings with evidence_ids."))
        if not fresh and not already_probed:
            out.append(intent("Probe login/search pages for input parameters", "vuln", web_target,
                              "Use http_fetch/enum_paths to find a page with query parameters, then "
                              "run probe_sqli/probe_xss on it."))
        if not out:
            status = "proven" if findings else "stuck"

    return {"rationale": f"mock planner: {n} intents executed, {len(facts)} facts, "
                         f"{len(findings)} findings", "goal_status": status,
            "todolist": todo, "intents": out}


# --------------------------------------------------------------- worker
def mock_execute_intent(ctx: ToolContext, data: dict) -> dict:
    target = _first_web_target(data)
    kind = data.get("kind", "web")
    facts: list[dict] = []
    findings: list[dict] = []
    hints: list[str] = []

    def fact(title, body, asset=None):
        facts.append({"title": title, "body": body, "asset": asset})

    def finding(title, sev, desc, rec, ev, cwe=None, asset=None, poe="indicated"):
        findings.append({"title": title, "severity": sev, "description": desc,
                         "recommendation": rec, "evidence_ids": ev or [], "cwe": cwe,
                         "asset": asset, "poe": poe})

    if kind == "recon" and target:
        r = dispatch("recon_web", {"url": target}, ctx)
        if "error" in r:
            return {"summary": f"recon failed: {r['error']}", "status": "failed",
                    "facts": [], "findings": [], "assets": [], "hints": []}
        pages = {k: v.get("status") for k, v in (r.get("pages") or {}).items()}
        fact("Web root map", f"pages: {pages}; {r.get('endpoint_count', 0)} endpoints extracted; "
                             f"robots paths: {r.get('robots_paths', [])}", target)
        for ep in (r.get("endpoints") or [])[:15]:
            fact("discovered endpoint", ep, asset=ep)
        if r.get("robots_paths"):
            hints.append("review robots-disallowed paths for sensitive content")

    elif kind == "network" and target:
        host = host_of(target)
        d = dispatch("resolve_dns", {"host": host}, ctx)
        if "addresses" in d:
            fact("DNS resolution", f"{host} -> {', '.join(d['addresses'])}", asset=host)
        s = dispatch("scan_ports", {"host": host, "ports": "top"}, ctx)
        if "error" in s:
            return {"summary": f"port scan failed: {s['error']}", "status": "failed",
                    "facts": [], "findings": [], "assets": [], "hints": []}
        open_ports = s.get("open") or []
        summary = "; ".join(f"{p['port']}/{p['service']} {p.get('banner', '')[:60]}"
                            for p in open_ports) or "no open ports in common list"
        fact("Open ports", f"scanned {s.get('scanned')} ports on {host}: {summary}", asset=host)
        for p in open_ports:
            fact(f"service {p['port']}", f"{p['service']} banner={p.get('banner', '')}",
                 asset=f"{host}:{p['port']}")
        dangerous = [p for p in open_ports if p["port"] in (23, 445, 3389, 5900, 6379, 9200,
                                                            11211, 27017, 3306, 5432)]
        for p in dangerous:
            hint = f"port {p['port']} ({p['service']}) exposed — check auth/version"
            hints.append(hint)

    elif kind == "surface":
        if not target:
            return {"summary": "no target for surface audit", "status": "failed",
                    "facts": [], "findings": [], "assets": [], "hints": []}
        h = dispatch("check_security_headers", {"url": target}, ctx)
        if "checks" in h:
            for c in h["checks"]:
                if c["status"] == "fail":
                    m = re.search(r"severity hint: (\w+)", c["detail"])
                    sev = HEADER_FINDING_SEV.get(m.group(1).lower() if m else "", "low")
                    finding(f"Security header issue: {c['id']}", sev, c["detail"],
                            c.get("recommendation") or "Add the missing header.",
                            [h.get("evidence_id", [])], asset=target, poe="proven")
            passed = [c["id"] for c in h["checks"] if c["status"] == "pass"]
            fact("Security header audit",
                 f"failed: {h.get('failed_count', 0)}; passed: {passed}", asset=target)
        f = dispatch("tech_fingerprint", {"url": target}, ctx)
        if "technologies" in f or "signals" in f:
            fact("Technology fingerprint",
                 f"technologies={f.get('technologies')}; signals={f.get('signals')}",
                 asset=target)
            if f.get("technologies"):
                hints.append("cross-check identified versions against CVE databases")
        if host_of(target):
            t = dispatch("tls_info", {"host": host_of(target), "port": 443}, ctx)
            if "issuer" in t:
                fact("TLS certificate",
                     f"issuer={t['issuer'].get('organizationName')}; "
                     f"expires={t['not_after']} ({t.get('expiry_days')} days)", asset=target)
                if t.get("expired"):
                    finding("Expired TLS certificate", "high",
                            f"Certificate expired {t['not_after']}",
                            "Renew the certificate immediately.", [], asset=target, poe="proven")
                elif t.get("expiry_days") is not None and t["expiry_days"] < 14:
                    finding("TLS certificate expiring soon", "low",
                            f"Certificate expires in {t['expiry_days']} days",
                            "Renew before expiry.", [], asset=target, poe="proven")

    elif kind == "enum" and target:
        e = dispatch("enum_paths", {"url": target}, ctx)
        if "error" in e:
            return {"summary": f"enum failed: {e['error']}", "status": "failed",
                    "facts": [], "findings": [], "assets": [], "hints": []}
        hits = e.get("hits") or []
        fact("Content discovery",
             f"probed {e.get('probed')} paths, {len(hits)} interesting hits: "
             + ", ".join(f"{h['path']}={h['status']}" for h in hits[:20]), asset=target)
        for h in hits:
            low = h["path"].lower()
            match = next((d for d in DANGEROUS_PATHS if d[0] in low), None)
            if match and h["status"] == 200:
                path, sev, title, cwe = match
                if title:
                    finding(title, sev, f"{h['final_url']} returned HTTP {h['status']}",
                            "Remove the sensitive resource from the web root or block it at "
                            "the edge.", [h["evidence_id"]], cwe=cwe, asset=h["final_url"],
                            poe="proven")
            elif h["status"] in (401, 403):
                fact("protected path", f"{h['path']} -> {h['status']} (auth/rate gate)", asset=target)
            elif h["status"] == 200 and h["path"] in ("admin", "login", "dashboard", "console"):
                finding(f"Unauthenticated access to /{h['path']}", "medium",
                        f"{h['final_url']} returned HTTP 200 without authentication",
                        "Enforce authentication and restrict access to administrative paths.",
                        [h["evidence_id"]], cwe="CWE-425", asset=h["final_url"], poe="indicated")
        if any(h["status"] == 200 and "?" not in h["path"] for h in hits):
            hints.append("parameterise discovered endpoints and run probe_sqli/probe_xss")

    elif kind == "vuln" and target:
        ran = False
        s = dispatch("probe_sqli", {"url": target}, ctx)
        ran = True
        if s.get("vulnerable"):
            ev = s.get("evidence_ids") or []
            top = (s.get("matches") or [{}])[0]
            finding("Possible SQL injection", "high",
                    f"Parameter '{s.get('param')}' of {target} returned a database error for "
                    f"payload {top.get('payload')!r}: {top.get('signature')}",
                    "Use parameterised queries / prepared statements; never concatenate user "
                    "input into SQL.", ev, cwe="CWE-89", asset=target, poe="indicated")
        else:
            fact("SQLi probe negative",
                 f"param={s.get('param')}: no DB error signatures across "
                 f"{s.get('tested_payloads')} payloads", asset=target)
        x = dispatch("probe_xss", {"url": target}, ctx)
        ran = True
        if x.get("markup_unencoded"):
            finding("Reflected XSS", "high",
                    f"Parameter '{x.get('param')}' reflects raw markup unencoded: {x.get('detail')}",
                    "Context-encode all reflected input (OWASP ESAPI rules) and set a CSP.",
                    x.get("evidence_ids") or [], cwe="CWE-79", asset=target, poe="exploitable")
        elif x.get("reflected"):
            fact("Reflection observed", f"param={x.get('param')} verdict={x.get('verdict')}",
                 asset=target)
        r = dispatch("probe_open_redirect", {"url": target}, ctx)
        ran = True
        if str(r.get("verdict", "")).startswith("open_redirect"):
            finding("Open redirect", "medium",
                    f"Parameter '{r.get('param')}' redirects to an attacker-controlled URL: "
                    f"{r.get('detail')}",
                    "Validate redirect targets against an allowlist of destinations.",
                    [r.get("evidence_id")] if r.get("evidence_id") else [], cwe="CWE-601",
                    asset=target, poe="proven")
        if not ran:
            fact("probe not run", "no suitable parameter/target")

    elif kind == "report":
        fact("wrap-up", data.get("description") or "task wrap-up requested")

    else:
        fact("unhandled intent kind", f"kind={kind} target={target}")

    status = "done" if facts or findings else "cannot_confirm"
    return {"summary": f"[mock] executed {kind} intent on {target or '-'}: "
                       f"{len(facts)} facts, {len(findings)} findings",
            "status": status, "facts": facts, "findings": findings,
            "assets": [], "hints": hints}
