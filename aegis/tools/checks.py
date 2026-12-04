"""Active web vulnerability probes: SQL injection (error-based), reflected XSS,
open redirect. Deliberately low-and-slow: at most a handful of requests per call,
every exchange stored as evidence. Detection only — no exploitation, no dumping.
"""
from __future__ import annotations

import re
import secrets
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .registry import ToolContext, tool
from .web import _request

SQL_ERRORS = [
    (r"you have an error in your sql syntax", "MySQL syntax error"),
    (r"warning.*mysql_", "MySQL warning"),
    (r"mysql_fetch", "MySQL fetch error"),
    (r"mysqli?[-_/ ]exception", "MySQLi exception"),
    (r"ORA-\d{5}", "Oracle error"),
    (r"oracle error", "Oracle error"),
    (r"quoted string not properly terminated", "Oracle quoting error"),
    (r"(?:PostgreSQL|pg_query|PSQLException|unterminated SQL string)", "PostgreSQL error"),
    (r"SQLSTATE\[(42|22|23)", "SQLSTATE driver error"),
    (r"sqlite(?:3)?[/ ]?(?:exception|error|OperationalError)", "SQLite error"),
    (r"unrecognized token:", "SQLite token error"),
    (r"Microsoft SQL Server", "MS SQL Server error"),
    (r"SQL Server.*?Driver", "MS SQL ODBC error"),
    (r"Unclosed quotation mark", "MS SQL quotation error"),
    (r"ODBC SQL Server Driver", "MS SQL ODBC error"),
    (r"JDBC\.SQL", "JDBC SQL error"),
    (r"XPATH syntax error", "MySQL XPATH error (extractvalue)"),
    (r"SQLException", "Generic SQLException"),
    (r"syntax error at or near", "PostgreSQL syntax error"),
    (r"Supplied argument is not a valid MySQL", "MySQL argument error"),
]


def _set_param(url: str, param: str, value: str) -> str:
    parts = urlsplit(url)
    q = dict(parse_qsl(parts.query, keep_blank_values=True))
    q[param] = value
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(q), parts.fragment))


def _find_param(url: str) -> str | None:
    keys = [k for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)]
    return keys[0] if keys else None


@tool(
    name="probe_sqli",
    description=("Error-based SQL injection detection on one URL parameter: sends a few quote "
                 "payloads and looks for database error signatures in the response. Detection "
                 "only — no exploitation, no data extraction."),
    params={
        "url": {"type": "string", "description": "URL with a query parameter, e.g. https://t/login?user=x&pass=y"},
        "param": {"type": "string", "description": "query parameter to inject into (default: first param)"},
    },
    required=["url"],
)
def probe_sqli(ctx: ToolContext, url: str, param: str | None = None) -> dict:
    ok, reason = ctx.check_scope(url)
    if not ok:
        return {"error": f"scope refusal: {reason}"}
    param = param or _find_param(url)
    if not param:
        return {"error": "URL has no query parameter to test — pass 'param' explicitly"}

    findings = []
    evidence_ids = []
    payloads = ["'", "\"", "1' -- "]
    for payload in payloads:
        test_url = _set_param(url, param, payload)
        rec = _request(ctx, test_url, "GET")
        if "error" in rec:
            break
        body = rec["body"][:200_000]
        for pattern, name in SQL_ERRORS:
            m = re.search(pattern, body, re.I)
            if m:
                start = max(0, m.start() - 80)
                excerpt = body[start:m.end() + 120].replace("\n", " ")
                findings.append({"payload": payload, "signature": name,
                                 "excerpt": excerpt[:400], "status": rec["status"]})
                evidence_ids.append(rec["evidence_id"])
                break
    return {
        "url": url, "param": param, "tested_payloads": len(payloads),
        "vulnerable": bool(findings),
        "verdict": ("database error signatures returned for injected input — "
                    "strong SQLi indicator, confirm manually before reporting"
                    if findings else "no database error signatures observed"),
        "matches": findings, "evidence_ids": evidence_ids,
    }


@tool(
    name="probe_xss",
    description=("Reflected XSS detection on one URL parameter: injects a unique canary and a "
                 "raw HTML marker, then checks whether the markup comes back unencoded."),
    params={
        "url": {"type": "string", "description": "URL with a query parameter"},
        "param": {"type": "string", "description": "parameter to inject (default: first param)"},
    },
    required=["url"],
)
def probe_xss(ctx: ToolContext, url: str, param: str | None = None) -> dict:
    ok, reason = ctx.check_scope(url)
    if not ok:
        return {"error": f"scope refusal: {reason}"}
    param = param or _find_param(url)
    if not param:
        return {"error": "URL has no query parameter to test — pass 'param' explicitly"}

    canary = "aegisxss" + secrets.token_hex(4)
    raw_marker = f"<aegistag>{canary}</aegistag>"

    # 1) plain reflection
    rec1 = _request(ctx, _set_param(url, param, canary), "GET")
    if "error" in rec1:
        return {"url": url, "param": param, "error": rec1["error"]}
    reflected_plain = canary in rec1["body"]

    # 2) raw markup reflection
    rec2 = _request(ctx, _set_param(url, param, raw_marker), "GET")
    if "error" in rec2:
        return {"url": url, "param": param, "reflected": reflected_plain,
                "error": rec2["error"]}
    body = rec2["body"][:200_000]
    unencoded = raw_marker in body
    encoded = (canary in body and raw_marker not in body)

    if unencoded:
        verdict = "reflected_xss_possible"
        detail = ("payload reflected into the response WITHOUT HTML encoding — attacker-controlled "
                  "markup reaches the DOM; confirm exploitability manually")
    elif encoded:
        verdict = "reflected_but_html_encoded"
        detail = "input reflected but < > encoded — not directly exploitable as-is"
    elif reflected_plain:
        verdict = "reflected_text_context"
        detail = "plain text reflected only inside the response — context unclear, review evidence"
    else:
        verdict = "not_reflected"
        detail = "parameter value not found in the response"

    return {"url": url, "param": param, "canary": canary, "reflected": reflected_plain,
            "markup_unencoded": unencoded, "verdict": verdict, "detail": detail,
            "evidence_ids": [rec1["evidence_id"], rec2["evidence_id"]]}


@tool(
    name="probe_open_redirect",
    description="Open-redirect detection: inject an absolute URL into a parameter and check "
                "for server/client-side redirect to it.",
    params={
        "url": {"type": "string", "description": "URL with a query parameter (e.g. ?next=/login)"},
        "param": {"type": "string", "description": "parameter to inject (default: first param)"},
    },
    required=["url"],
)
def probe_open_redirect(ctx: ToolContext, url: str, param: str | None = None) -> dict:
    ok, reason = ctx.check_scope(url)
    if not ok:
        return {"error": f"scope refusal: {reason}"}
    param = param or _find_param(url)
    if not param:
        return {"error": "URL has no query parameter to test — pass 'param' explicitly"}

    marker = "https://aegis-redirect-probe.invalid/" + secrets.token_hex(3)
    test_url = _set_param(url, param, marker)
    rec = _request(ctx, test_url, "GET", follow=False)
    if "error" in rec:
        return {"error": rec["error"]}
    location = rec["headers"].get("location", "")
    status = rec["status"]
    server_side = status in (301, 302, 303, 307, 308) and marker.rstrip("/") in location
    client_side = marker.rstrip("/") in rec["body"][:200_000] and any(
        tok in rec["body"] for tok in ("window.location", "location.href", "location.replace",
                                       "meta http-equiv=\"refresh\"", "meta http-equiv='refresh'"))
    if server_side:
        verdict = "open_redirect_server_side"
        detail = f"HTTP {status} Location redirects to the injected URL"
    elif client_side:
        verdict = "open_redirect_client_side"
        detail = "injected URL embedded in a client-side redirect"
    else:
        verdict = "not_redirectable"
        detail = "no redirect to the injected URL observed"
    return {"url": url, "param": param, "status": status, "location": location[:300],
            "verdict": verdict, "detail": detail, "evidence_id": rec["evidence_id"]}
