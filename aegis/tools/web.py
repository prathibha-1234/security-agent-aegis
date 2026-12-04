"""Web tools: evidence-capturing HTTP fetch, security-header audit,
technology fingerprinting and content discovery (directory brute-force).
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from .registry import ToolContext, tool, UA

DEFAULT_PATHS = [
    # High-signal sensitive files first: small local models often call enum_paths
    # with a low `limit`, so these must not be truncated out of the probe list.
    ".env", ".git/HEAD", ".git/config", ".env.backup", "backup.zip", "dump.sql",
    "db.sql", "config.php", "config.json", "web.config", "phpinfo.php",
    "server-status", "actuator/env", "actuator",
    "admin", "admin/", "login", "login/", "wp-admin", "wp-login.php", "administrator",
    "api", "api/", "api/v1", "api/v2", "swagger", "swagger/", "swagger.json", "openapi.json",
    "graphql", "graphiql", "actuator", "actuator/health", "actuator/env", "actuator/info",
    "robots.txt", "sitemap.xml", "crossdomain.xml", "security.txt", ".well-known/security.txt",
    "favicon.ico", "README.md", "README", ".git/HEAD", ".git/config", ".env", ".env.backup",
    ".DS_Store", "web.config", "phpinfo.php", "info.php", "server-status", "server-info",
    "backup", "backup/", "backup.zip", "db.sql", "dump.sql", "config.php", "config.json",
    "package.json", "composer.json", "debug", "test", "console", "shell", "console/login",
    "phpmyadmin", "adminer.php", "manager", "manager/html", "jmx-console", "invoker",
    "dashboard", "panel", "cpanel", "portal", "user", "users", "account", "profile",
    "search", "upload", "uploads", "files", "static", "assets", "public", "tmp", "temp",
    "old", "dev", "staging", "internal", "private", "hidden", "secret", "secrets",
    "health", "healthz", "ready", "metrics", "prometheus", "status", "version", "info",
    "docs", "doc", "documentation", "redoc", "trace", "debug/vars", "cgi-bin",
    "report", "reports", "export", "import", "download", "downloads", "media", "img",
    "js", "css", "includes", "include", "vendor", "node_modules", ".svn/entries",
    "proc/self/environ", "wp-content", "wp-includes", "xmlrpc.php", "feed", "rss",
    "cart", "checkout", "order", "orders", "invoice", "billing", "payment",
    "settings", "config", "setup", "install", "update", "upgrade", "migrations",
]


def _request(ctx: ToolContext, url: str, method: str = "GET", headers: dict | None = None,
             body: str | None = None, follow: bool = True, verify: bool = True,
             evidence_kind: str = "http") -> dict:
    """Perform one HTTP request with evidence capture. Returns raw record."""
    ctx.throttle(url)
    extra = headers or {}
    resp = None
    used_verify = verify
    try:
        resp = ctx.http(verify=verify, follow=follow).request(
            method.upper(), url, headers=extra, content=body)
    except httpx.TimeoutException:
        return {"error": f"request timed out after {ctx.cfg.tools.request_timeout}s: {url}"}
    except httpx.HTTPError as exc:
        # TLS problems: retry once without verification (test labs use self-signed certs)
        if verify and ("ssl" in str(exc).lower() or "certificate" in str(exc).lower()):
            try:
                resp = ctx.http(verify=False, follow=follow).request(
                    method.upper(), url, headers=extra, content=body)
                used_verify = False
            except httpx.HTTPError as exc2:
                return {"error": f"HTTP error for {url}: {exc2}"}
        else:
            return {"error": f"HTTP error for {url}: {exc}"}

    ctype = resp.headers.get("content-type", "")
    is_text = any(t in ctype for t in ("text", "json", "xml", "html", "javascript", "form-urlencoded", "csv"))
    body_text: str
    if is_text:
        body_text = resp.content.decode(resp.encoding or "utf-8", "replace")
    else:
        body_text = f"[binary body: {len(resp.content)} bytes of {ctype or 'unknown type'}]"

    req_lines = [f"{method.upper()} {url}", "Headers: " + repr(extra)]
    if body:
        req_lines.append(f"Body: {body[:4000]}")
    resp_lines = [f"HTTP {resp.status_code} {resp.http_version}",
                  "Final-URL: " + str(resp.url)]
    resp_lines += [f"{k}: {v}" for k, v in resp.headers.items()]
    resp_lines.append("")
    resp_lines.append(body_text)
    evidence_id = ctx.record_evidence(evidence_kind, f"{method.upper()} {url}",
                                      "\n".join(req_lines), "\n".join(resp_lines))

    chain = [{"url": str(h.url), "status": h.status_code} for h in resp.history]
    return {
        "status": resp.status_code,
        "final_url": str(resp.url),
        "headers": {k.lower(): v for k, v in resp.headers.items()},
        "body": body_text,
        "content_type": ctype,
        "size": len(resp.content),
        "redirects": chain,
        "tls_verified": used_verify,
        "evidence_id": evidence_id,
    }


@tool(
    name="http_fetch",
    description=("Fetch a URL (GET/POST/PUT/HEAD/...) and capture the full request/response "
                 "as stored evidence. Returns status, headers, redirects and a body preview."),
    params={
        "url": {"type": "string", "description": "absolute URL, e.g. https://target.example/login"},
        "method": {"type": "string", "description": "HTTP method, default GET"},
        "headers": {"type": "object", "description": "extra request headers"},
        "body": {"type": "string", "description": "request body for POST/PUT"},
        "follow_redirects": {"type": "boolean", "description": "default true"},
        "verify_tls": {"type": "boolean", "description": "verify certificates, default true"},
    },
    required=["url"],
)
def http_fetch(ctx: ToolContext, url: str, method: str = "GET", headers: dict | None = None,
               body: str | None = None, follow_redirects: bool = True,
               verify_tls: bool = True) -> dict:
    ok, reason = ctx.check_scope(url)
    if not ok:
        return {"error": f"scope refusal: {reason}"}
    rec = _request(ctx, url, method, headers, body, bool(follow_redirects), bool(verify_tls))
    if "error" in rec:
        return rec
    preview = rec.pop("body")[:6000]
    rec["body_preview"] = preview
    rec["truncated"] = len(preview) < rec["size"]
    return rec


SECURITY_CHECKS = [
    # (id, header, severity_if_missing, description)
    ("hsts", "strict-transport-security", "medium",
     "HTTP Strict Transport Security missing — allow SSL stripping on HTTPS sites"),
    ("csp", "content-security-policy", "medium",
     "Content-Security-Policy missing — no mitigation for XSS/data injection"),
    ("xcto", "x-content-type-options", "low",
     "X-Content-Type-Options: nosniff missing — MIME sniffing risk"),
    ("xfo", "x-frame-options", "low",
     "X-Frame-Options/CSP frame-ancestors missing — clickjacking risk"),
    ("referrer", "referrer-policy", "low",
     "Referrer-Policy missing — full URLs may leak via Referer"),
    ("permissions", "permissions-policy", "info",
     "Permissions-Policy missing — powerful browser features unrestricted"),
    ("corp", "cross-origin-resource-policy", "info",
     "Cross-Origin-Resource-Policy missing"),
]


@tool(
    name="check_security_headers",
    description=("Audit HTTP security headers of a URL (HSTS, CSP, XCTO, XFO, cookies, "
                 "CORS, disclosure). Returns per-check results with evidence."),
    params={"url": {"type": "string", "description": "absolute URL to audit"}},
    required=["url"],
)
def check_security_headers(ctx: ToolContext, url: str) -> dict:
    ok, reason = ctx.check_scope(url)
    if not ok:
        return {"error": f"scope refusal: {reason}"}
    rec = _request(ctx, url, "GET")
    if "error" in rec:
        return rec
    hdrs = rec["headers"]
    checks = []
    https = urlsplit(rec["final_url"]).scheme == "https"

    def add(cid: str, status: str, detail: str, rec_text: str = "") -> None:
        checks.append({"id": cid, "status": status, "detail": detail,
                       "recommendation": rec_text})

    for cid, header, sev, desc in SECURITY_CHECKS:
        if header in hdrs:
            add(cid, "pass", f"{header}: {hdrs[header][:200]}")
        elif cid == "hsts" and not https:
            add(cid, "info", "HSTS only applies to HTTPS URLs (skipped)")
        else:
            add(cid, "fail", f"{desc} (severity hint: {sev})",
                f"Add the {header} header.")
    # server disclosure
    server = hdrs.get("server", "")
    if re.search(r"\d+\.\d+", server):
        add("server_version", "fail", f"Server header leaks version: {server!r} (severity hint: low)",
            "Remove version information from the Server header.")
    elif server:
        add("server", "info", f"Server header present: {server!r}")
    # cookies
    set_cookies = re.split(r",(?=[A-Za-z0-9_\-]+=)", hdrs.get("set-cookie", ""))
    for cookie in [c for c in set_cookies if c]:
        name = cookie.split("=", 1)[0]
        problems = []
        low = cookie.lower()
        if "httponly" not in low:
            problems.append("HttpOnly")
        if https and "secure" not in low:
            problems.append("Secure")
        if "samesite" not in low:
            problems.append("SameSite")
        if problems:
            add("cookie_flags", "fail",
                f"cookie {name!r} missing {', '.join(problems)} (severity hint: low)",
                "Set HttpOnly, Secure and SameSite on all session cookies.")
        else:
            add("cookie_flags", "pass", f"cookie {name!r} has HttpOnly/Secure/SameSite")
    # CORS
    acao = hdrs.get("access-control-allow-origin", "")
    acac = hdrs.get("access-control-allow-credentials", "")
    if acao == "*" and acac.lower() == "true":
        add("cors", "fail",
            "ACAO:* combined with Allow-Credentials:true — browsers block it, but the intent "
            "shows a dangerous CORS policy (severity hint: medium)", "")
    elif acao == "*":
        add("cors", "info", "ACAO:* (public read API?)")
    # X-XSS-Protection note
    if "x-xss-protection" in hdrs:
        add("xxss", "info", "X-XSS-Protection present (deprecated header; CSP is the fix)")

    failed = [c for c in checks if c["status"] == "fail"]
    return {"url": url, "final_url": rec["final_url"], "checks": checks,
            "failed_count": len(failed), "evidence_id": rec["evidence_id"]}


FINGERPRINTS = [
    ("WordPress", r"wp-content/|wp-includes/|wordpress"),
    ("Next.js", r"__NEXT_DATA__|/_next/static"),
    ("Nuxt", r"__NUXT__|/_nuxt/"),
    ("React SPA", r"data-reactroot|__REACT_DEVTOOLS"),
    ("Angular", r"ng-version|angular\\.js"),
    ("Django", r"csrfmiddlewaretoken|__admin__"),
    ("Flask/Werkzeug", r"werkzeug|flask"),
    ("PHP", r"\.php\b|PHPSESSID"),
    ("Java", r"JSESSIONID|\.jsp\b|spring"),
    ("ASP.NET", r"\.aspx\b|ASP.NET_SessionId|__VIEWSTATE"),
    ("Laravel", r"laravel_session|XSRF-TOKEN"),
    ("Ruby on Rails", r"_rails_session|phoenix"),
    ("Shopify", r"cdn\\.shopify\\.com"),
    ("Grafana", r"grafana"),
    ("Jenkins", r"x-jenkins|Jenkins-Crumb"),
]


@tool(
    name="tech_fingerprint",
    description="Identify server technologies/frameworks/CMS from HTTP headers, cookies and body signatures.",
    params={"url": {"type": "string", "description": "absolute URL to fingerprint"}},
    required=["url"],
)
def tech_fingerprint(ctx: ToolContext, url: str) -> dict:
    ok, reason = ctx.check_scope(url)
    if not ok:
        return {"error": f"scope refusal: {reason}"}
    rec = _request(ctx, url, "GET")
    if "error" in rec:
        return rec
    signals: list[str] = []
    for key in ("server", "x-powered-by", "x-aspnet-version", "x-generator", "x-drupal-cache",
                "via", "x-runtime", "x-application-context"):
        if key in rec["headers"]:
            signals.append(f"{key}: {rec['headers'][key]}")
    for cname in ("JSESSIONID", "PHPSESSID", "ASP.NET_SessionId", "laravel_session",
                  "csrftoken", "XSRF-TOKEN", "_rails_session"):
        if cname.lower() in rec["headers"].get("set-cookie", "").lower():
            signals.append(f"cookie: {cname}")
    body = rec["body"][:100_000]
    techs = []
    for name, pattern in FINGERPRINTS:
        if re.search(pattern, body, re.I):
            techs.append(name)
    for header_val in ("x-powered-by", "server"):
        v = rec["headers"].get(header_val, "")
        for name, pattern in FINGERPRINTS:
            if re.search(pattern, v, re.I) and name not in techs:
                techs.append(name)
    gen = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', body, re.I)
    if gen:
        signals.append(f"generator: {gen.group(1)}")
    return {"url": url, "technologies": techs, "signals": signals,
            "server": rec["headers"].get("server", ""), "evidence_id": rec["evidence_id"]}


@tool(
    name="enum_paths",
    description=("Content discovery: probe common sensitive paths (admin panels, .git/HEAD, "
                 ".env, actuator, backups...) against a base URL and report non-404 hits "
                 "against a learned baseline."),
    params={
        "url": {"type": "string", "description": "base URL, e.g. https://target.example"},
        "limit": {"type": "integer", "description": "max paths to probe (default from config)"},
        "extra_paths": {"type": "array", "items": {"type": "string"},
                        "description": "additional paths to try"},
    },
    required=["url"],
)
def enum_paths(ctx: ToolContext, url: str, limit: int | None = None,
               extra_paths: list[str] | None = None) -> dict:
    ok, reason = ctx.check_scope(url)
    if not ok:
        return {"error": f"scope refusal: {reason}"}
    base = url.rstrip("/") + "/"
    paths = list(dict.fromkeys(DEFAULT_PATHS + list(extra_paths or [])))
    max_paths = int(limit or ctx.cfg.tools.enum_path_limit)
    paths = paths[:max_paths]

    # baseline: a path that must not exist — lets us filter soft-404s
    baseline = _request(ctx, base + "aegisnonexistentpath12345", "GET")
    base_status, base_size = baseline.get("status"), baseline.get("size")

    hits: list[dict] = []
    for path in paths:
        target = urljoin(base, path.lstrip("/"))
        if not ctx.check_scope(target)[0]:
            continue
        rec = _request(ctx, target, "GET")
        if "error" in rec:
            continue
        status, size = rec["status"], rec["size"]
        if status == 404:
            continue
        if status == base_status and abs((size or 0) - (base_size or 0)) < 40:
            continue  # soft-404
        if status in (200, 201, 204, 301, 302, 307, 308, 401, 403, 405, 500):
            hits.append({"path": path, "status": status, "size": size,
                         "final_url": rec["final_url"], "content_type": rec["content_type"],
                         "evidence_id": rec["evidence_id"]})
            ctx.add_asset("endpoint", rec["final_url"])
    hits.sort(key=lambda h: (h["status"], h["path"]))
    return {"base": base, "probed": len(paths), "baseline": {"status": base_status, "size": base_size},
            "hits": hits, "hit_count": len(hits)}
