"""Recon tools: web root discovery (robots/sitemap/links) and certificate-transparency
subdomain enumeration (crt.sh).
"""
from __future__ import annotations

import json
import re
from urllib.parse import urljoin, urlsplit

import httpx

from .registry import ToolContext, tool
from .registry import ToolContext, tool, UA
from .web import _request

LINK_RE = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"']+)["']""", re.I)


@tool(
    name="recon_web",
    description=("Passive web recon on a base URL: fetches /, robots.txt, sitemap.xml and "
                 "security.txt, extracts in-scope links/endpoints and interesting robot "
                 "disallow entries. Low request count."),
    params={"url": {"type": "string", "description": "base URL, e.g. https://target.example"}},
    required=["url"],
)
def recon_web(ctx: ToolContext, url: str) -> dict:
    ok, reason = ctx.check_scope(url)
    if not ok:
        return {"error": f"scope refusal: {reason}"}
    base = url.rstrip("/")
    parts = urlsplit(base)
    host = parts.hostname or ""
    if host:
        ctx.add_asset("root_domain" if host.count(".") >= 1 and _looks_like_apex(host) else "subdomain",
                      host)

    pages = {"root": base + "/", "robots": base + "/robots.txt",
             "sitemap": base + "/sitemap.xml", "security_txt": base + "/.well-known/security.txt"}
    results: dict[str, dict] = {}
    for name, target in pages.items():
        rec = _request(ctx, target, "GET")
        results[name] = {"url": target, "status": rec.get("status"),
                         "error": rec.get("error"), "evidence_id": rec.get("evidence_id"),
                         "size": rec.get("size")}
        if rec.get("error"):
            continue
        body = rec.get("body", "")
        results[name]["preview"] = body[:1500]

    # link extraction from the root page
    endpoints: list[str] = []
    root_body = ""
    root_rec = _request(ctx, base + "/", "GET")
    if not root_rec.get("error"):
        root_body = root_rec.get("body", "")
    for match in LINK_RE.findall(root_body):
        absolute = urljoin(base + "/", match)
        if urlsplit(absolute).scheme not in ("http", "https"):
            continue
        if not ctx.check_scope(absolute)[0]:
            continue
        absolute = absolute.split("#")[0]
        if absolute not in endpoints:
            endpoints.append(absolute)
    endpoints = endpoints[:60]
    for ep in endpoints:
        ctx.add_asset("endpoint", ep)

    # robots.txt analysis
    robot_paths: list[str] = []
    robots_body = ""
    rrec = _request(ctx, base + "/robots.txt", "GET")
    if not rrec.get("error"):
        robots_body = rrec.get("body", "")
    for line in robots_body.splitlines():
        line = line.strip()
        if line.lower().startswith(("disallow:", "allow:")):
            _, _, value = line.partition(":")
            value = value.strip()
            if value and value != "/":
                robot_paths.append(value)
                if ctx.check_scope(base + value)[0]:
                    ctx.add_asset("endpoint", (base + value).split("#")[0])
    robot_paths = list(dict.fromkeys(robot_paths))[:40]

    return {"base": base, "pages": results, "endpoints": endpoints,
            "robots_paths": robot_paths, "endpoint_count": len(endpoints)}


def _looks_like_apex(host: str) -> bool:
    labels = host.split(".")
    return len(labels) <= 3


@tool(
    name="crtsh_subdomains",
    description=("Query crt.sh certificate transparency for subdomains of an in-scope domain "
                 "(single passive request to a public CT log)."),
    params={"domain": {"type": "string", "description": "apex domain, e.g. example.com"}},
    required=["domain"],
)
def crtsh_subdomains(ctx: ToolContext, domain: str) -> dict:
    domain = domain.strip().lower().lstrip("*.")
    ok, reason = ctx.check_scope(domain)
    if not ok:
        return {"error": f"scope refusal: {reason}"}
    ctx.throttle("crt.sh")
    query = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        resp = httpx.get(query, timeout=30, headers={"User-Agent": UA})
        resp.raise_for_status()
        rows = resp.json()
    except (httpx.HTTPError, json.JSONDecodeError, ValueError) as exc:
        return {"error": f"crt.sh query failed: {exc}"}

    names: set[str] = set()
    for row in rows if isinstance(rows, list) else []:
        name = (row.get("name_value") or "").lower()
        for part in name.splitlines():
            part = part.strip().lstrip("*.")
            if part.endswith(domain) and ctx.check_scope(part)[0]:
                names.add(part)
    found = sorted(names)[:200]
    for sub in found:
        ctx.add_asset("subdomain", sub)
    ctx.record_evidence("ct", f"crt.sh subdomains for {domain}", query,
                        json.dumps(found, indent=1)[:100_000])
    return {"domain": domain, "count": len(found), "subdomains": found}
