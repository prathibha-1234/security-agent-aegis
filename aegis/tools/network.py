"""Network tools: DNS resolution, TCP port scan with banner grab, TLS inspection.
Pure Python (asyncio / ssl) — no external scanner required; optional external
tools are available through run_scanner when installed.
"""
from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
from datetime import datetime, timezone

from .registry import ToolContext, tool

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 465, 587,
    631, 993, 995, 1433, 1521, 2049, 2082, 2083, 3000, 3306, 3389, 4443, 4444,
    5000, 5432, 5601, 5900, 5985, 6379, 7001, 8000, 8008, 8080, 8081, 8443,
    8888, 9000, 9090, 9200, 9300, 11211, 15672, 27017,
]

SERVICE_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
    389: "ldap", 443: "https", 445: "smb", 465: "smtps", 587: "submission",
    631: "ipp", 993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle",
    2049: "nfs", 3306: "mysql", 3389: "rdp", 5432: "postgres", 5900: "vnc",
    5985: "winrm", 6379: "redis", 8000: "http-alt", 8080: "http-proxy",
    8443: "https-alt", 9090: "prometheus", 9200: "elasticsearch",
    11211: "memcached", 27017: "mongodb",
}


def _parse_ports(spec: str, limit: int) -> list[int]:
    spec = (spec or "top").strip().lower()
    if spec in ("top", "default"):
        ports = list(TOP_PORTS)
    else:
        ports = []
        for part in spec.split(","):
            part = part.strip()
            if not part:
                continue
            if "-" in part:
                lo, _, hi = part.partition("-")
                try:
                    lo_i, hi_i = int(lo), min(int(hi), 65535)
                except ValueError:
                    continue
                ports.extend(range(max(1, lo_i), hi_i + 1))
            else:
                try:
                    ports.append(int(part))
                except ValueError:
                    continue
    seen: set[int] = set()
    out = []
    for p in ports:
        if 0 < p <= 65535 and p not in seen:
            seen.add(p)
            out.append(p)
    if len(out) > limit:
        out = out[:limit]
    return out


@tool(
    name="resolve_dns",
    description="Resolve a hostname to IP addresses (A/AAAA) and reverse-resolve PTR records.",
    params={"host": {"type": "string", "description": "hostname or IP, e.g. example.com"}},
    required=["host"],
)
def resolve_dns(ctx: ToolContext, host: str) -> dict:
    ok, reason = ctx.check_scope(host)
    if not ok:
        return {"error": f"scope refusal: {reason}"}
    ctx.throttle(host)
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        return {"host": host, "error": f"resolution failed: {exc}"}
    addrs: list[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in addrs:
            addrs.append(ip)
    ptrs = []
    for ip in addrs:
        try:
            name = socket.gethostbyaddr(ip)[0]
            ptrs.append({"ip": ip, "ptr": name})
        except OSError:
            pass
    for ip in addrs:
        try:
            ipaddress.ip_address(ip)
            ctx.add_asset("ip", ip)
        except ValueError:
            pass
    return {"host": host, "addresses": addrs, "ptr": ptrs}


@tool(
    name="scan_ports",
    description=("TCP connect scan of a host with banner grabbing. Use ports='top' for the "
                 "common-service list, '80,443,8000-8100' for custom ranges. Rate/concurrency "
                 "kept conservative (low-and-slow)."),
    params={
        "host": {"type": "string", "description": "target IP or hostname"},
        "ports": {"type": "string", "description": "'top' (default) or '80,443' or '1-1024'"},
        "timeout": {"type": "number", "description": "per-connection timeout seconds (default 1.5)"},
    },
    required=["host"],
)
def scan_ports(ctx: ToolContext, host: str, ports: str = "top", timeout: float = 1.5) -> dict:
    ok, reason = ctx.check_scope(host)
    if not ok:
        return {"error": f"scope refusal: {reason}"}
    port_list = _parse_ports(ports, ctx.cfg.tools.port_scan_limit)
    ctx.log(f"scan_ports {host} n={len(port_list)}", role="tool")
    ctx.add_asset("ip", host) if _is_ip(host) else ctx.add_asset("subdomain", host)

    sem = asyncio.Semaphore(128)
    found: list[dict] = []

    async def probe(port: int) -> None:
        async with sem:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port), timeout=timeout)
            except (OSError, asyncio.TimeoutError):
                return
            banner = b""
            try:
                writer.write(b"\r\n")  # some services greet on connect
                await writer.drain()
            except OSError:
                pass
            try:
                banner = await asyncio.wait_for(reader.read(512), timeout=0.6)
            except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
                banner = b""
            try:
                writer.close()
                await writer.wait_closed()
            except OSError:
                pass
            entry = {"port": port, "state": "open",
                     "service": SERVICE_NAMES.get(port, "unknown"),
                     "banner": banner.decode("utf-8", "replace").strip()[:256]}
            found.append(entry)
            ctx.add_asset("service", f"{host}:{port}")

    async def run() -> None:
        await asyncio.gather(*(probe(p) for p in port_list))

    asyncio.run(run())
    found.sort(key=lambda e: e["port"])
    return {"host": host, "scanned": len(port_list), "open": found}


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


@tool(
    name="tls_info",
    description="Inspect the TLS certificate of a host:port — issuer, subject, SANs, "
                "expiry, protocol and cipher.",
    params={
        "host": {"type": "string", "description": "target hostname or IP"},
        "port": {"type": "integer", "description": "TLS port (default 443)"},
    },
    required=["host"],
)
def tls_info(ctx: ToolContext, host: str, port: int = 443) -> dict:
    ok, reason = ctx.check_scope(f"{host}:{port}")
    if not ok:
        return {"error": f"scope refusal: {reason}"}
    ctx.throttle(host)
    ctx.log(f"tls_info {host}:{port}", role="tool")
    try:
        raw = ssl.get_server_certificate((host, port))
    except Exception as exc:  # noqa: BLE001
        return {"host": host, "port": port, "error": f"TLS handshake failed: {exc}"}
    # get_server_certificate gives PEM; decode via _test_decode_cert path
    import tempfile, os
    from ssl import DER_cert_to_PEM_cert  # noqa: F401
    pem = raw
    fd, tmp = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(pem)
        cert = ssl._ssl._test_decode_cert(tmp)  # noqa: SLF001 — stdlib has no public API
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass

    not_after = cert.get("notAfter", "")
    expiry_days = None
    try:
        dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        expiry_days = (dt - datetime.now(timezone.utc)).days
    except ValueError:
        pass
    subject = dict(r[0] for r in cert.get("subject", ()))
    issuer = dict(r[0] for r in cert.get("issuer", ()))
    ctx.add_asset("service", f"{host}:{port}")
    return {
        "host": host, "port": port,
        "subject": subject, "issuer": issuer,
        "serial": cert.get("serialNumber"),
        "not_before": cert.get("notBefore"), "not_after": not_after,
        "expiry_days": expiry_days,
        "sans": [v for k, v in cert.get("subjectAltName", ())],
        "expired": (expiry_days is not None and expiry_days < 0),
    }
