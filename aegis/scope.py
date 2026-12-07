"""Scope gate: which targets AEGIS is allowed to touch.

Every tool call validates its target here first (fail-closed). Patterns:
  example.com        -> the domain and all its subdomains
  *.example.com      -> subdomains of example.com
  https://app.ex.com -> URL prefix (host + path)
  10.0.0.0/8         -> CIDR
  192.168.1.5        -> exact IP
Private/loopback space requires scope.allow_private=True (local labs / test apps).
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

from .config import ScopeCfg


def host_of(target: str) -> str:
    """Extract the hostname from a URL / host / host:port / cidr string."""
    t = target.strip()
    if "://" in t:
        return (urlsplit(t).hostname or "").lower()
    if "/" in t:  # cidr
        return t.split("/", 1)[0].lower()
    if t.count(":") == 1:  # host:port (not ipv6)
        return t.split(":", 1)[0].lower()
    if t.count(":") > 1:  # bare ipv6 or [v6]:port
        return t.strip("[]").split(":")[0].lower()
    return t.lower()


def derive_scope(targets: list[str]) -> list[str]:
    """Turn targets into the narrowest sensible scope patterns.

    A URL with a path becomes a URL prefix; a bare host/IP is used as-is so
    subdomains of a domain stay in scope.
    """
    patterns: list[str] = []
    for t in targets:
        host = host_of(t)
        if not host:
            continue
        if "://" in t and t.count("/") > 2:
            patterns.append(t.rstrip("/"))  # URL prefix
        elif host not in patterns:
            patterns.append(host)
    return patterns


class Scope:
    def __init__(self, cfg: ScopeCfg, patterns: list[str] | None = None):
        self.cfg = cfg
        self.patterns = [p.strip() for p in (patterns or []) if p and p.strip()]
        self.deny = [p.strip().lower() for p in (cfg.deny or []) if p and p.strip()]

    # ---------- helpers ----------
    @staticmethod
    def _is_private_ip(host: str) -> bool:
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return False
        return bool(ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved)

    @staticmethod
    def _ip_literals(host: str) -> list[ipaddress._BaseAddress]:
        try:
            return [ipaddress.ip_address(host)]
        except ValueError:
            pass
        try:
            return list(socket.getaddrinfo(host, None))
        except OSError:
            return []

    def _resolved_ips(self, host: str) -> list[str]:
        try:
            infos = socket.getaddrinfo(host, None)
        except OSError:
            return []
        out = []
        for info in infos:
            addr = info[4][0]
            if addr not in out:
                out.append(addr)
        return out

    def _pattern_hits(self, host: str, url: str) -> bool:
        for pat in self.patterns:
            p = pat.lower()
            if p.startswith(("http://", "https://")):
                if url and url.startswith(p):
                    return True
                continue
            if "/" in p:  # cidr
                try:
                    net = ipaddress.ip_network(p, strict=False)
                    if host and ipaddress.ip_address(host) in net:
                        return True
                except ValueError:
                    pass
                continue
            if p.startswith("*."):
                base = p[2:]
                if host == base or host.endswith("." + base):
                    return True
                continue
            if host == p or host.endswith("." + p):
                return True
        return False

    # ---------- decision ----------
    def allows(self, target: str, resolve: bool = True) -> tuple[bool, str]:
        """Return (allowed, reason). Fail-closed: any doubt refuses."""
        url = target.strip() if "://" in target else ""
        host = host_of(target)
        if not host:
            return False, f"cannot parse host from target {target!r}"

        # 1) deny list always wins
        for pat in self.deny:
            if host == pat or host.endswith("." + pat) or (url and url.startswith(pat)):
                return False, f"{host} matches deny pattern {pat!r}"

        # 2) private space needs allow_private
        ips: list[str] = []
        try:
            ipaddress.ip_address(host)
            ips = [host]
        except ValueError:
            if resolve:
                ips = self._resolved_ips(host)
        if ips and any(self._is_private_ip(i) for i in ips) and not self.cfg.allow_private:
            return False, f"{host} resolves to private/loopback space but scope.allow_private=false"

        # 3) explicit scope patterns
        if self.patterns:
            hit_host = any(self._pattern_hits(h, "") for h in [host, *ips])
            hit_url = self._pattern_hits(host, url) if url else False
            if not (hit_host or hit_url):
                return False, f"{host} is outside declared scope {self.patterns}"

        # 4) empty scope + public host => allowed (single-target runs)
        return True, "in scope"
