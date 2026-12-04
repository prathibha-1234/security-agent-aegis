"""Deliberately vulnerable local test application for AEGIS demos/tests.

FOR AUTHORIZED TESTING ONLY. Binds to 127.0.0.1 by default — do not expose it.
Run:  python examples/vulnerable_app.py 8099
Then: python -m aegis run --target http://127.0.0.1:8099 --allow-private --mock --report report.md

It intentionally implements: reflected XSS, error-based SQLi signal, open redirect,
unauthenticated /admin, exposed /.env and /.git/HEAD, missing security headers,
and weak session cookies — so an agent has real, safe evidence to find locally.
"""
from __future__ import annotations

import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

HTML_ROOT = """<!doctype html><html><head><title>VulnShop</title></head>
<body><h1>VulnShop demo</h1>
<ul>
<li><a href="/search?q=hello">Search</a></li>
<li><a href="/login?user=guest">Login</a></li>
<li><a href="/admin">Admin panel</a></li>
<li><a href="/redirect?url=/home">Redirect</a></li>
<li><a href="/api/users?id=1">Users API</a></li>
</ul></body></html>"""


class VulnerableHandler(BaseHTTPRequestHandler):
    server_version = "VulnShop/0.9 (demo)"
    sys_version = ""

    def log_message(self, fmt: str, *args) -> None:  # keep test output quiet
        pass

    def _send(self, status: int, body: str, ctype: str = "text/html; charset=utf-8",
              headers: dict | None = None) -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        # Intentionally NO HSTS / CSP / X-Content-Type-Options / X-Frame-Options
        self.send_header("Server", "VulnShop/0.9 (Apache/2.4.49)")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        parts = urlsplit(self.path)
        path = parts.path.rstrip("/") or "/"
        q = parse_qs(parts.query, keep_blank_values=True)
        first = lambda name, default="": (q.get(name) or [default])[0]  # noqa: E731

        if path == "/":
            self._send(200, HTML_ROOT, headers={"Set-Cookie": "session=guest123; Path=/"})
        elif path == "/search":
            value = first("q")
            # VULNERABLE: unencoded reflection
            self._send(200, f"<!doctype html><html><body><h2>Results for: {value}</h2>"
                            "<p>Nothing found.</p></body></html>")
        elif path == "/login":
            user = first("user")
            if "'" in user or '"' in user:
                # VULNERABLE: database error disclosure
                self._send(500, "<html><body><h2>Internal error</h2><pre>"
                                'sqlite3.OperationalError: unrecognized token: "\'" near "SELECT * '
                                'FROM users WHERE user = \'"\'\n'
                                "you have an error in your SQL syntax near user = '''\n"
                                "</pre></body></html>")
            else:
                self._send(200, f"<html><body>Hello, {user}!"
                                "</body></html>",
                           headers={"Set-Cookie": "session=guest123; Path=/"})
        elif path == "/redirect":
            target = first("url")
            # VULNERABLE: arbitrary redirect target
            self._send(302, f"<html><body>Redirecting to {target}</body></html>",
                       headers={"Location": target})
        elif path == "/admin":
            self._send(200, "<html><body><h1>Admin dashboard</h1>"
                            "<p>All users and settings (no authentication).</p></body></html>")
        elif path == "/.env":
            self._send(200, "APP_ENV=local\nDB_PASSWORD=demo-not-a-real-secret\n"
                            "API_KEY=deadbeef\n", ctype="text/plain")
        elif path == "/.git/HEAD":
            self._send(200, "ref: refs/heads/main\n", ctype="text/plain")
        elif path == "/backup.zip":
            self._send(200, "PK\x03\x04fake-backup-archive", ctype="application/zip")
        elif path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /admin\nDisallow: /backup.zip\n"
                            "Sitemap: http://127.0.0.1/sitemap.xml\n", ctype="text/plain")
        elif path == "/sitemap.xml":
            self._send(200, '<?xml version="1.0"?><urlset><url><loc>/</loc></url>'
                            '<url><loc>/search?q=hello</loc></url></urlset>',
                       ctype="application/xml")
        elif path == "/api/users":
            self._send(200, '{"id": 1, "name": "demo"}', ctype="application/json")
        elif "/health" in path:
            self._send(200, "OK", ctype="text/plain")
        else:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    server = ThreadingHTTPServer(("127.0.0.1", port), VulnerableHandler)
    print(f"VulnShop demo listening on http://127.0.0.1:{port}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
