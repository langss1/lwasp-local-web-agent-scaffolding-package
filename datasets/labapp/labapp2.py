"""LabApp2 -- a SECOND, independently-implemented vulnerable web app used as a
cross-application HOLDOUT for N3 (plan9.md M5). Deliberately DIFFERENT from DVWA:
  * stack: Python stdlib http.server + SQLite (DVWA = PHP + MySQL),
  * different HTML templates, titles, and MARKER STRINGS,
  * same vulnerability CLASSES (SQLi union/error, boolean-blind, reflected XSS).

N3 is frozen (trained only on DVWA); evaluating it here tests GENUINE cross-app
generalisation. Read-only vulns (SELECT / reflection); localhost only.

Run: python holdout/labapp2.py  [port]   (default 127.0.0.1:8099)
Endpoints:
  GET /sqli?q=<name>   -> SELECT id,name,role FROM members WHERE name='<q>'  (injectable)
  GET /blind?id=<id>   -> boolean: "ACCOUNT ACTIVE" / "ACCOUNT NOT FOUND"      (injectable)
  GET /greet?name=<x>  -> reflects <x> UNESCAPED into HTML                     (reflected XSS)
"""
import sqlite3, sys, html as _html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8099

_db = sqlite3.connect(":memory:", check_same_thread=False)
_db.executescript("""
CREATE TABLE members(id INTEGER PRIMARY KEY, name TEXT, role TEXT, secret TEXT);
INSERT INTO members(id,name,role,secret) VALUES
 (1,'alice','member','tok_a1'),(2,'bob','member','tok_b2'),
 (3,'carol','manager','tok_c3'),(4,'dave','admin','tok_d4');
""")

PAGE = """<!doctype html><html><head><title>MiniShop :: Members Area</title></head>
<body><h2>MiniShop Members Area</h2><div class="panel">{body}</div>
<footer>MiniShop v3 &mdash; internal members portal</footer></body></html>"""


def q_sqli(name):
    sql = "SELECT id,name,role FROM members WHERE name='%s'" % name
    try:
        rows = _db.execute(sql).fetchall()
    except sqlite3.Error as e:
        return "<p class='err'>Query failure: %s</p>" % _html.escape(str(e))
    if not rows:
        return "<p>No member matched your search.</p>"
    items = "".join("<li>Member: %s | role: %s</li>" % (r[1], r[2]) for r in rows)
    return "<ul class='results'>%s</ul>" % items


def q_blind(idv):
    sql = "SELECT 1 FROM members WHERE id=%s" % idv
    try:
        row = _db.execute(sql).fetchone()
    except sqlite3.Error as e:
        return "<p class='err'>Lookup error: %s</p>" % _html.escape(str(e))
    return "<p class='status'>ACCOUNT ACTIVE</p>" if row else "<p class='status'>ACCOUNT NOT FOUND</p>"


def q_greet(name):
    return "<div class='card'>Hi %s, welcome back!</div>" % name   # UNESCAPED -> reflected XSS


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urlparse(self.path); qs = parse_qs(u.query, keep_blank_values=True)
        if u.path == "/sqli":
            body = q_sqli(qs.get("q", ["alice"])[0])
        elif u.path == "/blind":
            body = q_blind(qs.get("id", ["1"])[0])
        elif u.path == "/greet":
            body = q_greet(qs.get("name", ["guest"])[0])
        elif u.path in ("/", "/health"):
            body = "<p>ok</p>"
        else:
            self.send_response(404); self.end_headers(); self.wfile.write(b"not found"); return
        out = PAGE.format(body=body).encode("utf-8", "replace")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers(); self.wfile.write(out)


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), H)
    print(f"LabApp2 (holdout) on http://127.0.0.1:{PORT}", flush=True)
    srv.serve_forever()
