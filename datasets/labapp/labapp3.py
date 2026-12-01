"""LabApp3 — THIRD independently-built vulnerable app (plan10 M2 multi-app transfer).
Different again from DVWA & LabApp2: different stack flavour, HTML, and MARKERS
("Title:.. by ..", "ACCESS GRANTED/DENIED", "DB fault:"). Same vuln classes.
Used to validate multi-app training (train DVWA+LabApp2 → test LabApp3).
Run: python holdout/labapp3.py [port]   (default 127.0.0.1:8100)"""
import sqlite3, sys, html as _h
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8100
_db = sqlite3.connect(":memory:", check_same_thread=False)
_db.executescript("""
CREATE TABLE books(id INTEGER PRIMARY KEY, title TEXT, author TEXT);
INSERT INTO books(id,title,author) VALUES
 (1,'Dune','Herbert'),(2,'Neuromancer','Gibson'),(3,'Snow Crash','Stephenson'),(4,'Hyperion','Simmons');
""")
PAGE = "<!doctype html><html><head><title>BookVault Catalog</title></head><body><h3>BookVault</h3><div id=out>{b}</div><hr><small>BookVault internal catalog service</small></body></html>"


def find(title):
    try:
        rows = _db.execute("SELECT id,title,author FROM books WHERE title='%s'" % title).fetchall()
    except sqlite3.Error as e:
        return "<p>DB fault: %s</p>" % _h.escape(str(e))
    if not rows:
        return "<p>No records.</p>"
    return "".join("<div>Title: %s by %s</div>" % (r[1], r[2]) for r in rows)


def auth(uid):
    try:
        row = _db.execute("SELECT 1 FROM books WHERE id=%s" % uid).fetchone()
    except sqlite3.Error as e:
        return "<p>Auth fault: %s</p>" % _h.escape(str(e))
    return "<p>ACCESS GRANTED</p>" if row else "<p>ACCESS DENIED</p>"


def echo(msg):
    return "<p>You said: %s</p>" % msg      # UNESCAPED -> reflected XSS


class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        u = urlparse(self.path); q = parse_qs(u.query, keep_blank_values=True)
        if u.path == "/find": b = find(q.get("title", ["Dune"])[0])
        elif u.path == "/auth": b = auth(q.get("uid", ["1"])[0])
        elif u.path == "/echo": b = echo(q.get("msg", ["hi"])[0])
        elif u.path in ("/", "/health"): b = "<p>ok</p>"
        else:
            self.send_response(404); self.end_headers(); self.wfile.write(b"nf"); return
        out = PAGE.format(b=b).encode("utf-8", "replace")
        self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)


if __name__ == "__main__":
    print(f"LabApp3 on http://127.0.0.1:{PORT}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
