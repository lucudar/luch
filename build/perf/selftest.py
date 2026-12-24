#!/usr/bin/env python3
"""Functional positive/negative controls for the load driver, no VPN/network needed."""
import http.server
import json
import subprocess
import sys
import threading

binary = sys.argv[1]
seen = []
bad = False


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        seen.append(self.path)
        n = 16 if bad else 4194304
        self.send_response(200)
        self.send_header("Content-Length", str(n))
        self.end_headers()
        self.wfile.write(b"x" * n)

    def log_message(self, *args):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
proxy = f"http://127.0.0.1:{server.server_port}"
r = subprocess.run([binary, "-proxy", proxy, "-bytes", "8388608"], capture_output=True, text=True, check=True)
data = json.loads(r.stdout)
assert data["bytes"] == 8388608 and data["requests"] == 2
assert data["MB_per_second"] > 0 and data["seconds"] > 0
assert seen == ["http://203.0.113.80/blob?bytes=4194304"] * 2
print("PASS: 8 MiB positive control, exactly two absolute-form HTTP proxy requests")
bad = True
r = subprocess.run([binary, "-proxy", proxy, "-bytes", "1"], capture_output=True, text=True)
assert r.returncode != 0 and "invalid transfer" in r.stderr
print("PASS: short-payload negative control exits nonzero")
server.shutdown()
