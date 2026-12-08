"""The notes service (INF 345, Checkpoint 2): GET /, /healthz, /notes and /metrics.

It keeps the contract: scripts/run.sh starts it, it listens on $PORT (8080 if unset),
GET /healthz answers 200, and GET /metrics serves Prometheus metrics (M6).
"""
import json
import os
import signal
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest

NOTES = ["alpha", "beta", "gamma"]

REQUESTS = Counter("http_requests_total", "Requests served, by method, route and status code.",
                   ["method", "route", "code"])
DURATION = Histogram("http_request_duration_seconds", "Time to answer a request, in seconds.",
                     ["method", "route"])
# The route label comes from this small, fixed set. Any other path is "unmatched".
ROUTES = {"/", "/healthz", "/notes", "/metrics"}

# One series written by hand: the exposition format is plain text.
BUILD_INFO = (b"# HELP notes_build_info The version of the notes service that is running.\n"
              b"# TYPE notes_build_info gauge\n"
              b'notes_build_info{version="1.4.2"} 1\n')


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        start = time.perf_counter()
        if self.path == "/healthz":
            code, body, ctype = 200, b"ok", "text/plain"
        elif self.path == "/":
            greeting = os.environ.get("GREETING", "hello")
            code, body, ctype = 200, f"{greeting} from the notes service".encode(), "text/plain"
        elif self.path == "/notes":
            code, body, ctype = 200, str(len(NOTES)).encode(), "text/plain"
        elif self.path == "/metrics":
            code, body, ctype = 200, generate_latest() + BUILD_INFO, CONTENT_TYPE_LATEST
            REQUESTS.labels("GET", "/metrics", "200").inc()
        else:
            code, body, ctype = 404, b"not found", "text/plain"
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        seconds = time.perf_counter() - start
        route = self.path if self.path in ROUTES else "unmatched"
        DURATION.labels("GET", route).observe(seconds)
        print(json.dumps({"level": "info", "msg": "request", "method": "GET", "route": route,
                          "status": code, "duration_s": round(seconds, 4)}), flush=True)

    def log_message(self, *args):
        pass                       # the JSON line above replaces the default access log


def make_server(port):
    return HTTPServer(("0.0.0.0", port), Handler)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda signum, frame: sys.exit(0))
    srv = make_server(int(os.environ.get("PORT", "8080")))
    host, port = srv.server_address[:2]
    print(json.dumps({"level": "info", "msg": f"notes service listening on {host}:{port}"}),
          flush=True)
    srv.serve_forever()
