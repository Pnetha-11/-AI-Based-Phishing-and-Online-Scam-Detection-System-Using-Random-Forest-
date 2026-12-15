"""Scan history API.

File-based routing means only /api/history lands here, so sub-paths
(/api/history/123, /api/history/stats) are matched on method + query params:
  GET    /api/history                      -> list (filters via query string)
  GET    /api/history?stats=1              -> aggregate stats
  GET    /api/history?scan_id=123          -> full detail for one scan
  DELETE /api/history?scan_id=123          -> delete one scan
"""
from http.server import BaseHTTPRequestHandler
import json
import urllib.parse

from api._cors import cors_headers, handle_options
from api._engine import (
    get_history_payload,
    get_scan_detail_payload,
    get_stats_payload,
    delete_scan_payload,
)


def _flatten(query: dict) -> dict:
    return {k: v[0] if len(v) == 1 else v for k, v in query.items()}


class handler(BaseHTTPRequestHandler):
    def do_OPTIONS(self):
        handle_options(self)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        payload = _flatten(urllib.parse.parse_qs(parsed.query))
        try:
            if payload.get("stats"):
                status, body = get_stats_payload()
            elif payload.get("scan_id"):
                status, body = get_scan_detail_payload(payload)
            else:
                status, body = get_history_payload(payload)
        except Exception as exc:
            status, body = 500, {"error": f"History query failed: {exc}"}
        data = json.dumps(body, default=str).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        cors_headers(self)
        self.end_headers()
        self.wfile.write(data)

    def do_DELETE(self):
        parsed = urllib.parse.urlparse(self.path)
        payload = _flatten(urllib.parse.parse_qs(parsed.query))
        try:
            status, body = delete_scan_payload(payload)
        except Exception as exc:
            status, body = 500, {"error": f"Delete failed: {exc}"}
        data = json.dumps(body, default=str).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass
