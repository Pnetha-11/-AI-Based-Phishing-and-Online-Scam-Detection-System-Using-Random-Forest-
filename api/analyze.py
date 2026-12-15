"""POST /api/analyze — {url} or {text} -> risk score + evidence."""
from http.server import BaseHTTPRequestHandler
import json

from api._cors import cors_headers, handle_options
from api._engine import analyze_payload


class handler(BaseHTTPRequestHandler):
    def do_OPTIONS(self):
        handle_options(self)

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        raw = self.rfile.read(length) if length > 0 else b""
        try:
            payload = json.loads(raw.decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError):
            payload = {}
        try:
            status, body = analyze_payload(payload)
        except Exception as exc:  # keep the function from 500-ing opaque
            status, body = 500, {"error": f"Analysis failed: {exc}"}
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        cors_headers(self)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        data = json.dumps({"error": "Use POST with JSON {\"url\": \"...\"} or {\"text\": \"...\"}."}).encode()
        self.send_response(405)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass
