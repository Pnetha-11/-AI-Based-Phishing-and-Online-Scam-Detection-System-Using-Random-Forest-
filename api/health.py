"""GET /api/health — model availability probe."""
from http.server import BaseHTTPRequestHandler
import json

from api._cors import cors_headers, handle_options
from api._engine import health


class handler(BaseHTTPRequestHandler):
    def do_OPTIONS(self):
        handle_options(self)

    def do_GET(self):
        body = json.dumps(health()).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        cors_headers(self)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass
