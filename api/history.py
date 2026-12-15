"""GET /api/history — scan history with filters."""
from http.server import BaseHTTPRequestHandler
import json
import urllib.parse

from api._engine import get_history_payload, get_scan_detail_payload, get_stats_payload, delete_scan_payload


class handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        # Flatten single-value lists
        payload = {k: v[0] if len(v) == 1 else v for k, v in query.items()}

        path_parts = [p for p in parsed.path.split("/") if p]
        # /api/history -> list, /api/history/<id> -> detail, /api/history/stats -> stats
        try:
            if len(path_parts) == 2:  # /api/history
                status, body = get_history_payload(payload)
            elif len(path_parts) == 3 and path_parts[2].isdigit():  # /api/history/123
                payload["scan_id"] = path_parts[2]
                status, body = get_scan_detail_payload(payload)
            elif len(path_parts) == 3 and path_parts[2] == "stats":  # /api/history/stats
                status, body = get_stats_payload()
            else:
                status, body = 404, {"error": "Not found"}
        except Exception as exc:
            status, body = 500, {"error": f"History query failed: {exc}"}

        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_DELETE(self):
        parsed = urllib.parse.urlparse(self.path)
        path_parts = [p for p in parsed.path.split("/") if p]
        if len(path_parts) == 3 and path_parts[2].isdigit():
            payload = {"scan_id": path_parts[2]}
            try:
                status, body = delete_scan_payload(payload)
            except Exception as exc:
                status, body = 500, {"error": f"Delete failed: {exc}"}
        else:
            status, body = 400, {"error": "Use DELETE /api/history/<scan_id>"}
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass