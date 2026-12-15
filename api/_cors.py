"""Shared CORS helpers for the Vercel Python handlers.

The static UI normally runs same-origin, but when index.html is opened as a
local file or in a sandboxed preview it calls the live API cross-origin.
JSON POSTs trigger a preflight (OPTIONS), which BaseHTTPRequestHandler
answers with 501 unless handled — so every handler must implement do_OPTIONS
and emit permissive CORS headers. The API is public/read-mostly with no
credentials, so "*" is appropriate here.
"""
from __future__ import annotations


def cors_headers(handler) -> None:
    handler.send_header("Access-Control-Allow-Origin", "*")
    handler.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
    handler.send_header("Access-Control-Allow-Headers", "Content-Type")
    handler.send_header("Access-Control-Max-Age", "86400")


def handle_options(handler) -> None:
    handler.send_response(204)
    cors_headers(handler)
    handler.send_header("Content-Length", "0")
    handler.end_headers()
