"""URL feature extraction and structural analysis.

Pure parsing only. Submitted URLs are NEVER visited, resolved or executed.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

import config

_SUSPICIOUS_KEYWORDS = [
    "login", "verify", "secure", "account", "update", "confirm", "password",
    "bank", "paypal", "signin", "webscr", "billing", "invoice", "free",
    "gift", "bonus", "reward", "winner", "otp", "wallet", "crypto",
]
_IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_SHORTENERS = {"bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly", "rb.gy"}


def extract_url_features(url: str) -> dict[str, Any]:
    """Return a dict of structural features for a URL (no network access)."""
    url = url.strip()
    parsed = urlparse(url)
    host = parsed.hostname or ""
    path = parsed.path or ""

    special_chars = len(re.findall(r"[^A-Za-z0-9]", url))
    hyphen_count = host.count("-")
    subdomains = host[:-len(parsed.netloc.split(':')[0])].count(".") if host else 0
    # subdomain count = labels before the registered domain minus www
    labels = host.split(".") if host else []
    subdomains = max(len(labels) - 2, 0) if len(labels) >= 2 else 0

    keyword_hits = [k for k in _SUSPICIOUS_KEYWORDS if k in url.lower()]

    return {
        "url": url,
        "url_length": len(url),
        "domain_length": len(host),
        "https": parsed.scheme == "https",
        "ip_address": bool(_IP_RE.match(host)),
        "subdomain_count": subdomains,
        "special_character_count": special_chars,
        "suspicious_keyword_count": len(keyword_hits),
        "suspicious_keywords": keyword_hits,
        "hyphen_count": hyphen_count,
        "has_at_symbol": "@" in url,
        "is_shortened": host in _SHORTENERS,
        "suspicious_tld": any(host.endswith(tld) for tld in config.SUSPICIOUS_TLDS),
        "host": host,
        "path": path,
    }


def url_red_flags(f: dict[str, Any]) -> list[dict[str, Any]]:
    """Derive explainable red flags from URL features."""
    flags: list[dict[str, Any]] = []

    def add(name, desc, sev):
        flags.append({"name": name, "description": desc, "severity": sev})

    if f["ip_address"]:
        add("IP-address host", "Uses a raw IP address instead of a domain name.", "high")
    if not f["https"]:
        add("No HTTPS", "Connection is not encrypted (no SSL/TLS).", "medium")
    if f["has_at_symbol"]:
        add("'@' in URL", "The '@' symbol can disguise the real destination.", "high")
    if f["is_shortened"]:
        add("Shortened URL", "URL shortener hides the true destination.", "medium")
    if f["subdomain_count"] >= 3:
        add("Many subdomains", f"{f['subdomain_count']} subdomain levels detected.", "medium")
    if f["suspicious_keyword_count"] >= 2:
        add("Suspicious keywords", "Contains: " + ", ".join(f["suspicious_keywords"][:5]), "medium")
    if f["hyphen_count"] >= 2:
        add("Multiple hyphens", "Host contains several hyphens, common in look-alikes.", "low")
    if f["suspicious_tld"]:
        add("High-risk TLD", "Uses a TLD frequently abused by attackers.", "medium")
    if f["url_length"] >= 75:
        add("Long URL", "Unusually long URL can obscure malicious paths.", "low")
    return flags


def url_trust_signals(f: dict[str, Any]) -> list[dict[str, Any]]:
    signals: list[dict[str, Any]] = []
    if f["https"]:
        signals.append({"name": "HTTPS enabled", "description": "Encrypted connection in use."})
    if not f["ip_address"] and f["host"]:
        signals.append({"name": "Named domain", "description": "Uses a readable domain name."})
    if f["subdomain_count"] <= 1:
        signals.append({"name": "Simple structure", "description": "Few or no subdomains."})
    return signals