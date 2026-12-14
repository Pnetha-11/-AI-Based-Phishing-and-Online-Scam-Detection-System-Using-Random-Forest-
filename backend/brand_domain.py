"""Brand-domain consistency engine.

Detects look-alike domains and brand/domain mismatches. HTTPS alone is never
treated as proof of legitimacy.
"""
from __future__ import annotations

import re
import unicodedata
from typing import Any
from urllib.parse import urlparse

import config

_BRAND_ALIASES = {brand: [brand] for brand in config.LEGITIMATE_BRANDS}

def _normalize_domain(domain: str) -> str:
    """Normalize unicode characters (homoglyphs) to ASCII base."""
    return unicodedata.normalize('NFKC', domain)

def _is_homoglyph_attack(domain: str) -> bool:
    """Detect potential homoglyph attack."""
    normalized = _normalize_domain(domain)
    # If the domain changes after NFKC normalization, it likely contains
    # characters that can be homoglyphs.
    return normalized != domain

def _is_typosquat(domain: str, brand: str) -> bool:
    """Heuristic for common typosquatting (e.g. swap adjacent letters)."""
    # Simple example: swap adjacent chars in brand
    for i in range(len(brand) - 1):
        swapped = brand[:i] + brand[i+1] + brand[i] + brand[i+2:]
        if swapped in domain:
            return True
    return False

def _registered_domain(host: str) -> str:
    """Very small heuristic: last two labels."""
    labels = host.split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else host

def _is_lookalike(brand: str, domain: str) -> bool:
    """True if the domain contains the brand name but is not a legit domain."""
    legit = set(config.LEGITIMATE_BRANDS.get(brand, []))
    if domain in legit or _registered_domain(domain) in legit:
        return False
    # brand token embedded in a non-legit domain (e.g. paypal-secure.tk)
    return brand in domain.lower() or _is_homoglyph_attack(domain) or _is_typosquat(domain, brand)


def analyze_brands(text: str) -> list[dict[str, Any]]:
    """Return brand-impersonation findings for a message or URL string."""
    findings: list[dict[str, Any]] = []
    text_l = (text or "").lower()

    domains = re.findall(r"https?://([^/\s]+)|www\.([^/\s]+)", text_l)
    hosts = [a or b for a, b in domains]

    for brand in config.LEGITIMATE_BRANDS:
        if brand in text_l:
            for host in hosts:
                if _is_lookalike(brand, host):
                    findings.append({
                        "name": f"Possible {brand} impersonation",
                        "description": f"Message references '{brand}' but links to '{host}', "
                                       f"which is not an official {brand} domain.",
                        "severity": "high",
                        "evidence": host,
                    })
    return findings