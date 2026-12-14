"""Social engineering signal detection."""
from __future__ import annotations

import re
from typing import Any

_SIGNALS = [
    ("Urgency", re.compile(r"\b(urgent|immediately|asap|now|quick|hurry|last chance|expires?|limited time)\b", re.I),
     "Pressures the target to act fast."),
    ("Fear / threat", re.compile(r"\b(suspend|blocked|deactivat|legal action|penalty|fine|arrest|terminat)\b", re.I),
     "Uses fear or threats to force compliance."),
    ("Financial pressure", re.compile(r"\b(pay|transfer|deposit|refund|fee|charges|invoice|due)\b", re.I),
     "Applies financial pressure or requests money."),
    ("Credential request", re.compile(r"\b(otp|password|pin|cvv|verify your account|confirm your identity)\b", re.I),
     "Tries to harvest credentials or OTPs."),
    ("Prize manipulation", re.compile(r"\b(you (have )?won|winner|lottery|prize|reward|claim your)\b", re.I),
     "Dangles an unsolicited reward."),
    ("Authority impersonation", re.compile(r"\b(bank|police|income tax|government|official|support team|security team)\b", re.I),
     "Claims authority to appear legitimate."),
]


def detect_social_engineering(text: str) -> list[dict[str, Any]]:
    """Return the social-engineering indicators present in the text."""
    found: list[dict[str, Any]] = []
    seen: set[str] = set()
    for name, pattern, desc in _SIGNALS:
        m = pattern.search(text or "")
        if m and name not in seen:
            seen.add(name)
            found.append({"name": name, "description": desc, "evidence": m.group(0)})
    return found