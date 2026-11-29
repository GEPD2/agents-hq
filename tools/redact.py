"""
Passwords from leaked `email:password` pairs never leave the evidence capture.

Dark web text can hold combo lists. The evidence copy (reports/evidence/<run_id>/capture.jsonl) keeps the
text exactly as collected, because its hashes, the RFC 3161 token and the custody chain depend on every
byte. Every other copy masks the password and keeps the address, so analysis can still say which domains
are affected:

    alice@example.com:Secr3t!pass   ->   alice@example.com:****

Applied at each place text leaves the collector: fixtures, normalised items (what the model and the report
see), the extract_iocs observation, the composed report, agent console logs, event log fields and
knowledge-base / threat-actor writes. mask_credentials is idempotent ("****" is shorter than a password
the pattern accepts).
"""

import re

MASK = "****"
# address, a separator (: ; |), then the secret: at least 6 non-space characters
CRED_RE = re.compile(r"(\b[a-zA-Z0-9._%+-]{3,}@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(\s*[:;|]\s*)\S{6,}")


def mask_credentials(text):
    """The text with every password of an email:password pair replaced by ****; non-strings unchanged."""
    if not isinstance(text, str) or "@" not in text:
        return text
    return CRED_RE.sub(lambda m: m.group(1) + m.group(2) + MASK, text)


def mask_item(item: dict) -> dict:
    """A copy of a collected item with every string field (and strings in lists) masked."""
    out = {}
    for k, v in item.items():
        if isinstance(v, str):
            out[k] = mask_credentials(v)
        elif isinstance(v, list):
            out[k] = [mask_credentials(x) for x in v]
        elif isinstance(v, dict):
            out[k] = mask_item(v)
        else:
            out[k] = v
    return out
