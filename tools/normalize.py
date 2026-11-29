"""
One cleaning stage for collected items, run inside every agent's score_and_filter, so live runs and replays of
old fixtures get the same, current rules (lab result-018: a replay kept a fixed-at-collection bug).

The rules are about the kind of field, never about a particular company:
  site     a victim / company website must parse as a host and must not be the host of the item's own source
           page (a ransomware.live record's "url" is its own post page, not the victim's site).
  name     victim / entity / group: HTML entities decoded, URLs removed, whitespace collapsed, a trailing EDGAR
           state segment ("KAVILCO INC/WA/") dropped, length capped. Group names are upper case.
A changed field keeps its original value in raw_<field>, so evidence and debugging still see what was
collected. normalize_item is idempotent and never empties a name that had letters.
"""

import html
import re
import urllib.parse

from redact import mask_item

NAME_FIELDS = ("victim", "entity", "group")
MAX_NAME = 160
_URL = re.compile(r"\bhttps?://\S+|\bwww\.\S+", re.I)
_EDGAR_STATE = re.compile(r"\s*/[A-Z]{2}/\s*$")
_WS = re.compile(r"\s+")


def host_of(value: str) -> str:
    value = str(value or "").strip()
    if not value:
        return ""
    return (urllib.parse.urlparse(value if "://" in value else f"//{value}").hostname or "").lower()


def _same_site(a: str, b: str) -> bool:
    a, b = a.removeprefix("www."), b.removeprefix("www.")
    return bool(a and b) and (a == b or a.endswith("." + b) or b.endswith("." + a))


def clean_site(value, source_url: str = "") -> str:
    """The value when it is a real site that is not the source's own page; else empty."""
    host = host_of(value)
    if not host or "." not in host or _same_site(host, host_of(source_url)):
        return ""
    return str(value).strip()


def clean_name(value, upper: bool = False) -> str:
    raw = str(value or "")
    name = _WS.sub(" ", _URL.sub(" ", html.unescape(raw))).strip(" -|,;")
    name = _EDGAR_STATE.sub("", name).strip()
    if len(name) > MAX_NAME:
        name = name[:MAX_NAME].rsplit(" ", 1)[0]
    if not re.search(r"[A-Za-z0-9]", name):
        name = _WS.sub(" ", raw).strip()           # never empty a field that had content
    return name.upper() if upper else name


def _replace(text, old: str, new: str) -> str:
    return str(text).replace(old, new) if old and old != new and text else text


def normalize_item(item: dict) -> dict:
    """A cleaned copy of `item` (passwords of email:password pairs masked, tools/redact.py)."""
    out = mask_item(item)
    source = str(item.get("url") or "")
    for field in ("website", "domain"):
        if field in out and out[field]:
            cleaned = clean_site(out[field], source)
            if cleaned != out[field]:
                old = str(out[field])
                out.setdefault(f"raw_{field}", old)
                out[field] = cleaned
                summary = str(out.get("summary") or "")
                out["summary"] = re.sub(rf"\s*Domain:\s*{re.escape(old)}\s*\|?", "", summary).strip()
    for field in NAME_FIELDS:
        if out.get(field):
            old = str(out[field])
            new = clean_name(old, upper=(field == "group"))
            if new != old:
                out.setdefault(f"raw_{field}", old)
                out[field] = new
                if field != "group":                 # group names in titles are already upper case
                    out["title"] = _replace(out.get("title"), old, new)
                    out["summary"] = _replace(out.get("summary"), old, new)
    return out
