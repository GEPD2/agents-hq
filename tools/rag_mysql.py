"""
Shared MySQL-backed RAG module for all AGENTS-HQ agents.
Single RAG layer for every agent (ChromaDB was removed in 2026-11).

Usage in any agent:
    import sys, os
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'tools'))
    from rag_mysql import rag_lookup, rag_ingest, rag_ingest_threat_actor
"""

import os
import json
import uuid
import re
from datetime import datetime

try:
    import pymysql
    import pymysql.cursors
    _HAS_PYMYSQL = True
except ImportError:
    _HAS_PYMYSQL = False

_HOST = os.environ.get("MYSQL_HOST", "localhost")
_PORT = int(os.environ.get("MYSQL_PORT", "3306"))
_DB   = os.environ.get("MYSQL_DATABASE", "agents_hq")
_USER = os.environ.get("MYSQL_USER", "agents")
_PASS = os.environ.get("MYSQL_PASSWORD", "")


def _conn():
    return pymysql.connect(
        host=_HOST, port=_PORT,
        user=_USER, password=_PASS,
        database=_DB, charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
        connect_timeout=5,
    )


def _day(ts) -> str:
    """YYYY-MM-DD of a stored document, or 'unknown date'."""
    try:
        return ts.strftime("%Y-%m-%d")
    except AttributeError:
        return str(ts)[:10] if ts else "unknown date"


def rag_lookup(query: str, n_results: int = 3) -> str:
    """Keyword fulltext search across all documents. Returns formatted context, or a miss notice that does not call the subject new."""
    if not _HAS_PYMYSQL:
        return "[RAG_LOOKUP] Error: pymysql not installed"
    try:
        with _conn() as c:
            with c.cursor() as cur:
                cur.execute("""
                    SELECT content, source, doc_timestamp
                    FROM documents
                    WHERE MATCH(content) AGAINST (%s IN BOOLEAN MODE)
                    ORDER BY MATCH(content) AGAINST (%s IN BOOLEAN MODE) DESC
                    LIMIT %s
                """, (query, query, n_results))
                rows = cur.fetchall()
        if not rows:
            # a miss says only that no notes were stored yet; "new intelligence" here made the model call
            # known groups and companies "new threats" (lab validation 2026-11-28)
            return ("[RAG_LOOKUP] Not in knowledge base: no earlier notes stored. This does not mean the "
                    "subject is new; judge it from today's items only.")
        # The stored date marks these as earlier knowledge, so the model does not report an old victim or
        # incident as today's (lab audit 2026-11-28).
        snippets = [f"[{r['source']}, stored {_day(r.get('doc_timestamp'))}: earlier knowledge, not today's items]\n"
                    f"{r['content'][:600]}" for r in rows]
        return "[RAG_LOOKUP] Known context:\n" + "\n---\n".join(snippets)
    except Exception as e:
        return f"[RAG_LOOKUP] Error: {e}"


def rag_ingest(text: str, source: str, doc_id: str | None = None,
               collection: str = "security_docs") -> str:
    """Store text in MySQL documents table, chunked for fulltext search."""
    from redact import mask_credentials
    text = mask_credentials(text)
    if not _HAS_PYMYSQL:
        return "[RAG_INGEST] Error: pymysql not installed"
    try:
        ts  = datetime.utcnow()
        uid = uuid.uuid4().hex[:8]
        chunks, start, i = [], 0, 0
        while start < len(text):
            base = doc_id or f"{source}_{ts.strftime('%Y%m%d_%H%M%S')}_{uid}"
            chunk_id = base if (doc_id and len(text) <= 800) else f"{base}_{i}"
            chunks.append((chunk_id, collection, text[start:start + 800], source, ts,
                           json.dumps({"source": source, "timestamp": ts.isoformat()})))
            start += 650
            i += 1
        with _conn() as c:
            with c.cursor() as cur:
                cur.executemany("""
                    INSERT INTO documents (id, collection, content, source, doc_timestamp, metadata)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    ON DUPLICATE KEY UPDATE
                        content=VALUES(content), doc_timestamp=VALUES(doc_timestamp)
                """, chunks)
            c.commit()
        return f"[RAG_INGEST] Stored {len(chunks)} chunk(s) from {source}"
    except Exception as e:
        return f"[RAG_INGEST] Error: {e}"


def rag_ingest_threat_actor(name: str, data: str) -> str:
    """Upsert a threat actor profile into the threat_actors table."""
    from redact import mask_credentials
    data = mask_credentials(data)
    if not _HAS_PYMYSQL:
        return "[UPDATE_TA] Error: pymysql not installed"
    try:
        name = name.strip().upper()   # one spelling per group (existing rows are upper case)
        actor_id = "ta_" + re.sub(r'[^a-z0-9]', '_', name.lower().strip())
        ts = datetime.utcnow()
        content = f"# Threat Actor Profile: {name}\nLast updated: {ts.strftime('%Y-%m-%d %H:%M UTC')}\n\n{data.strip()}"
        with _conn() as c:
            with c.cursor() as cur:
                cur.execute("""
                    INSERT INTO threat_actors (id, name, content, last_updated, metadata)
                    VALUES (%s, %s, %s, %s, %s)
                    ON DUPLICATE KEY UPDATE
                        content=VALUES(content), last_updated=VALUES(last_updated)
                """, (actor_id, name, content, ts, json.dumps({"group_name": name})))
            c.commit()
        return f"[UPDATE_TA] Upserted profile for {name}"
    except Exception as e:
        return f"[UPDATE_TA] Error: {e}"


def lookup_many(terms: list[str], n_results: int = 1) -> str:
    """One knowledge-base lookup per name, as one observation (agents 08/09/10 run it before the model starts)."""
    parts = []
    for k, t in enumerate(terms):
        res = rag_lookup(t, n_results=n_results)
        if k == 0 and res.startswith("[RAG_LOOKUP] Error"):
            # the database is down for all of them: one failed connection, not one per term
            parts = [f"- {x}: lookup unavailable" for x in terms]
            break
        if "Not in knowledge base" in res:
            parts.append(f"- {t}: no earlier notes (not a sign that it is new)")
        elif res.startswith("[RAG_LOOKUP] Error"):
            parts.append(f"- {t}: lookup unavailable")
        else:
            parts.append(f"- {t}: " + res.split(":\n", 1)[-1][:300])
    return f"[RAG_LOOKUP] {len(terms)} names checked:\n" + "\n".join(parts)


def record_actor_facts(name: str, facts: dict, content: str) -> str:
    """Platform-derived facts for a group: creates the profile row when missing (content = the facts), and on an
    existing row only refreshes metadata.facts, so the model's own notes in `content` are kept."""
    if not _HAS_PYMYSQL:
        return "[ACTOR_FACTS] Error: pymysql not installed"
    try:
        name = name.strip().upper()
        actor_id = "ta_" + re.sub(r'[^a-z0-9]', '_', name.lower())
        ts = datetime.utcnow()
        meta = json.dumps({"group_name": name, "facts": facts, "facts_updated": ts.strftime('%Y-%m-%dT%H:%M:%SZ')})
        with _conn() as c:
            with c.cursor() as cur:
                cur.execute("""
                    INSERT INTO threat_actors (id, name, content, last_updated, metadata)
                    VALUES (%s, %s, %s, %s, %s)
                    ON DUPLICATE KEY UPDATE
                        last_updated=VALUES(last_updated),
                        metadata=JSON_SET(COALESCE(metadata, JSON_OBJECT()),
                                          '$.facts', CAST(%s AS JSON), '$.facts_updated', %s)
                """, (actor_id, name, f"# Threat Actor Profile: {name}\n\n{content}", ts, meta,
                      json.dumps(facts), ts.strftime('%Y-%m-%dT%H:%M:%SZ')))
            c.commit()
        return f"[ACTOR_FACTS] {name}"
    except Exception as e:
        return f"[ACTOR_FACTS] Error: {e}"


def set_threat_actor_techniques(name: str, techniques: list[dict]) -> bool:
    """Store ATT&CK techniques in the profile's metadata (content is left to the LLM profile).
    Only updates an existing profile row. techniques: [{"id", "name", "source", "confidence"}]."""
    if not _HAS_PYMYSQL or not techniques:
        return False
    try:
        actor_id = "ta_" + re.sub(r'[^a-z0-9]', '_', name.lower().strip())
        with _conn() as c:
            with c.cursor() as cur:
                cur.execute("""
                    UPDATE threat_actors
                    SET metadata = JSON_SET(COALESCE(metadata, JSON_OBJECT()),
                                            '$.attack_techniques', CAST(%s AS JSON),
                                            '$.attack_updated', %s)
                    WHERE id = %s
                """, (json.dumps(techniques), datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ'), actor_id))
                changed = cur.rowcount
            c.commit()
        return changed > 0
    except Exception:
        return False
