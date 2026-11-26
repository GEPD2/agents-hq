#!/usr/bin/env python3
"""
AGENTS-HQ - Agent-03 RAG
ingest.py - Ingest TXT/MD security documents into the MySQL knowledge base

Usage:
    python3 ingest.py <file_or_directory>
    python3 ingest.py ~/docs/cve-2024-1234.txt
    python3 ingest.py ~/docs/              (all .txt/.md in the folder)
    python3 ingest.py --list .             (documents already stored)

Rows go to the `documents` table (collection security_docs by default), the same
store every agent reads through tools/rag_mysql.py. Re-ingesting a file updates its rows.
"""

import argparse
import hashlib
import json
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from rag_mysql import _conn  # noqa: E402

COLLECTION_NAME = "security_docs"
CHUNK_SIZE      = 800
CHUNK_OVERLAP   = 150
SUPPORTED_EXT   = {".txt", ".md"}


# Chunking
def chunk_text(text: str, chunk_size: int = CHUNK_SIZE, overlap: int = CHUNK_OVERLAP) -> list[str]:
    """Split text into overlapping chunks."""
    chunks = []
    start = 0
    text = text.strip()

    while start < len(text):
        end = start + chunk_size

        # Try to break at a newline or sentence boundary
        if end < len(text):
            # Look for newline within last 100 chars of chunk
            break_point = text.rfind('\n', start + chunk_size - 100, end)
            if break_point == -1:
                # Fall back to last period
                break_point = text.rfind('. ', start + chunk_size - 100, end)
            if break_point != -1:
                end = break_point + 1

        chunk = text[start:end].strip()
        if chunk:
            chunks.append(chunk)

        start = end - overlap

    return chunks

# Document ID
def make_doc_id(filepath: str, chunk_index: int) -> str:
    """Generate stable unique ID for each chunk."""
    base = hashlib.md5(f"{filepath}:{chunk_index}".encode()).hexdigest()[:12]
    return f"{Path(filepath).stem}_{chunk_index}_{base}"

# Ingest Single File
def ingest_file(filepath: Path, collection: str, verbose: bool = True) -> int:
    """Ingest a single TXT/MD file. Returns chunk count."""
    if filepath.suffix.lower() not in SUPPORTED_EXT:
        print(f"  [SKIP] Unsupported type: {filepath.name}")
        return 0
    try:
        text = filepath.read_text(encoding="utf-8", errors="replace")
    except Exception as e:
        print(f"  [ERROR] Cannot read {filepath.name}: {e}")
        return 0
    if not text.strip():
        print(f"  [SKIP] Empty file: {filepath.name}")
        return 0

    chunks = chunk_text(text)
    if verbose:
        print(f"  [+] {filepath.name}: {len(chunks)} chunks")
    now = datetime.utcnow()
    rows = []
    for i, chunk in enumerate(chunks):
        meta = {"source": filepath.name, "chunk": i, "total": len(chunks),
                "ingested_at": now.isoformat(), "type": filepath.suffix.lower().lstrip(".")}
        rows.append((make_doc_id(str(filepath), i), collection, chunk, filepath.name, now, json.dumps(meta)))
    with _conn() as c:
        with c.cursor() as cur:
            cur.executemany("""
                INSERT INTO documents (id, collection, content, source, doc_timestamp, metadata)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON DUPLICATE KEY UPDATE content=VALUES(content), doc_timestamp=VALUES(doc_timestamp),
                                        metadata=VALUES(metadata)
            """, rows)
        c.commit()
    return len(chunks)


def ingest_directory(dirpath: Path, collection: str) -> int:
    files = sorted(f for ext in SUPPORTED_EXT for f in dirpath.rglob(f"*{ext}"))
    if not files:
        print(f"[!] No supported files found in {dirpath}")
        return 0
    print(f"[*] Found {len(files)} files to ingest from {dirpath}")
    return sum(ingest_file(f, collection) for f in files)


def count_chunks(collection: str) -> int:
    with _conn() as c:
        with c.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS n FROM documents WHERE collection=%s", (collection,))
            return int(cur.fetchone()["n"])


def main():
    parser = argparse.ArgumentParser(description="Agent-03 RAG - Ingest security documents into MySQL")
    parser.add_argument("path", help="File or directory to ingest")
    parser.add_argument("--collection", default=COLLECTION_NAME,
                        help=f"Knowledge base collection (default: {COLLECTION_NAME})")
    parser.add_argument("--list", action="store_true", help="List documents already in the collection")
    args = parser.parse_args()

    try:
        before = count_chunks(args.collection)
    except Exception as e:
        print(f"[ERROR] Cannot reach MySQL: {e}")
        print("        Is the stack up? python3 setup_stack.py status")
        sys.exit(1)
    print(f"[+] Collection '{args.collection}': {before} chunks already stored")

    if args.list:
        with _conn() as c:
            with c.cursor() as cur:
                cur.execute("SELECT DISTINCT source FROM documents WHERE collection=%s ORDER BY source LIMIT 500",
                            (args.collection,))
                for r in cur.fetchall():
                    print(f"    - {r['source']}")
        return

    target = Path(args.path).expanduser().resolve()
    if not target.exists():
        print(f"[ERROR] Path not found: {target}")
        sys.exit(1)
    print(f"[*] Ingesting: {target}")
    if target.is_file():
        total = ingest_file(target, args.collection)
    elif target.is_dir():
        total = ingest_directory(target, args.collection)
    else:
        print(f"[ERROR] Not a file or directory: {target}")
        sys.exit(1)
    print(f"\n[OK] Ingested {total} chunks. Collection now has {count_chunks(args.collection)} chunks.")


if __name__ == "__main__":
    main()
