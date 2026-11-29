#!/usr/bin/env python3
"""
AGENTS-HQ - Agent-03 RAG
query.py - Query the MySQL knowledge base, answer with phi3:mini

Usage:
    python3 query.py "What are the affected versions of CVE-2024-1234?"
    python3 query.py "What is the CVSS score and attack vector?"
    python3 query.py --interactive          <- continuous Q&A session
    python3 query.py --sources "your query" <- show source chunks used
"""

import sys
import argparse
import requests
import json
import re
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
from rag_mysql import _conn  # noqa: E402
from llm_config import rag_model, loaded_models, call_options, NUM_CTX  # noqa: E402
import llm_config  # noqa: E402

# Config
OLLAMA_HOST     = llm_config.OLLAMA_HOST    # one place: tools/llm_config.py
OLLAMA_PORT     = llm_config.OLLAMA_PORT
COLLECTION_NAME = "security_docs"
RAG_MODEL_DEFAULT = llm_config.DEFAULT_RAG_MODEL   # used only when nothing is chosen
TOP_K           = 5
MAX_TOKENS      = 1024

SYSTEM_PROMPT = """You are a cybersecurity analyst assistant with access to a private knowledge base of security documents, CVE advisories, and threat intelligence reports.

Your job:
- Answer questions strictly based on the provided context documents
- Be precise and technical - cite CVE IDs, CVSS scores, affected versions, attack vectors when present
- If the context does not contain enough information to answer, say so clearly - do NOT hallucinate
- Format your answers clearly: use bullet points for lists, be concise but complete
- Flag critical severity findings prominently"""


class Collection:
    """Thin view of one collection in the MySQL `documents` table."""

    def __init__(self, name):
        self.name = name

    def count(self):
        with _conn() as c:
            with c.cursor() as cur:
                cur.execute("SELECT COUNT(*) AS n FROM documents WHERE collection=%s", (self.name,))
                return int(cur.fetchone()["n"])

    def sources(self):
        with _conn() as c:
            with c.cursor() as cur:
                cur.execute("SELECT DISTINCT source FROM documents WHERE collection=%s ORDER BY source LIMIT 500",
                            (self.name,))
                return [r["source"] for r in cur.fetchall()]


def get_collection(collection_name):
    col = Collection(collection_name)
    try:
        if col.count() == 0:
            print(f"[!] Collection '{collection_name}' is empty. Run ingest.py first.")
    except Exception as e:
        print(f"[ERROR] MySQL unreachable: {e}")
        sys.exit(1)
    return col


def retrieve(collection, query, top_k=TOP_K):
    """Fulltext search (boolean mode); falls back to LIKE on the longest query word."""
    terms = " ".join(w for w in re.findall(r"[\w.-]{3,}", query))
    rows = []
    with _conn() as c:
        with c.cursor() as cur:
            if terms:
                cur.execute("""
                    SELECT content, source, metadata,
                           MATCH(content) AGAINST (%s IN BOOLEAN MODE) AS score
                    FROM documents WHERE collection=%s AND MATCH(content) AGAINST (%s IN BOOLEAN MODE)
                    ORDER BY score DESC LIMIT %s
                """, (terms, collection.name, terms, top_k))
                rows = cur.fetchall()
            if not rows and terms:
                word = max(terms.split(), key=len)
                cur.execute("SELECT content, source, metadata, 0 AS score FROM documents "
                            "WHERE collection=%s AND content LIKE %s LIMIT %s",
                            (collection.name, f"%{word}%", top_k))
                rows = cur.fetchall()
    chunks = []
    for r in rows:
        meta = r.get("metadata") or {}
        if isinstance(meta, str):
            try:
                meta = json.loads(meta)
            except ValueError:
                meta = {}
        chunks.append({"text": r["content"], "source": r.get("source") or meta.get("source", "unknown"),
                       "chunk": int(meta.get("chunk", 0)), "total": int(meta.get("total", 1)),
                       "distance": round(float(r.get("score") or 0), 4)})
    return chunks


def build_prompt(query, chunks):
    context_parts = []
    for i, chunk in enumerate(chunks):
        context_parts.append(
            f"[Source {i+1}: {chunk['source']} | chunk {chunk['chunk']+1}/{chunk['total']}]\n"
            f"{chunk['text']}"
        )
    context = "\n\n---\n\n".join(context_parts)
    return f"""CONTEXT DOCUMENTS:\n{context}\n\n---\n\nQUESTION: {query}\n\nAnswer based strictly on the context above:"""


def query_llm(prompt, model, stream=True):
    url = f"http://{OLLAMA_HOST}:{OLLAMA_PORT}/api/generate"
    try:
        loaded = loaded_models()
    except Exception as e:
        print(f"[ERROR] Ollama not reachable at {OLLAMA_HOST}:{OLLAMA_PORT}: {e}")
        sys.exit(1)
    if model not in loaded:
        # never load a model from here: the operator warms it up in Settings > LLM model
        print(f"[ERROR] Model {model} is stopped: warm it up in Settings > LLM model")
        sys.exit(1)
    payload = {
        "model":  model,
        **call_options(model),
        "system": SYSTEM_PROMPT,
        "prompt": prompt,
        "stream": stream,
        "options": {
            "num_predict": MAX_TOKENS,
            "num_ctx": NUM_CTX,       # same window as the agents (no reload)
            "temperature": 0.1,
            "top_p": 0.9
        }
    }
    try:
        response = requests.post(url, json=payload, stream=stream, timeout=120)
        response.raise_for_status()
    except requests.exceptions.ConnectionError:
        print(f"[ERROR] Cannot reach ollama at {OLLAMA_HOST}:{OLLAMA_PORT}")
        sys.exit(1)

    full_response = ""
    if stream:
        print("\n" + "-"*60)
        print(f"[Agent-03 RAG | {model}]")
        print("-"*60)
        for line in response.iter_lines():
            if line:
                data = json.loads(line)
                token = data.get("response", "")
                print(token, end="", flush=True)
                full_response += token
                if data.get("done"):
                    break
        print("\n" + "-"*60)
    else:
        full_response = response.json().get("response", "")

    return full_response


def run_query(query, collection, model, show_sources=False):
    print(f"\n[*] Retrieving context for: {query}")
    chunks = retrieve(collection, query)
    if not chunks:
        print("[!] No relevant documents found. Have you ingested any files?")
        return
    if show_sources:
        print(f"\n[*] Top {len(chunks)} chunks retrieved:")
        for i, c in enumerate(chunks):
            print(f"    [{i+1}] {c['source']} (chunk {c['chunk']+1}) score: {c['distance']}")
            print(f"        {c['text'][:120]}...")
    prompt = build_prompt(query, chunks)
    query_llm(prompt, model)


def interactive_mode(collection, model):
    print("\n" + "="*60)
    print("  AGENT-03 RAG - Interactive Security Analysis Mode")
    print(f"  Collection: {collection.name} ({collection.count()} chunks)")
    print(f"  Model: {model}")
    print("  Commands: 'list' = show docs | 'quit' = exit")
    print("="*60)
    while True:
        try:
            query = input("\n[Query] > ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\n[*] Session ended.")
            break
        if not query:
            continue
        if query.lower() in {"quit", "exit", "q"}:
            print("[*] Session ended.")
            break
        if query.lower() == "list":
            sources = collection.sources()
            print(f"\n[*] Ingested documents ({len(sources)}):")
            for s in sorted(sources):
                print(f"    - {s}")
            continue
        run_query(query, collection, model)


def main():
    parser = argparse.ArgumentParser(description="Agent-03 RAG - Query security documents")
    parser.add_argument("query", nargs="?", help="Question to ask")
    parser.add_argument("--interactive", "-i", action="store_true", help="Interactive Q&A session")
    parser.add_argument("--sources", "-s", action="store_true", help="Show source chunks used")
    parser.add_argument("--collection", default=COLLECTION_NAME, help="Knowledge base collection name")
    parser.add_argument("--model", default=None, help="Ollama model (default: the one chosen in Settings)")
    args = parser.parse_args()
    args.model = args.model or rag_model(RAG_MODEL_DEFAULT)

    collection = get_collection(args.collection)
    print(f"[+] Collection '{args.collection}': {collection.count()} chunks loaded")

    if args.interactive:
        interactive_mode(collection, args.model)
    elif args.query:
        run_query(args.query, collection, args.model, show_sources=args.sources)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
