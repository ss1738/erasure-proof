"""Reference walkthrough: LinEra-style cascading crypto-shredding for RAG & LLM agent memory.

Demonstrates how a vector DB (Qdrant / Pinecone / pgvector) or mem0-style memory layer
stores ZERO plaintext/PII in HNSW indexes — only `{erasure_vault_id, mmr_leaf_index, parent_ids}`.
Shredding a single source conversation turn instantly cascades to all derived summaries
and embeddings (410 Gone) without touching or rebuilding the vector index.

Usage:
    # Start erasure-proof in another terminal:
    #   ERASURE_KEK=demo-master-kek-12345 erasure-proof serve --bind 127.0.0.1:8080 --allow-unauthenticated
    python3 examples/rag_lineage_demo.py
"""

from __future__ import annotations

import os
import sys
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "sdks", "python"))

from erasure_proof import ErasureProofClient, decrypt_or_none, seal_rag_chunk


def main() -> None:
    base_url = os.environ.get("ERASURE_URL", "http://127.0.0.1:8080")
    token = os.environ.get("ERASURE_API_TOKEN")
    client = ErasureProofClient(base_url, token=token)

    # Vault IDs are single-use, so each run needs its own.
    run = uuid.uuid4().hex[:8]
    turn, summary, embed = f"turn-{run}", f"summary-{run}", f"embed-meta-{run}"
    ticket = f"GDPR-2026-RAG-{run}"

    print("1. Sealing 3-layer LLM agent memory graph (turn -> summary -> embedding-meta)...")
    vector_db: list[dict] = []

    p1 = seal_rag_chunk(
        client,
        chunk_id=turn,
        subject="user-42",
        text="My passport number is X99887766 and I live in Berlin.",
        ttl_secs=86400,
    )
    p2 = seal_rag_chunk(
        client,
        chunk_id=summary,
        subject="user-42",
        text="User lives in Berlin; provided passport X99887766.",
        ttl_secs=86400,
        parent_ids=[turn],
    )
    p3 = seal_rag_chunk(
        client,
        chunk_id=embed,
        subject="user-42",
        text="Retrieved chunk snippet for Berlin residency check.",
        ttl_secs=86400,
        parent_ids=[summary],
    )
    vector_db.extend([p1, p2, p3])
    print("   Stored PII-free payloads in vector DB:", vector_db)

    print("2. Verifying all 3 memory layers decrypt cleanly before withdrawal...")
    for row in vector_db:
        vid = row["erasure_vault_id"]
        pt = decrypt_or_none(client, vid)
        assert pt is not None, f"expected plaintext for {vid}"
        print(f"   OK {vid}: {pt[:40]}...")

    print("3. Executing GDPR Art. 17 withdrawal on the root turn (cascades automatically)...")
    cert = client.withdraw(turn, by="user-42", dsar_ticket_id=ticket)
    print(f"   Issued signed cert leaf={cert['position']['leaf_index']} tool_v={cert['tool_version']}")

    print("4. Proving all 3 layers are instantly unreadable (410 Gone, zero HNSW rebuild)...")
    for row in vector_db:
        vid = row["erasure_vault_id"]
        pt = decrypt_or_none(client, vid)
        assert pt is None, f"expected 410 Gone for {vid}"
        print(f"   SHREDDED {vid} -> HTTP 410 Gone (None)")

    print("5. Exporting zero-PII Auditor Evidence Bundle summary...")
    bundle = client.export_bundle(dsar_ticket=ticket)
    print("   Bundle summary:", bundle["summary"])
    print(f"   Printable HTML report: {base_url}/audit/bundle/html?dsar_ticket={ticket}")


if __name__ == "__main__":
    main()
