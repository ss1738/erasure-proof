"""Drop-in envelope helpers for S3, Postgres, and Vector-DB (Qdrant/pgvector) records."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from .client import ErasureProofClient, ErasureProofError


def seal_rag_chunk(
    client: ErasureProofClient,
    chunk_id: str,
    subject: str,
    text: str,
    ttl_secs: int,
    parent_ids: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Seal a RAG chunk/LLM memory turn and return a PII-free Vector-DB payload."""
    cert = client.seal(
        vault_id=chunk_id,
        subject=subject,
        data=text,
        ttl_secs=ttl_secs,
        parent_ids=parent_ids,
    )
    return {
        "erasure_vault_id": chunk_id,
        "mmr_leaf_index": cert["position"]["leaf_index"],
        "parent_ids": parent_ids or [],
    }


def seal_postgres_row(
    client: ErasureProofClient,
    row_vault_id: str,
    subject: str,
    secret_json: str,
    ttl_secs: int,
    require_dual_control: bool = False,
    require_dsar_ticket: bool = True,
) -> Dict[str, Any]:
    """Seal sensitive Postgres column values while storing only a pointer in the table."""
    cert = client.seal(
        vault_id=row_vault_id,
        subject=subject,
        data=secret_json,
        ttl_secs=ttl_secs,
        require_dual_control=require_dual_control,
        require_dsar_ticket=require_dsar_ticket,
    )
    return {
        "erasure_vault_id": row_vault_id,
        "mmr_leaf_index": cert["position"]["leaf_index"],
        "subject_ref": subject,
    }


def decrypt_or_none(client: ErasureProofClient, vault_id: str) -> Optional[str]:
    """Return plaintext, or None when the record has been crypto-shredded (HTTP 410)."""
    try:
        return client.decrypt(vault_id)
    except ErasureProofError as exc:
        if exc.status == 410:
            return None
        raise
