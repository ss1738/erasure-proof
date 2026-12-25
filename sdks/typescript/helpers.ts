import { ErasureProofClient, type SealParams } from "./client.ts";

/**
 * Store only a non-sensitive `vault_id` pointer inside S3 object metadata,
 * Postgres JSONB rows, or Vector-DB (Qdrant/Pinecone/pgvector) payloads.
 * Shredding the vault via `erasure-proof` instantly renders every copy
 * unreadable (including 7-year WORM backups and HNSW indexes).
 */
export interface EnvelopePointer {
  erasure_vault_id: string;
  mmr_leaf_index: number;
  subject_id: string;
}

export async function sealS3Pointer(
  client: ErasureProofClient,
  params: SealParams,
): Promise<{ s3Metadata: Record<string, string>; pointer: EnvelopePointer }> {
  const cert = await client.seal(params);
  const pointer: EnvelopePointer = {
    erasure_vault_id: params.id,
    mmr_leaf_index: cert.position.leaf_index,
    subject_id: params.subject,
  };
  return {
    pointer,
    s3Metadata: {
      "x-amz-meta-erasure-vault-id": pointer.erasure_vault_id,
      "x-amz-meta-erasure-leaf": String(pointer.mmr_leaf_index),
    },
  };
}

export async function sealVectorChunk(
  client: ErasureProofClient,
  chunkId: string,
  subject: string,
  text: string,
  ttlSecs: number,
  parentIds: string[] = [],
) {
  const cert = await client.seal({
    id: chunkId,
    subject,
    ttl_secs: ttlSecs,
    data: text,
    parent_ids: parentIds,
    obligation_basis: "GdprArt17",
  });
  return {
    vectorPayload: {
      erasure_vault_id: chunkId,
      mmr_leaf_index: cert.position.leaf_index,
      parent_ids: parentIds,
    },
    cert,
  };
}

export async function readEnvelopeOrNull(
  client: ErasureProofClient,
  vaultId: string,
): Promise<string | null> {
  try {
    const res = await client.decrypt(vaultId);
    return res.data;
  } catch (err) {
    if (err instanceof Error && err.message.includes("HTTP 410")) {
      return null;
    }
    throw err;
  }
}
