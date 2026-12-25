export interface ErasureProofOptions {
  baseUrl: string;
  token?: string;
}

export interface SealParams {
  id: string;
  subject: string;
  ttl_secs: number;
  data: string;
  basis?: "Consent" | "Contract" | "LegalObligation" | "LegitimateInterest";
  obligation_basis?: string;
  require_dual_control?: boolean;
  require_dsar_ticket?: boolean;
  parent_ids?: string[];
}

export interface DispositionCertificate {
  tool_version: string;
  event: Record<string, unknown>;
  leaf_hash: number[];
  position: { leaf_index: number; mmr_size: number };
  mmr_root: number[];
  controller_pubkey: number[] | null;
  signature: number[] | null;
  timestamp_anchor?: Record<string, unknown> | null;
}

export class ErasureProofClient {
  private readonly baseUrl: string;
  private readonly token?: string;

  constructor(opts: ErasureProofOptions) {
    this.baseUrl = opts.baseUrl.replace(/\/+$/, "");
    this.token = opts.token;
  }

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      ...(init.headers as Record<string, string> | undefined),
    };
    if (this.token) headers["Authorization"] = `Bearer ${this.token}`;

    const res = await fetch(`${this.baseUrl}${path}`, { ...init, headers });
    if (!res.ok) {
      const body = await res.text();
      throw new Error(`erasure-proof HTTP ${res.status}: ${body}`);
    }
    return (await res.json()) as T;
  }

  health() {
    return this.request<Record<string, unknown>>("/health");
  }

  hyokInfo() {
    return this.request<Record<string, unknown>>("/hyok/info");
  }

  seal(params: SealParams) {
    return this.request<DispositionCertificate>("/vaults/seal", {
      method: "POST",
      body: JSON.stringify(params),
    });
  }

  /** Pass holdId to read a record kept only for a legal hold. That read is logged. */
  decrypt(id: string, holdId?: string) {
    const query = holdId ? `?hold_id=${encodeURIComponent(holdId)}` : "";
    return this.request<{ id: string; data: string }>(`/vaults/${encodeURIComponent(id)}/decrypt${query}`);
  }

  placeHold(id: string, holdId: string) {
    return this.request<Record<string, unknown>>(`/vaults/${encodeURIComponent(id)}/hold`, {
      method: "POST",
      body: JSON.stringify({ hold_id: holdId }),
    });
  }

  /** Release a hold. This destroys the key if an erasure was waiting for it. */
  releaseHold(id: string, holdId: string) {
    return this.request<Record<string, unknown>>(`/vaults/${encodeURIComponent(id)}/release-hold`, {
      method: "POST",
      body: JSON.stringify({ hold_id: holdId }),
    });
  }

  withdraw(id: string, by = "controller", dsarTicketId?: string) {
    return this.request<DispositionCertificate>(`/vaults/${encodeURIComponent(id)}/withdraw`, {
      method: "POST",
      body: JSON.stringify({ by, dsar_ticket_id: dsarTicketId }),
    });
  }

  requestShred(id: string, dsarTicketId?: string, requester?: string, dueInDays?: number) {
    return this.request<Record<string, unknown>>(`/vaults/${encodeURIComponent(id)}/request-shred`, {
      method: "POST",
      body: JSON.stringify({ requester, dsar_ticket_id: dsarTicketId, due_in_days: dueInDays }),
    });
  }

  approveShred(id: string, approver?: string) {
    return this.request<DispositionCertificate>(`/vaults/${encodeURIComponent(id)}/approve-shred`, {
      method: "POST",
      body: JSON.stringify({ approver }),
    });
  }

  reconcileKeystore() {
    return this.request<Record<string, unknown>>("/keystore/reconcile", {
      method: "POST",
      body: "{}",
    });
  }

  anchor(opts: { tsa_url?: string; rekor_url?: string } = {}) {
    return this.request<Record<string, unknown>>("/anchor", {
      method: "POST",
      body: JSON.stringify(opts),
    });
  }

  checkDeadlines(now?: number) {
    return this.request<DispositionCertificate[]>("/deadlines/check", {
      method: "POST",
      body: JSON.stringify({ now }),
    });
  }

  verify(cert: DispositionCertificate, expectedRoot?: string) {
    return this.request<{ valid: boolean; leaf_index: number; mmr_root: string }>("/verify", {
      method: "POST",
      body: JSON.stringify({ cert, expected_root: expectedRoot }),
    });
  }

  exportBundle(dsarTicket?: string) {
    const query = dsarTicket ? `?dsar_ticket=${encodeURIComponent(dsarTicket)}` : "";
    return this.request<Record<string, unknown>>(`/audit/bundle${query}`);
  }
}
