"""Zero-dependency Python client for the erasure-proof HTTP sidecar."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional


class ErasureProofError(RuntimeError):
    def __init__(self, status: int, body: str) -> None:
        super().__init__(f"erasure-proof HTTP {status}: {body}")
        self.status = status
        self.body = body


class ErasureProofClient:
    def __init__(self, base_url: str, token: Optional[str] = None, timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def _request(self, method: str, path: str, payload: Optional[Dict[str, Any]] = None) -> Any:
        url = f"{self.base_url}{path}"
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            raise ErasureProofError(exc.code, body) from exc

    def health(self) -> Dict[str, Any]:
        return self._request("GET", "/health")

    def hyok_info(self) -> Dict[str, Any]:
        return self._request("GET", "/hyok/info")

    def seal(
        self,
        vault_id: str,
        subject: str,
        data: str,
        ttl_secs: int,
        basis: str = "Consent",
        obligation_basis: str = "GdprArt17",
        require_dual_control: bool = False,
        require_dsar_ticket: bool = False,
        parent_ids: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/vaults/seal",
            {
                "id": vault_id,
                "subject": subject,
                "data": data,
                "ttl_secs": ttl_secs,
                "basis": basis,
                "obligation_basis": obligation_basis,
                "require_dual_control": require_dual_control,
                "require_dsar_ticket": require_dsar_ticket,
                "parent_ids": parent_ids or [],
            },
        )

    def decrypt(self, vault_id: str, hold_id: Optional[str] = None) -> str:
        """Pass hold_id to read a record kept only for a legal hold. That read is logged."""
        safe = urllib.parse.quote(vault_id, safe="")
        suffix = f"?hold_id={urllib.parse.quote(hold_id, safe='')}" if hold_id else ""
        return self._request("GET", f"/vaults/{safe}/decrypt{suffix}")["data"]

    def place_hold(self, vault_id: str, hold_id: str) -> Dict[str, Any]:
        safe = urllib.parse.quote(vault_id, safe="")
        return self._request("POST", f"/vaults/{safe}/hold", {"hold_id": hold_id})

    def release_hold(self, vault_id: str, hold_id: str) -> Dict[str, Any]:
        """Release a hold. This destroys the key if an erasure was waiting for it."""
        safe = urllib.parse.quote(vault_id, safe="")
        return self._request("POST", f"/vaults/{safe}/release-hold", {"hold_id": hold_id})

    def withdraw(
        self, vault_id: str, by: str = "controller", dsar_ticket_id: Optional[str] = None
    ) -> Dict[str, Any]:
        safe = urllib.parse.quote(vault_id, safe="")
        return self._request(
            "POST", f"/vaults/{safe}/withdraw", {"by": by, "dsar_ticket_id": dsar_ticket_id}
        )

    def request_shred(
        self,
        vault_id: str,
        dsar_ticket_id: Optional[str] = None,
        requester: Optional[str] = None,
        due_in_days: Optional[int] = None,
    ) -> Dict[str, Any]:
        safe = urllib.parse.quote(vault_id, safe="")
        return self._request(
            "POST",
            f"/vaults/{safe}/request-shred",
            {
                "requester": requester,
                "dsar_ticket_id": dsar_ticket_id,
                "due_in_days": due_in_days,
            },
        )

    def approve_shred(self, vault_id: str, approver: Optional[str] = None) -> Dict[str, Any]:
        safe = urllib.parse.quote(vault_id, safe="")
        return self._request("POST", f"/vaults/{safe}/approve-shred", {"approver": approver})

    def reconcile_keystore(self) -> Dict[str, Any]:
        return self._request("POST", "/keystore/reconcile", {})

    def anchor(
        self, tsa_url: Optional[str] = None, rekor_url: Optional[str] = None
    ) -> Dict[str, Any]:
        return self._request("POST", "/anchor", {"tsa_url": tsa_url, "rekor_url": rekor_url})

    def check_deadlines(self, now: Optional[int] = None) -> List[Dict[str, Any]]:
        return self._request("POST", "/deadlines/check", {"now": now})

    def verify(self, cert: Dict[str, Any], expected_root: Optional[str] = None) -> Dict[str, Any]:
        return self._request(
            "POST", "/verify", {"cert": cert, "expected_root": expected_root}
        )

    def export_bundle(self, dsar_ticket: Optional[str] = None) -> Dict[str, Any]:
        suffix = (
            f"?dsar_ticket={urllib.parse.quote(dsar_ticket, safe='')}" if dsar_ticket else ""
        )
        return self._request("GET", f"/audit/bundle{suffix}")
