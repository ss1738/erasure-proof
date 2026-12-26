# Kubernetes 3-PVC Production Checklist

1. **Create Secrets** (`ERASURE_KEK`, `ERASURE_APPROVER_TOKENS`, `anchor-operator-token`, optional `ERASURE_WEBHOOK_URL`/`ERASURE_WEBHOOK_SECRET`). `anchor-operator-token` must match one of the tokens in `ERASURE_APPROVER_TOKENS`. Give that entry only the `scheduler` role, for example `cron=scheduler:<token>`, so the cron jobs cannot read or erase records on request.
2. **Apply manifests:**
   ```bash
   kubectl apply -f 00-pvcs.yaml -f 01-deployment.yaml -f 02-anchor-cronjob.yaml -f 03-deadline-cronjob.yaml
   ```
3. **Exclude Tier 2 from snapshots:** Verify `erasure-keystore-pvc` carries `velero.io/exclude-from-backup: "true"` and is NOT included in any CSI `VolumeSnapshotClass` or EBS automated snapshot policy.
4. **Prevent KMS un-deletion (when using `--kms-provider aws-kms`):** Attach an IAM deny rule for `kms:CancelKeyDeletion` on operational roles.
5. **Memory & SSD hygiene:** Disable swap on worker nodes (`failSwapOn: true`), keep core dumps disabled (`core: 0`), and ground your NIST SP 800-88 Rev. 2 *Purge* claim in **Cryptographic Erase** (treat SQLite `secure_delete=ON` + WAL truncate as logical hygiene; use SED/NVMe Sanitize at physical drive retirement).
6. **Verify audits:** Export a self-contained bundle anytime with:
   ```bash
   kubectl exec deploy/erasure-proof -- erasure-proof --sqlite-dir /mnt/ep-sqlite export-bundle --out /tmp/evidence.json --html /tmp/evidence.html
   ```
7. **Run only one writer:** Do not run CLI commands that change the store (`withdraw`, `seal`, `check-deadlines`, `anchor`) against the volumes while the server is running. The server refuses to write once its ledger is out of date (`409`) and must be restarted. `export-bundle`, `root` and `verify` are safe.
8. **Decide on an epoch file:** Without `--epoch-root`, any keystore copy that escapes the exclusions above can revive erased records while the master key exists. To close that, mount a separate volume with no snapshots or backups in BOTH the init container and the server, and set `ERASURE_EPOCH_ROOT` to a file on it. Losing that volume loses every record.
9. **Plan for losing Tier 2:** The keystore is never backed up and also holds the controller signing key. Losing that volume makes every active record permanently unreadable and ends the ledger's signing identity.
