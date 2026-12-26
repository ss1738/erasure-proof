# Security policy

## Reporting a vulnerability

Please do not open a public issue. Use [private vulnerability reporting](https://github.com/ss1738/erasure-proof/security/advisories/new) and include the version, the steps to reproduce it and what an attacker gains.

Useful reports include: reading a record after its key was destroyed, one person completing a two-person erasure, a role reaching something it should not, a changed ledger or bundle that still verifies, and record contents or keys leaking into the ledger, logs or errors.

## Supported versions

Fixes go into the latest release only.

## Known limits

These are by design and are described in the README:

- Anyone with the store files and `ERASURE_KEK` can use the CLI without roles or two-person approval.
- Without `--epoch-root`, a keystore backup from before an erasure can still decrypt the record while the master key exists.
- A certificate cannot show that nobody copied the key or the data before the erasure.
