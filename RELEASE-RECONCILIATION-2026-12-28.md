# MOTG-001 Release Reconciliation — 2026-12-28

Authoritative home: https://github.com/muse-operator-pages/motg (Dan, Dec 28, 2026)
Owner: Operator Pages LLC. License: proprietary (LICENSE). Not sold.

## Status (one baseline)
- L1 Portable canonical JSON: **frozen**, built. Claim: readable only.
- L2 Integrity BLAKE3-256: proposed, sandbox-built, not frozen. Claim: readable+intact only after manifest match.
- L3 Authenticity Ed25519: proposed, sandbox-built, not frozen. Claim: readable+intact+authentic only after signature verify under trusted public key.
- L4 Confidentiality XChaCha20-Poly1305: named, **not built**, waits. Never claim confidential for L1-L3 (plaintext).

## Test evidence (rerun in reconciliation)
`python3 -B -m unittest discover -s tests` → Ran 69 tests, OK, exit 0.
(27 L1 + 14 L2 + 10 L2 hardening + 16 L3 + 2 pair-fix. Historical 67 in L3 hardening report predates pair-fix; 69 is current.)

## Hashes (SHA-256, local reconciled copies)
- README.md 3e77c7cc413e91fc48420acda1ce8a25d495947ebbd5605807431820cf0ba34f
- LICENSE 9408e059a9a6b62d71ce1c50b9cc94dfe8bef127a8de515a208b995af914b7cd
- MOTG-001-L1.md d98003ac7196e71a491665c33167211dbae7e0cd5a7d6d1fdd2d25a8a12c88ee
- MOTG-001-L2.md 0dc8f655921192a87d1f25e423ec871d1459343a7547a7fa37e3f4aea80d8ee6
- MOTG-001-L3.md 5744e796f85a6c33dca7ae5df4c5e7c1839895a47de6ab84ad9d459616d01662
- motg.py 1d6b402bf8f4b9e5cd9b08a835d5ff0e04283f3cbef1eff524df9b1bde0d539a
- motg_l2.py d8a15df4b305523854b3cfaac145168ebd6be806abc8226ca94d19c38616c705
- motg_l3.py fd03b801af9f9acc620b3ba0e2828ca9f13e1a98d0a81674fdd792933ad4abc8
- sample package_blake3 0d07cba047ab1e27c5434417cb4ad642ca668b6c8228d0ed454bf72a209bc4b0

## Limitations (open, named)
Unkeyed L2 hash: re-sealed edit validates vs own manifest; trusted hash custody required.
Pure-Python Ed25519 not constant-time; not production signing implementation.
Key backup/rotation/recovery/revocation unresolved. Concurrent writers, rollback/fork detection open.
No provider importers, no field use. Secrets must never be placed in MOTG content (L1-L3 plaintext).

## Discrepancies fixed in this reconciliation (local+staging; live publish pending Dan)
L1 spec proposed/not-published → frozen/published. L2/L3 specs not-published/publish-held → published, still proposed/not frozen.
Hardening L2 license TBD → proprietary; L3 publish held → published. Historical test counts labeled historical, current 69.
