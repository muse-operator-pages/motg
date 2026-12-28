# MOTG L3 hardening / evidence — 2026-12-28

Dan-ordered L3 build (wait on L4, hold publish). Sandbox only:
nothing published, sent, posted, or spent. L1 frozen and L2
proposed code untouched — sha256 before/after this work:
`motg.py` `89b3784f…ccd143`, `motg_l2.py` `923fbf45…36cd50`
(matching their hardening reports). New artifacts:
`motg_l3.py` `512133fe…0f`, `motg_ed25519.py` `8aa330c3…43b`,
`MOTG-001-L3.md`, `examples/sample-l3.motg.json`
`af2fa4b4…295d` (signed with the RFC 8032 TEST 1 key, labeled
EXAMPLE ONLY in `signer_label`).

## Ed25519 correctness evidence (reproduced, not asserted)

No `cryptography` or PyNaCl exists in this environment, so
`motg_ed25519.py` is pure-Python RFC 8032 (stdlib only).

- RFC 8032 §7.1 TEST 1: public key, signature, and verify all
  match the RFC values exactly (in `tests/test_motg_l3.py`).
- TEST 2 / TEST 3: public keys match the RFC values; signatures
  produced here were cross-checked **byte-for-byte against
  OpenSSL 3.0.13** `pkeyutl -sign -rawin` with the same seeds
  (PKCS#8 DER constructed in /tmp), and embedded in the tests
  with that provenance noted — not transcribed from memory.
- OpenSSL-generated keypair: our public-key derivation from its
  seed matches OpenSSL's public key; our signature over a test
  message is byte-identical to OpenSSL's; our verify accepts
  OpenSSL's signature and refuses a one-byte message change.
- Strict verify beyond bare RFC: S+L malleation refused;
  identity / small-order / non-canonical (y ≥ q) public keys
  refused; R held to the same decode rules; prime-order
  subgroup membership required for both points.

## Adversarial probes (all refused, no crashes)

Run Dec 28, 2026 against the built code; regression coverage in
`tests/test_motg_l3.py` (16 tests) plus probe-only checks:

- Tamper record text, signer_label, public_key, manifest
  `package_bytes`, or relabel `declared_level` 3→2: refused.
- Signature transplanted from another package, and a signature
  over raw L2 envelope bytes (domain confusion): refused —
  domain prefix + signed range binding works.
- Algorithm agility (`ml-dsa-65`, `ed25519ph`), uppercase hex
  public key, short signature, `private_key` extra field,
  boolean `verified` field, empty/overlong signer_label: refused.
- Non-canonical stored bytes (CRLF, extra trailing newline,
  compact JSON), duplicate JSON keys, `declared_level`
  true/"3"/3.0, FIFO package, FIFO key file: refused, no hang.
- `summary(env, 4)` / `summary(env, "3")`, `validate_envelope`
  on None/list/str, signing an L3 envelope as if L2: clean
  refusals, no tracebacks, no claim emitted.
- Lower readers: L1 and L2 readers refuse the L3 envelope
  (exit 3); L3 reader refuses `declared_level` 4. Additive
  claims verified per level: L1 readable only, L2 readable +
  intact, L3 readable + intact + authentic, never confidential.
- Keys: keygen creates 0600 seed file; overwrite refused;
  symlink key load refused; group/world-readable (0644) key
  refused; malformed key content refused; save to a symlinked
  destination refused with victim file intact; private seed hex
  does not appear in envelope bytes (asserted in tests).
- History: append with the wrong signer's seed refused;
  zero-record re-sign refused; save-over with a different
  signer refused; metadata-only re-label save-over refused;
  identical save is a no-op; create-only seal refuses existing
  destination. Extract-l2 / extract-l1 produce valid lower
  files with the claim drop named.

## Verified

`python3 -B -m unittest discover -s tests` → **67/67 OK**
(27 L1 + 14 L2 + 10 L2 hardening + 16 L3; test count is not a
defect count — no L3 defects were found open by these probes;
the strict-verify rules above were designed in, then probed).
CLI smoke: keygen → seal L2 sample → validate/summary
(readable + intact + authentic, full public_key + fingerprint
printed) → L1/L2 validate of the L3 file exit 3.

Sample proof values (full, recomputable from
`examples/sample-l3.motg.json`): package_blake3
`0d07cba047ab1e27c5434417cb4ad642ca668b6c8228d0ed454bf72a209bc4b0`
(same inner package as the L2 sample), public_key
`d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a`
(RFC 8032 TEST 1), fingerprint
`6c31041268f471609c79f5f2dbcc38e4a4ab2f4d416109a4e09fcf50fd0f0062`.

## Residuals, named not hidden

- **Re-sign under a different key verifies** — under that key.
  Authenticity is only as identifiable as the holder's trusted
  copy of `public_key`; summary prints it for comparison.
  signer_label is signed but self-asserted.
- Pure-Python Ed25519 is **not constant-time**; side channels
  are out of scope here. Production signing should use an
  audited library. Deterministic nonces remove RNG dependence
  after key generation; key generation uses `secrets`.
- Key custody/backup/rotation/revocation unspecified in v0.1.
  Lost seed = cannot append to that history; leaked seed =
  anyone signs as that authority.
- L3 is plaintext by level. Concurrent-writer save race and
  hardlink residuals from L1/L2 carry over unchanged.
- Rollback/fork of a whole signed envelope still validates
  against itself; previous-hash link + trusted-hash comparison
  is the control, as at L2.
- Proposed v0.1, not frozen; L4 named and unbuilt; publish held.
