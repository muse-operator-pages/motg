# MOTG-001 v0.1 — L3 Authenticity (proposed, sandbox, not frozen)

Memory on the Go. Owner: Operator Pages LLC. Status: proposed sandbox,
built Dec 28, 2026 on Dan's order ("do l3 then wait on l4 but still
publish"). Published Dec 28, 2026 in muse-operator-pages/motg, not
frozen, not a product claim. L1 (`MOTG-001-L1.md`) is frozen and
unchanged; L2 (`MOTG-001-L2.md`) is proposed and unchanged. L3 does
not redefine either — it signs the L2 envelope range with Ed25519.
L4 (XChaCha20-Poly1305 confidentiality) stays named and unbuilt.

## What L3 adds

L2 plus identifiable signing authority: verify an Ed25519 signer.
Additive capability in the higher reader: the L3 reader reads L1
files (claim: readable only), L2 envelopes (readable + intact), and
L3 envelopes (readable + intact + authentic, after the checks
below). It refuses `declared_level` 4 and anything else. The L1 and
L2 readers refuse L3 envelopes, so an L1/L2 tool cannot strip the
signature by ignoring it and saving.

## Envelope (one file, `name.motg.json`)

Canonical JSON Encoding v1, same stored-form rules as L1/L2 (sorted
keys, two-space indent, LF, one trailing newline, integers only, no
floats/nulls, exact keys — any other key is a reject):

```json
{
  "authenticity": {
    "algorithm": "ed25519",
    "public_key": "<hex-64>",
    "signature": "<hex-128>",
    "signer_label": "<optional, max 128 chars, no controls>"
  },
  "declared_level": 3,
  "format": 1,
  "integrity": { "...": "the L2 integrity block, unchanged" },
  "motg": "MOTG-001",
  "package": { "...": "the L1 package, declared_level 1, unchanged" }
}
```

- `algorithm` is exactly `"ed25519"` — the one locked L3 algorithm.
  No ML-DSA in v0.1, no Ed25519ph/ctx, no algorithm agility.
- `public_key` is the 32-byte Ed25519 public key, lowercase hex.
  `signature` is the 64-byte Ed25519 signature, lowercase hex.
- `signer_label`, when present, is a human label. It is inside the
  signed range (changing it invalidates the signature) but remains
  self-asserted: signing a label does not prove the label true.
  A label is never key material: seed-shaped hex (a run of 64+
  hex chars) in `signer_label` is refused by signer and reader
  alike, as are control/format (bidi, zero-width) characters.
- No boolean `signed`/`verified`/`encrypted`/`trusted` fields.
- **No private key field exists** and extra authenticity keys are
  refused. That is not a guarantee a seed is absent: package
  content (`content.text`/`content.data`) is user text and could
  carry a seed someone pasted in. L3 is plaintext, so anyone with
  the file could extract and use it. The signer refuses to sign a
  package already carrying its own seed in hex, in content or in
  `signer_label` (separator-split hex included); never put a seed
  or any secret in package content or label.
- Limits: inner package still frozen L1 (5 MiB / 10,000 records /
  64 KiB text); envelope cap is the L2 8 MiB cap + 64 KiB. Fail
  closed, no partial import.

## Signed range (exact)

The signature is pure Ed25519 (RFC 8032) over:

```
b"MOTG-001 L3 Ed25519 signed range v1\n"
|| Canonical JSON Encoding v1 bytes of the envelope object
   with only authenticity.signature removed
```

The public key, signer label, declared level, integrity manifest,
and inner package are all inside the signed range; the signature
field is the only unsigned field. The domain prefix separates MOTG
L3 signatures from any other use of the same key (a signature over
raw L2 envelope bytes does not transplant — tested).

Verification is strict, stricter than bare RFC 8032: S in [0, L)
(malleated S+L refused); public key and R encodings canonical
(y < q), on-curve, not identity, not small-order, and in the
prime-order subgroup; cofactorless equation [S]B == R + [k]A.
Honestly generated keys and signatures always pass. Checks run
structural → canonical → L2 manifest → signature, so malformed
files refuse before expensive work.

## Claims

`declared_level` is the writer's statement, not a result.

| Word | Allowed only after |
|---|---|
| Readable | L1 rules accept the inner package |
| Intact | BLAKE3-256 over the canonical bytes matches the manifest |
| Authentic | Ed25519 verification of the signed range succeeds |
| Confidential | L4 AEAD decryption — not built, never claimed here |

**A signature is not encryption, and authentic is not identified.**
"Authentic" means the holder of the private key matching the
`public_key` in this file signed these exact bytes. Anyone can
generate a keypair, edit the memory, re-seal, and re-sign; that
file verifies — under the attacker's key. Identifiable authority
exists only for a holder who already holds the signer's public key
from a trusted source. The summary therefore prints the full
`public_key` and its BLAKE3-256 fingerprint
(`public_key_fingerprint_blake3`, hash of the raw key bytes) for
that comparison, and says so in `authentic_against`. L3 is
plaintext — readable by anyone who has the drive. That is the
level, not a defect. Do not put secrets in it.

## Keys

Private keys live in separate seed files, never in a package field or in package content:
exactly 64 lowercase hex chars (32-byte seed) + one LF, created
O_EXCL with mode 0600, never overwritten, symlink destinations
refused. Loading refuses symlinks, non-regular files, bounded
reads, and any group/world-accessible key file (chmod 600 first).
Losing the seed means losing the ability to append to that signed
history; leaking it means anyone can sign as that authority. Key
backup/custody/rotation/revocation are not specified in v0.1 —
named open, not solved.

## History

Append goes through the frozen L1 append-only rule and L2 re-seal
with `previous_package_blake3` link, then re-signs. The appending
seed must match the envelope's `public_key` — a different signer
cannot silently continue someone else's signed history. Saving
over an existing L3 file requires append-only growth, strictly
more records, `updated_at` not backwards, the previous-hash link,
and the same signer public key; identical bytes are a no-op;
anything else is a conflict — refuse, no merge, no repair.
Sealing an L1/L2 file and extracting L2/L1 bytes back out are
explicit named acts; extraction drops the claim and says so.

## Implementation notes (sandbox)

`motg_l3.py` imports the L1/L2 readers and validators.
`motg_ed25519.py` is a pure-Python, stdlib-only RFC 8032
implementation (extended twisted-Edwards coordinates), because no
`cryptography`/PyNaCl exists in this environment and MOTG must work
offline. Verified against RFC 8032 §7.1 vectors and cross-checked
byte-for-byte against OpenSSL 3.0.13 (sign and verify, both
directions) on Dec 28, 2026 — see `HARDENING-L3-2026-12-28.md`.
Honest limits: pure Python is **not constant-time** (side-channel
resistance out of scope for this sandbox; production should use an
audited library), and the sample envelope
`examples/sample-l3.motg.json` is signed with the RFC 8032 TEST 1
key, labeled EXAMPLE ONLY — it is not an authority.

## Disposition

L4's job, when Dan opens it, is XChaCha20-Poly1305 confidentiality
with a user-held key: decrypt, then hold an L3 package, with the
outer-signature rule from the locks. It is not built. Publish is
L3 here is proposed, sandbox-verified only, not frozen.
