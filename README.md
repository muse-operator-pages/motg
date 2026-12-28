# Memory on the Go (MOTG) — L1 Portable + L2 Integrity + L3 Authenticity sandbox

**Status: proposed sandbox, v0.1. L1 frozen (reconciled to the
Dec 28, 2026 locks, retested 27/27 before L2 opened); L2 and L3
proposed, not frozen. Published Dec 28, 2026 at Dan approval
(L1-L3 only; L4 waits). Not sold, not a product claim.**
Owner: Operator Pages LLC. Spec: MOTG-001 (`MOTG-001-L1.md`,
`MOTG-001-L2.md`, `MOTG-001-L3.md`).

Not another AI — the continuity layer between them: memory the user
carries on a USB drive or local device they control, moving between
AI providers without surrendering ownership.

## Four additive levels (L1 + L2 + L3 built; L4 waits)

| Level | Name | Mechanism | State |
|---|---|---|---|
| L1 | Portable | Canonical JSON package, read/copy/export/transfer | **built here (sandbox)** |
| L2 | Integrity | BLAKE3-256 over canonical bytes, manifest | **built here (sandbox, proposed)** |
| L3 | Authenticity | Ed25519 signed range (no ML-DSA in v0.1) | **built here (sandbox, proposed)** |
| L4 | Confidentiality | XChaCha20-Poly1305, user-held key (AES-256-GCM: later named profile only) | not built |

Additive means capability in the higher reader (L4→L3→L2→L1), not
"always plaintext". **This L1 reader refuses any file whose
`declared_level` is not 1** — it never ignores a signature and saves.
The L2 reader (`motg_l2.py`) reads L1 (readable only) and L2
(readable + intact after manifest check), and refuses level 3/4.
The L3 reader (`motg_l3.py`) reads L1/L2/L3 at each level's own
claim (L3: readable + intact + authentic after Ed25519
verification of the signed range), and refuses level 4.
`declared_level` is the writer's statement, not a result: after L1
accepts a file the only allowed claim is **readable** — not intact,
not authentic, not confidential. No boolean
signed/verified/encrypted/trusted fields anywhere.

## Rules

- No cloud account, no particular LLM, no proprietary format
  (the package format is readable JSON; the code license is
  proprietary — see LICENSE).
- No silent modification of historical records: append-only history,
  corrections `supersedes` and the old record stays; same
  `package_id` with changed old-record bytes is refused, not merged
  or repaired; identical import is a no-op.
- No claiming authenticity without signature verification (L3).
- No claiming confidentiality without successful decryption and
  authentication (L4).

## Honest limits

- **L1 is plaintext.** Anyone who can read the file can read the
  memory. That is the level, not a defect. Do not put secrets in it.
- No integrity/authenticity/confidentiality at L1. Transfer's byte
  comparison proves the copy matches the bytes read, nothing more.
- Canonical-form strictness means hand-edited or re-pretty-printed
  files are refused, not normalized.
- Timestamps are writer claims, not a clock of record. IDs are
  labels, not hashes; content identity starts at L2.
- L2 hash is unkeyed: a re-sealed edit validates against its own
  manifest; compare `package_blake3` with a trusted copy. Pure-
  Python BLAKE3 is slow (~1.8 s/MiB here), not a speed claim.
- L3 authentic means signed by the holder of the private key
  matching `public_key` in the file — a re-signed edit under a
  different key verifies under that key; compare `public_key`
  (summary prints it plus its BLAKE3 fingerprint) with a trusted
  copy. signer_label is signed but self-asserted. Private seed
  files live separately (0600, never in a package field or in
  package content — content is user text and could carry a pasted
  seed, which anyone with the plaintext file could extract; the
  signer refuses its own seed in hex, in content or signer_label;
  seed-shaped labels refused by readers too); key custody/
  rotation/revocation unspecified. Pure-Python Ed25519 is not
  constant-time. L3 is still plaintext — never confidential.
- Verified only by `tests/` (70 tests: 27 L1 + 14 L2 + 10 L2
  hardening + 16 L3 + 3 pair/label-fix; test count is not a defect count). No field
  use, no provider importers, license proprietary (see LICENSE).
- Hardened Dec 28, 2026 within the frozen locks (adversarial
  fail-closed: symlink/FIFO/deep-nesting/bounded-read/0600);
  mapping and residuals in `HARDENING-2026-12-28.md` (L1),
  `HARDENING-L2-2026-12-28.md` (L2: self-link, zero-record and
  metadata-only re-seals, backwards `updated_at`, exclusive-create
  outputs, fail-fast structural checks), and
  `HARDENING-L3-2026-12-28.md` (L3: RFC 8032 vectors + OpenSSL
  cross-check, strict verify, key-file refusals, signer-bound
  append/save).

## Use (local, offline)

```sh
python3 motg.py create --records examples/records.json --out /tmp/memory.motg.json --owner-label Dan
python3 motg.py validate /tmp/memory.motg.json
python3 motg.py summary  /tmp/memory.motg.json
python3 motg.py append   /tmp/memory.motg.json --records more-records.json
python3 motg.py import   /tmp/memory.motg.json incoming.motg.json
python3 motg.py transfer /tmp/memory.motg.json /path/to/usb
python3 -m unittest discover -s tests -v
```

```sh
python3 motg_l2.py seal /tmp/memory.motg.json --out /tmp/memory-l2.motg.json
python3 motg_l2.py summary /tmp/memory-l2.motg.json   # readable + intact
python3 motg_l2.py append /tmp/memory-l2.motg.json --records more.json
```

```sh
python3 motg_l3.py keygen --out /tmp/signer.key        # 0600, keep secret
python3 motg_l3.py seal /tmp/memory-l2.motg.json --key /tmp/signer.key --out /tmp/memory-l3.motg.json
python3 motg_l3.py summary /tmp/memory-l3.motg.json    # readable + intact + authentic
python3 motg_l3.py append /tmp/memory-l3.motg.json --records more.json --key /tmp/signer.key
```

Exit 0 = done, exit 3 = refused (reason on stderr). Standard library
only, no network code. L1 has no cryptographic code; L2 adds
unkeyed BLAKE3-256 only (a hash is not a signature); L3 adds
Ed25519 only (a signature is not encryption). L4 waits.
