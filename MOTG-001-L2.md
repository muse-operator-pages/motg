# MOTG-001 v0.1 — L2 Integrity (proposed, sandbox, not frozen)

Memory on the Go. Owner: Operator Pages LLC. Status: proposed sandbox,
built Dec 28, 2026 after L1 retest passed 27/27. Published Dec 28, 2026 in muse-operator-pages/motg, not
frozen, not a product claim. L1 (`MOTG-001-L1.md`) is frozen and
unchanged; L2 does not redefine the package — it hashes the exact L1
canonical bytes and refuses on mismatch, per the locks.

## What L2 adds

L1 plus tamper detection: detect change, name the exact package
bytes. Additive capability in the higher reader: the L2 reader reads
L1 files (claim: readable only) and L2 envelopes (claim: readable +
intact, after the check below). It refuses `declared_level` 3/4. The
L1 reader refuses L2 envelopes, so an L1 tool cannot strip the
protection by ignoring it and saving plaintext.

## Envelope (one file, `name.motg.json`)

Canonical JSON Encoding v1, same stored-form rules as L1 (sorted
keys, two-space indent, LF, one trailing newline, integers only, no
floats/nulls, exact keys — any other key is a reject):

```json
{
  "declared_level": 2,
  "format": 1,
  "integrity": {
    "algorithm": "blake3-256",
    "manifest": {
      "package_blake3": "<hex-64>",
      "package_bytes": 1234,
      "previous_package_blake3": "<hex-64, optional>",
      "records": [
        {"blake3": "<hex-64>", "record_id": "<uuid4>"}
      ]
    }
  },
  "motg": "MOTG-001",
  "package": { "...": "the L1 package, declared_level 1, unchanged" }
}
```

- `package_blake3` = unkeyed BLAKE3-256 over the inner package's
  exact L1 canonical bytes. `package_bytes` = their length.
- Each `records[i].blake3` = BLAKE3-256 over that record's canonical
  JSON bytes (record object alone, same encoding), entries in record
  order with matching `record_id`s.
- `previous_package_blake3`, when present, names the package hash
  this version grew from (append link). Absent on first seal.
- `algorithm` is exactly `"blake3-256"` — no algorithm agility.
- No boolean `signed`/`verified`/`encrypted`/`trusted` fields.
- Limits: inner package still 5 MiB / 10,000 records / 64 KiB text
  (frozen L1); envelope cap 8 MiB. Fail closed, no partial import.

## Claims

`declared_level` is the writer's statement, not a result.

| Word | Allowed only after |
|---|---|
| Readable | L1 rules accept the inner package |
| Intact | BLAKE3-256 over the canonical bytes matches the manifest (package and every record) |
| Authentic | L3 Ed25519 verification — not built, never claimed here |
| Confidential | L4 AEAD decryption — not built, never claimed here |

**A hash is not a signature.** BLAKE3 here is unkeyed: anyone who can
edit the file can recompute the manifest and re-seal an edit. "Intact"
means intact against this manifest; it detects tampering for a holder
who already holds the package hash or manifest from a trusted source
(the summary prints `package_blake3` for that comparison, and a
re-sealed edit changes it). L2 is plaintext — readable by anyone who
has the drive. That is the level, not a defect. No keys, signatures,
nonces, or ciphertext in the file, ever.

## History

Append goes through the frozen L1 append-only rule (old records
byte-identical, new at the end, corrections supersede), then
re-seals with `previous_package_blake3` linking the prior package
hash. Saving over an existing L2 file requires append-only growth
plus that link; identical bytes are a no-op; anything else is a
conflict — refuse, no merge, no repair. Sealing an L1 file and
extracting L1 bytes back out are explicit named acts; extraction
drops the claim to readable only and says so.

Hardened Dec 28, 2026 (mapping: `HARDENING-L2-2026-12-28.md`):
`previous_package_blake3` equal to `package_blake3` (self-link) is
refused, and the summary exposes the link for comparison against a
trusted prior hash (an arbitrary link value is still only a claim —
unkeyed). Append requires at least one new record; `updated_at`
must not move backwards; a metadata-only re-seal (same records)
never overwrites. Seal/extract outputs and new-file saves are
created O_EXCL, so a file appearing after an existence check is
never overwritten unseen. Structural/canonical refusals happen
before BLAKE3 hashing (fail fast).

## Implementation notes (sandbox)

`motg_l2.py` imports the L1 reader/writer; `motg_blake3.py` is a
pure-Python, stdlib-only BLAKE3-256 (unkeyed digest only — no keyed
or derive-key mode), verified against reference vectors at lengths
0..102,400 in `tests/test_motg_l2.py`. Pure Python is slow
(~1.8 s/MiB measured on this VM; a full 5 MiB package takes seconds)
— acceptable sandbox, not a speed claim. Symlink destinations
refused, new files 0600, bounded reads, atomic replace (same
hardening posture as L1).

## Disposition

L3 (built Dec 28, 2026, proposed sandbox — `MOTG-001-L3.md`) signs
this manifest/package range with Ed25519 (no ML-DSA in v0.1)
without redefining L1 or L2. L4 locks XChaCha20-Poly1305 and is
not built. L2 here is proposed, sandbox-verified only, not frozen.
