# MOTG-001 v0.1 — L1 Portable package (frozen)

Memory on the Go. Owner: Operator Pages LLC. Status: frozen; this
sandbox implements L1 only, reconciled to the Dec 28, 2026 locks.
Published Dec 28, 2026 in muse-operator-pages/motg (authoritative repo). The product is not another AI; it is the continuity
layer between them — memory the user carries on a USB drive or local
device they control, moving between providers without surrendering
ownership.

## Levels: additive capability, not "always plaintext"

| Level | Holder can | Must not claim |
|---|---|---|
| L1 Portable | Read, copy, export, transfer the package | Intact, authentic, confidential |
| L2 Integrity | L1, plus detect tamper, name exact package bytes | Authentic, confidential |
| L3 Authenticity | L2, plus verify an Ed25519 signer | Confidential |
| L4 Confidentiality | Decrypt with a user-held key, then L1–L3 on the result | Any of the above without a successful check |

Additivity lives in the higher reader: L4 can do L3, L3 can do L2,
L2 can do L1. **A lower reader must refuse a higher file.** An L1 tool
that "ignores the signature and saves" would strip history's
protection. L4 is the one place a plaintext superset breaks:
ciphertext is not human-readable memory; decrypt, then you hold an L3
package. A public signature check over the sealed bytes (outer
signature) is an L4 rule, not built now. L1/L2 files are readable by
anyone who has the drive — that is the level, not a defect.

Algorithm locks: L2 unkeyed BLAKE3-256 (a hash is not a signature);
L3 Ed25519 only, no ML-DSA in v0.1 (a signature is not encryption);
L4 one AEAD, **XChaCha20-Poly1305** (random nonces safe at that size;
AES-256-GCM nonce-reuse failure fits copied files badly and may be a
later named profile — "XChaCha20-Poly1305 or AES-256-GCM" does not
survive into the spec). Named so later levels do not reopen the
choice; none of it is in the L1 build. No cryptographic code here.

## Claims

`declared_level` is the writer's statement of which construction it
used. It is not a result.

| Word | Allowed only after |
|---|---|
| Readable | The L1 rules below accept the file |
| Intact | BLAKE3-256 over the canonical bytes matches the manifest |
| Authentic | Ed25519 verification of that signed range succeeds |
| Confidential | AEAD decryption and tag check succeed |

No field may say `signed`, `verified`, `encrypted`, or `trusted` as a
boolean.

## L1 package

One UTF-8 file, `name.motg.json`. No account, no network, no model,
no second file, no attachment. Anything the owner needs in v0.1 is
inside the file.

Stored form is **Canonical JSON Encoding v1**: object keys sorted by
Unicode code point; arrays keep their order; two-space indent; LF
only; no BOM; exactly one trailing newline; integers only, no floats,
no nulls (absent means absent); strings UTF-8 JSON, controls escaped,
solidus not escaped; timestamps RFC 3339 UTC with `Z`. Readers reject
non-canonical files and must not pretty-print them back into the same
package. Normalization, if it ever exists, writes a new `package_id`
and is an explicit act.

```json
{
  "created_at": "2026-12-28T17:39:00Z",
  "declared_level": 1,
  "format": 1,
  "motg": "MOTG-001",
  "owner_label": "optional human label",
  "package_id": "6f1c2c3e-4a5b-4c6d-8e7f-112233445566",
  "records": [],
  "updated_at": "2026-12-28T17:39:00Z"
}
```

`declared_level` must be 1, `format` must be 1, `motg` must be
`"MOTG-001"`. Any other top-level key is a reject. `owner_label` may
be omitted. `package_id` and every `record_id` are lowercase UUID
version-4 strings — labels, not hashes; content identity starts at
L2. `created_at`/`updated_at` are writer claims, not a clock of
record.

Each record (exactly these keys; `supersedes` optional):

```json
{
  "content": {
    "text": "The sentence the next provider must be able to read."
  },
  "kind": "preference",
  "provenance": {
    "by": "user",
    "label": "optional"
  },
  "record_id": "a1b2c3d4-e5f6-4a7b-8c9d-001122334455",
  "recorded_at": "2026-12-28T17:39:00Z"
}
```

- `content.text` is required and is the portable meaning.
  `content.data`, if present, is a JSON object of strings, integers,
  booleans, arrays, and objects, kept byte-for-byte under the
  canonical rules.
- `provenance.by` is required; `label` and `provider` optional.
  `provider` may name a vendor; a reader must not fetch it, and an
  unknown provider must not make the file unreadable.
- `kind` is lowercase `[a-z][a-z0-9_]{0,31}`. Registered for
  interpretation: `fact`, `preference`, `decision`, `episode`,
  `note`, `correction`. Unknown kinds are still carried; the reader
  shows `content.text`.
- `supersedes`, when present, is an earlier `record_id` in the same
  file. Missing target, forward reference, duplicate id, or a cycle
  is a reject. A correction must supersede something. The superseded
  record stays in `records`. Current memory is derived: every record
  no later record supersedes. No stored "current" pointer.

## History rule

A conforming writer must not change the canonical bytes of an
existing record. A change is a new record appended at the end; array
order is append order. Saving a package that already exists is
allowed only when every previous record is still present and
byte-identical, with new records only at the end. Same `package_id`
and different bytes for an old record is a conflict: refuse, do not
merge, do not repair. Same file bytes imported twice is a no-op.

## Limits and failure

v0.1 limits: 5 MiB package, 10,000 records, 64 KiB of
`content.text`. Over limit is a reject. Fail closed: invalid JSON,
bad canonical form, wrong level, duplicate id, or a broken
supersedes chain means the package is not readable. No partial
import.

## Deliberately not in this file

No hashes, signatures, public keys, nonces, or ciphertext. No
private key and no encryption key, ever, in the package. No cloud
account id.

## Disposition

L1 is specified tightly enough to implement a reader and writer
without inventing structure. L2's job, when it starts, is to hash
these exact bytes and refuse on mismatch; it should not redefine the
package.
