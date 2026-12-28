# Memory on the Go (MOTG)
## A portable continuity package for memory between AI providers

**Operator Pages LLC — MOTG-001, version 0.1**
**Whitepaper draft, December 28, 2026 — local draft, not published**
**Copyright © 2026 Operator Pages LLC. All rights reserved.**

> **Status, stated first.** MOTG-001 L1 is frozen. L2 and L3 are
> proposed and built in a sandbox; they are not frozen. L4 is named
> and not built. MOTG is published for inspection in its own
> repository, is not sold, and makes no product, field-use,
> confidentiality, identity, certification, or provider-adoption
> claim. The code license is proprietary. The package format is
> readable JSON.

Authoritative working home: `muse-operator-pages/motg`.
Machine-only twin: `muse-operator-pages/motg-lite`.

---

## 1. The problem

An AI assistant accumulates memory about its user: facts,
preferences, decisions, episodes, and corrections. Today that memory
usually lives inside one provider's account, in that provider's
format, under that provider's control. Moving to another provider
means starting over, exporting whatever the provider chooses to
export, or trusting an opaque transfer.

MOTG starts from the opposite ownership rule:

> **Your memory travels with you, not with the AI provider.**

MOTG is not another AI. It is a continuity layer between AIs: one
package the user carries on storage they control — a USB drive, a
local device, or another user-controlled location — and presents to
the next provider without surrendering ownership of the record.

That sentence is the design goal, not a claim that providers accept
MOTG today. No provider importer is built or claimed.

## 2. Design rules

Five rules govern every level:

1. **No gatekeeper in the package.** No cloud account, no particular
   model, and no network access are required to read a package.
2. **Claims are earned by checks, never declared.** A file may state
   the level at which it was constructed. That statement is not a
   verification result.
3. **Fail closed.** A malformed, non-canonical, over-limit, or
   higher-level file is refused. It is not partially imported,
   silently repaired, or downgraded by a reader that does not
   understand its protections.
4. **History is append-only.** A correction is a new record that
   supersedes an old one. The superseded record stays. Historical
   records are not silently rewritten.
5. **Each protection is named separately.** Readability, integrity,
   authenticity, identification, and confidentiality are different
   claims. None may borrow the authority of another.

## 3. Four additive levels

MOTG-001 defines four progressively stronger levels. “Additive”
means capability in the higher reader: an L3 reader can read L1 and
L2 packages at their own, lower claim; an L1 reader must refuse an
L2 or L3 file rather than ignore its protections and save plaintext.

| Level | Capability | Mechanism | Status on Dec. 28, 2026 |
|---|---|---|---|
| L1 — Portable | Read, copy, export, transfer | Canonical JSON package | **Frozen; built** |
| L2 — Integrity | Detect tampering; name exact package bytes | Unkeyed BLAKE3-256 manifest | **Proposed; sandbox-built** |
| L3 — Authenticity | Verify an Ed25519 signature | Ed25519 over a domain-separated signed range | **Proposed; sandbox-built** |
| L4 — Confidentiality | Decrypt with a user-held key, then apply L1–L3 | XChaCha20-Poly1305 | **Named; not built** |

The algorithm choices are locked for v0.1 so later work does not
reopen them casually: BLAKE3-256 for L2, Ed25519 only for L3 (no
ML-DSA in v0.1), and one AEAD — XChaCha20-Poly1305 — for L4.
AES-256-GCM may be considered later only as a separately named
profile; “either algorithm” is not part of the specification.

## 4. The claim vocabulary

MOTG's central discipline is a small vocabulary, each word allowed
only after its own check succeeds:

| Claim | Allowed only after |
|---|---|
| **Readable** | The L1 canonical-package rules accept the file |
| **Intact** | BLAKE3-256 over the canonical bytes matches the L2 manifest, package and every record |
| **Authentic** | Ed25519 verification of the L3 signed range succeeds under the public key inside the file |
| **Identified** | The file is authentic **and** its public key matches a key the holder already trusts from an independent source |
| **Confidential** | AEAD decryption and authentication succeed under a user-held key (L4; not built) |

Three distinctions must never blur:

- **A hash is not a signature.** L2's BLAKE3 hash is unkeyed.
- **A signature is not encryption.** L3 remains plaintext.
- **Authentic is not identified.** A valid signature under an
  attacker's key is authentic under that key. It identifies nobody.
  The v0.1 reader does not perform this comparison; the holder does
  it manually.

No package field may assert `signed`, `verified`, `encrypted`, or
`trusted` as a boolean. The reader reports what it checked.

## 5. L1 — Portable

An L1 package is one UTF-8 file, `name.motg.json`. It needs no
account, network, model, second file, or attachment.

The stored form is Canonical JSON Encoding v1: object keys sorted
by Unicode code point, arrays in append order, two-space indent,
LF line endings, no byte-order mark, exactly one trailing newline,
integers only, no floats, and no nulls — absent means absent.
Timestamps are RFC 3339 UTC. A reader rejects a non-canonical file
instead of normalizing it back into the same package; normalization,
if it ever exists, must be an explicit act producing a new package
identity.

Each record carries portable meaning first: required
`content.text`, an optional structured `content.data` object, a
record kind, provenance, a record identifier, and a recorded-at
timestamp. Registered kinds are `fact`, `preference`, `decision`,
`episode`, `note`, and `correction`; an unknown kind is still
carried and its text shown. Provenance may name a provider, but a
reader must not fetch that provider, and an unknown provider must
not make the package unreadable.

Version 0.1 limits are explicit: a 5 MiB package, 10,000 records,
and 64 KiB of text per record. Over limit means refusal.

**L1 limit, plainly:** L1 is plaintext. Anyone who can read the
file can read the memory. That is the level, not a defect. Secrets
do not belong in an L1 package. L1 claims readability only — not
that the contents are intact, authentic, identified, confidential,
or true.

## 6. History that does not rewrite itself

A conforming writer must not change the canonical bytes of an
existing record. Change arrives as a new record appended at the
end. A correction must supersede an earlier record in the same
package; missing targets, forward references, duplicate identifiers,
and supersession cycles are refused. The superseded record remains
in the package. “Current” memory is derived — every record no later
record supersedes — never stored as a pointer that could disagree
with history.

Saving over an existing package is allowed only as append-only
growth: every previous record present and byte-identical, new
records only at the end. The same package identity with changed
old-record bytes is a conflict. The writer refuses; it does not
merge and does not repair. Importing identical bytes twice is a
no-op.

Timestamps and identifiers deserve the same honesty. Timestamps are
writer claims, not a clock of record. Package and record identifiers
are labels, not hashes; content identity begins at L2.

## 7. L2 — Integrity

L2 wraps the unchanged L1 package in an envelope containing a
manifest: unkeyed BLAKE3-256 over the inner package's exact
canonical bytes, its byte length, a BLAKE3-256 digest for each
record in order, and optionally the previous package digest linking
this version to the one it grew from. The algorithm field is
exactly `blake3-256`; there is no algorithm agility.

After the manifest matches, the reader may claim **readable +
intact**. It may not claim authentic or confidential.

**L2 limit, plainly:** because the hash is unkeyed, anyone who can
edit the file can recompute the manifest and re-seal the edit. The
re-sealed file is intact against its own new manifest. Tamper
detection therefore depends on comparing `package_blake3` with a
trusted copy held separately. L2 names exact bytes; trusted hash
custody remains the holder's responsibility. L2 is also plaintext.

Append at L2 follows the frozen L1 history rule, then re-seals with
the previous-package link. Self-links, zero-record appends,
backwards `updated_at`, and metadata-only re-seals that would
overwrite history are refused. Extracting the inner L1 package is
an explicit named act, and the claim drops to readable only.

## 8. L3 — Authenticity

L3 signs the L2 envelope with Ed25519. The signed range is exact
and domain-separated: a MOTG-specific prefix followed by the
canonical envelope bytes with only the signature field removed. The
public key, optional signer label, declared level, integrity
manifest, and inner package are all inside the signed range, so
changing any of them invalidates the signature. A signature made
over raw L2 bytes does not transplant into MOTG.

Verification is strict: canonical encodings, non-malleable signature
scalar, on-curve and prime-order-subgroup checks, and refusal of
identity and small-order keys. Structural and canonical checks run
before the manifest and signature checks, so malformed files fail
before expensive work.

After verification, the reader may claim **readable + intact +
authentic**. It may not claim identified or confidential.

**L3 limits, plainly:**

- Authentic means the holder of the private key matching the
  `public_key` in the file signed these exact bytes. Anyone can
  generate a keypair, edit the memory, re-seal, and re-sign; that
  file verifies under the new key. Identification requires
  comparing the full public key, or its printed fingerprint, with a
  trusted copy obtained independently.
- `signer_label` is inside the signed range but self-asserted.
  Signing a label does not prove the label true.
- There is no private-key field, and extra authenticity keys are
  refused. That is not a guarantee that a seed is absent: package
  content is user text, and a pasted seed in plaintext could be
  extracted by anyone holding the file. The signer refuses its own
  seed in hex in content or signer label, and readers refuse
  seed-shaped labels — but encoded or obfuscated secrets are not
  reliably detectable. Never put a seed or any secret in MOTG
  content.
- Private keys live in separate seed files with restrictive
  permissions, never in the package. Losing the seed means losing
  the ability to append to that signed history; leaking it means
  anyone can sign as that authority. Key backup, custody, rotation,
  recovery, and revocation are **not specified in v0.1**.
- Append requires the same signer key. A different signer cannot
  silently continue someone else's signed history.
- L3 is plaintext. A signature is not encryption.

## 9. L4 — Confidentiality, waiting

L4 is deliberately not built yet. Its locked mechanism is
XChaCha20-Poly1305 authenticated encryption under a user-held key.
The intended shape is: decrypt and authenticate first, then hold
the resulting L3 package and apply the L1–L3 checks. A public
signature over the sealed bytes is an L4 rule still to be specified
and built.

Until L4 exists and its decryption check succeeds, **no MOTG
package may be called confidential**. An encryption key must never
be stored inside the package it protects; an example that does so
proves recoverability of the example, not confidentiality.

Open L4 questions include key derivation or wrapping, key storage,
backup and recovery, nonce handling in copied files, and how the
outer signature binds the sealed envelope. Naming the algorithm
early prevents drift; it does not answer those questions.

## 10. Two twins: full and lite

MOTG is kept in two separate repositories with the same runtime:

- **Full** (`muse-operator-pages/motg`) — the authoritative working
  home: specifications, hardening notes, examples, tests, release
  reconciliation, license, and code. This is the human proof.
- **Lite** (`muse-operator-pages/motg-lite`) — machine-only:
  runtime code, proprietary license, and a machine-readable
  manifest naming the levels, claims, status, and file hashes. No
  human documentation, examples, or tests.

The lite runtime files are byte-identical to the full twin's. Lite
is smaller because the paperwork stays in full, not because the
engine differs. Both are proprietary; neither is sold. The package
format remains readable JSON — format readability and code licensing
are separate facts, and this paper does not merge them.

## 11. Evidence, and what it does not prove

Evidence is reported at the strength it actually has.

- **Tests.** The full suite stands at 70 tests (27 L1, 14 L2, 10 L2
  hardening, 16 L3, 3 pair/label-fix), passing locally on
  December 28, 2026. A test count is not a defect count, and
  passing tests are not proof of correctness.
- **Adversarial hardening.** Dec. 28 hardening covered, among other
  cases, symlink and FIFO destinations, deep nesting, bounded
  reads, restrictive file permissions, trailing-newline pattern
  bypasses, seed-in-content and seed-in-label refusal, self-links,
  and metadata-only re-seals. Each fix carries a regression test;
  known residuals are named in the hardening notes rather than
  hidden.
- **Formal models.** A 20-theorem Coq model built from the
  specification text compiles with no axioms. Encoders, the hash
  and the signature verifier enter as unspecified functions;
  canonical JSON and size limits are not modeled. It does not prove
  the Python implementation correct, or BLAKE3 or Ed25519 secure.
  Separately, a local 23-theorem model (sandbox, not published)
  adds the authentic-versus-identified correction; per its own
  build log (Rocq 9.3.1, `coqc` and `coqchk` exit 0, Print
  Assumptions 16/16 closed), its canonical, hash, signature, and
  trusted-key checks enter as abstract boolean inputs, so it proves
  the claim rules given those booleans — not the Python, and not
  BLAKE3 or Ed25519 security.
- **Proof bundle.** A dated proof bundle containing the formal
  work, probes, logs, and checksums was verified from a clean
  unpack. Changes are detectable by comparison with a bundle hash
  held separately. This does not establish authorship or identity.
  That bundle predates the signer-label fix and is stale; it is
  not cited here as current evidence.
- **Cryptographic cross-checks.** The pure-Python BLAKE3 was
  checked against reference vectors; the pure-Python Ed25519 was
  checked against RFC 8032 vectors and cross-checked against
  OpenSSL in both directions. Both implementations exist so MOTG
  works offline with the standard library only. The Ed25519 code
  is **not constant-time** and is not a production signing
  implementation; production use should adopt an audited library.
  The pure-Python BLAKE3 is slow; no speed claim is made.

Inspection continues. Defects found after a release are recorded
with stable identifiers, fixed only at explicit approval, and
regression-tested. A clean test run is a snapshot, not a permanent
verdict, and this paper does not claim the implementation is
defect-free.

## 12. Open problems, named

The following are unresolved in v0.1 and are not softened here:

1. **Trusted hash and key custody.** L2 needs a trusted
   `package_blake3`; identification needs a trusted public key.
   How ordinary users obtain, store, and compare those values is
   unspecified.
2. **Key lifecycle.** Backup, rotation, recovery, and revocation
   for L3 signing keys — and, later, L4 encryption keys — are
   unspecified. Losing a key currently means losing append or,
   at L4, losing the memory.
3. **Concurrent writers.** Two writers appending to copies of the
   same package can fork history. Fork and rollback detection
   beyond the previous-hash link is open; there is no merge rule,
   by design, and no fork-resolution rule yet either.
4. **Production cryptography.** Constant-time, audited
   implementations must replace or wrap the sandbox pure-Python
   code before any production claim.
5. **Provider importers.** No AI provider reads or writes MOTG
   today. Interoperability is the goal that would make the package
   useful; it is not an existing fact.
6. **Field use.** MOTG has not been used in the field, with real
   users, on real drives, over real time. Sandbox verification is
   not field evidence.
7. **Content truth.** MOTG can show a record is readable, intact,
   authentic, or identified. It cannot show the record is true,
   complete, or fairly obtained. Provenance fields are claims by
   the writer.
8. **Privacy beyond confidentiality.** Even at L4, file size,
   timing, and the existence of a package may leak information.
   Metadata privacy is unaddressed.

## 13. What MOTG does not claim

For the avoidance of doubt, MOTG-001 v0.1 does not claim:

- confidentiality at any built level;
- identity from a signature alone;
- truth, completeness, or legal admissibility of any record;
- quantum safety, FIPS validation, CNSA compliance, or any
  certification or endorsement;
- provider adoption, interoperability, customers, sales, or field
  deployment;
- production readiness of the sandbox implementations;
- that L2 or L3 is frozen — both remain proposed;
- that tests, theorems, or a sealed bundle prove the
  implementation correct.

Ed25519 is not post-quantum cryptography, and nothing in this paper
should be read as a post-quantum claim.

## 14. Roadmap, gated

Work proceeds only through explicit gates, in this order of
honesty before features:

1. Keep the full and lite twins matching; every fix lands in both
   or in neither, with hashes to show it.
2. Continue adversarial inspection; fix verified defects with
   stable identifiers and regression tests.
3. Specify trusted hash/key comparison and the key lifecycle
   before asking users to rely on L2 or L3.
4. Replace sandbox cryptography with audited implementations for
   any production path, keeping the offline requirement.
5. Open L4 only as its own specified, reviewed build — key outside
   the package, decrypt-then-verify, outer signature defined.
6. Build provider importers only against the frozen L1 package,
   so interoperability never redefines the record.

No step is promised on a date. A level opens when its predecessor's
claims are honest, not when a schedule demands it.

## 15. Conclusion

Memory is becoming part of a person's working life. The question
is whether that memory belongs to the person or to whichever
provider happened to collect it.

MOTG's answer is a package the user carries, in a format anyone can
read, with protections added one named level at a time and claims
allowed only after the check that earns them. L1 is frozen. L2 and
L3 are proposed and sandbox-built. L4 waits. The limits are part
of the design, printed where the claims are.

Proof, not promise.

---

*Draft prepared December 28, 2026, from MOTG-001 L1–L3
specifications, the release reconciliation, hardening notes, and
formal-model records in the authoritative repository. Local draft
only — not published, not sent, and not a product claim. Operator
Pages LLC. Code license: proprietary. Package format: readable
JSON.*
