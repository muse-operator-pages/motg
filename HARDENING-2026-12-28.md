# MOTG L1 hardening — Dec 28, 2026 (Dan order: "Harden l1")

Scope: implementation hardening inside the frozen MOTG-001 L1 locks.
No format change, no L2, no cryptographic code, nothing published/sent.
Approval: Dan, Dec 28, 2026 11:48 AM CST. Evidence class: reproduced
(probe before fix, regression test after). Artifact: `motg.py`
sha256 `89b3784f1523039f40586ce1fd635ab2271355d6e5342f599548ec1313ccd143`.
Command: `python3 -B -m unittest discover -s tests` → 27 tests OK
(20 frozen-lock tests + 7 hardening tests; test count ≠ defect count).

| ID | Vector (probe result before) | Fix | Test |
|---|---|---|---|
| MOTG-H-01 | 3000-deep `content.data` nesting crashed reader (RecursionError, traceback) in validate/canonical/parse | Iterative checker; encodability part of acceptance; RecursionError → refusal | test_h01 |
| MOTG-H-02 | Lone-surrogate object key accepted by validate, crashed canonical (UnicodeEncodeError); 5000-digit int crashed canonical (ValueError) | Keys UTF-8-checked; encode errors → refusal | test_h02 |
| MOTG-H-03 | Non-ASCII digits in timestamp accepted (Python `\d`); 7-digit fraction refused though RFC 3339 allows | ASCII `[0-9]` only; any fractional digits validated | test_h03 |
| MOTG-H-04 | **Predictable `name.tmp` symlink redirected save onto victim file (victim overwritten)** | `mkstemp` O_EXCL unpredictable temp in same dir + replace + dir fsync | test_h04 |
| MOTG-H-05 | Transfer to dangling symlink wrote through to link target; save over symlink replaced link silently | Symlinked save/transfer destinations refused; transfer creates O_EXCL, partial-file cleanup | test_h05 |
| MOTG-H-06 | FIFO package hung reader forever; oversize file fully loaded before limit check | Regular-file check before read; bounded read (limit+1) for package/records/import/transfer-compare | test_h06 |
| MOTG-H-07 | New plaintext packages created umask-default (0660 observed) | New files 0600; existing package mode preserved on save; FAT/no-mode filesystems best-effort | test_h07 |

Expected rejections above are verifier refusals working as designed,
not verifier errors. No indeterminate results counted as passes.

## Residual / not fixed (named, not hidden)

- Concurrent writers: save is check-then-replace without a lock; two
  simultaneous appends can race (second check usually refuses, but the
  window exists). Single-writer assumption stands for v0.1 sandbox.
- Leap-second (`:60`) and year-`0000` timestamps are refused
  (fail-closed narrowing of RFC 3339; ordinary UTC only).
- Deep-but-encodable nesting acceptance depends on the runtime
  recursion limit; beyond it the reader refuses rather than crashes.
- L1 remains plaintext, readable by anyone with the drive. 0600 is
  hygiene, not confidentiality. No intact/authentic/confidential claim.
- Records-file CLI input bound is 10 MiB (2× package limit) — an
  implementation input bound, not a format rule.
