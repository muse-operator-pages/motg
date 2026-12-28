# MOTG L2 hardening — Dec 28, 2026 (Dan order: harden and test)

Approval: Dan, Dec 28 2026 ~12:04 CST "Harden and test" (L2, after
external recomputation VALID at declared level 2). Scope: adversarial
fail-closed hardening of the L2 sandbox only. No L3, no publish, no
format change, frozen L1 untouched (`motg.py` sha256
`89b3784f1523039f40586ce1fd635ab2271355d6e5342f599548ec1313ccd143`
before and after). Sample envelope unchanged (sha256
`b209cd9688859fadb6ac0c578795cc99d4447e024d6dfe1c8d8a1c729e852ab6`,
package_blake3
`0d07cba047ab1e27c5434417cb4ad642ca668b6c8228d0ed454bf72a209bc4b0`).

Method: probe-before on the pre-fix code (`motg_l2.py` sha256
`99d41f1e…3310e`), fix, regression test per vector. Post-fix
`motg_l2.py` sha256
`923fbf450f12592af49cef18a99801b39eb49b4bebfded1b481b297a3636cd50`.
All rows reproduced locally (this VM, Python 3.12); refusals are
expected rejections, not verifier errors. Defect count (9 vectors)
is separate from test count (51 total = 27 L1 + 14 L2 + 10 new
hardening tests in `tests/test_motg_l2_hardening.py`).

| ID | Probe before (reproduced) | Fix | Regression test |
|---|---|---|---|
| MOTG-L2-H-01 | `previous_package_blake3 == package_blake3` self-link validated | Refused in `validate_envelope` and `build_manifest`/`seal_package` | `test_h01_previous_self_link_refused` |
| MOTG-L2-H-02 | Summary hid `previous_package_blake3`; append link uncheckable by holder | Summary exposes link + compare instruction when present | `test_h02_summary_exposes_previous_link` |
| MOTG-L2-H-03 | Append of zero records re-sealed with new hash/link | Append requires ≥1 new record | `test_h03_append_zero_records_refused` |
| MOTG-L2-H-04 | Append with `updated_at` in 2020 accepted | `updated_at` instant must not move backwards (append + save; fractional seconds by instant) | `test_h04_updated_at_backwards_refused` |
| MOTG-L2-H-05 | Save over existing file with same records, only `updated_at` changed, accepted | Non-identical save requires strict record growth | `test_h05_metadata_only_reseal_save_refused` |
| MOTG-L2-H-06 | `previous` as bytes/int and `new_records=123` crashed `TypeError` | Type guards refuse with `MotgRefusal` | `test_h06_type_errors_refuse_not_crash` |
| MOTG-L2-H-07 | `summary(env, 3)` / `summary(pkg, True)` emitted readable+intact/readable | Level must be int 1 or 2, else refused, no claim | `test_h07_summary_level_misuse_refused` |
| MOTG-L2-H-08 | CLI seal/extract checked `lexists` then saved; a growth-compatible file appearing in between would be overwritten unseen; new-file save used atomic replace | `write_new_file` O_EXCL 0600 + fsync + readback for seal/extract outputs and new-file saves; `save_envelope(create_only=True)` | `test_h08_create_only_never_overwrites_unseen` |
| MOTG-L2-H-09 | Malformed manifest on ~1 MiB envelope refused only after 1.57 s of hashing; CRLF envelope after 3.24 s | Structural checks (manifest caps, entry shape/id/hex, inner L1 structure) before BLAKE3; canonical-form compare before manifest validation in `parse_envelope`. Re-probe: 0.00 s / 0.01 s | `test_h09_structural_refusals_before_hashing` |

Expected rejections re-confirmed (not new defects): uppercase
hex, `BLAKE3-256` algorithm case, manifest records as object,
non-string entry `record_id`, duplicate JSON keys, 6000-digit
integer, FIFO read, double envelope, declared_level 2.0/true/"2",
transfer via symlinked dir, seal CLI over existing file (exit 3,
victim untouched). One mutated record byte still refuses
(manifest mismatch); L1 reader still refuses the L2 envelope.

## Verification

`python3 -B -m unittest discover -s tests` → Ran 51 tests, OK,
exit 0 (Dec 28, 2026 ~12:10 CST, this VM). CLI summary of the
sample still claims readable + intact, not authentic/confidential,
full package_blake3 above. That shows these vectors now refuse and
prior suites still pass; it does not show L2 is complete, frozen,
or field-proven.

## Residuals, named not hidden

- Unkeyed hash stands: a re-sealed edit validates against its own
  manifest; arbitrary `previous_package_blake3` values are claims.
  Detection needs a trusted `package_blake3` (and prior hash)
  held separately. Rollback to an older valid envelope and forks
  from one parent both validate; holder comparison is the control.
- Pure-Python BLAKE3: valid ~1 MiB envelope parse 3.30 s measured;
  a full-size package is seconds-scale. Bounded (8 MiB envelope,
  5 MiB inner), not a speed claim.
- Concurrent-writer save race on an existing file remains
  (check-then-atomic-replace, no lock; single-writer assumption).
  Hardlinked destination: save replaces the path, the other link
  keeps old bytes (atomic-rename semantics).
- L2 is plaintext, readable by anyone with the drive — the level,
  not a defect. L3 Ed25519 / L4 XChaCha20-Poly1305 named, unbuilt.
  Proposed sandbox v0.1, not frozen, license TBD, no field use.
