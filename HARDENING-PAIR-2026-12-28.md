# MOTG pair fix — Dec 28, 2026
Dan approval: "Fix MOTG pair first" 12:21 CST. Other 15 defects open.
No publish in this task.
- OP-D-20261228-27 trailing-LF: Python `$` matched before final LF.
  Probe before: kind "correction\n" and UUID+\n ACCEPTED readable.
  Fix: all MOTG patterns `\Z` (UUID/kind/timestamp L1, hex64 L2,
  hex64/128 L3); JSON Schema patterns end `(?![\s\S])`.
  Regression test_op_d_20261228_27_* covers kind, package/record ID,
  manifest hash, previous link, public_key, signature + clean controls.
- OP-D-20261228-28 seed claim: "cannot be carried by construction"
  was false (seed in content.data signed authentic). Claim corrected
  in MOTG-001-L3.md/README: no private-key field, but user content
  could carry a pasted seed, plaintext extractable. Signer now
  refuses signing a package carrying its own seed hex (either case).
  Regression test_op_d_20261228_28_*.
  Limit: a seed encoded/obfuscated, or another signer's seed in
  content, is not detected — never put secrets in MOTG content.
Verified: python3 -B -m unittest discover -s tests -> 70 tests OK.
Sample package_blake3 unchanged 0d07cba0...bc4b0 (full in summary).

- OP-D-20261228-29 signer_label seed (break found after packaging,
  Dan: "Fix-harden"): seed passed as signer_label signed authentic
  and the extracted seed continued the history. Signer now screens
  the label (exact/upper/embedded/separator-split hex); readers
  refuse any seed-shaped label (64+ hex run) and control/format
  (bidi/zero-width) characters. Regression
  test_op_d_20261228_29_signer_label_seed_refused. Limit: an
  encoded/obfuscated seed, or another signer's seed split below
  the hex-run screen in content, is still not detected.
