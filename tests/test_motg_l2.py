import copy
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import motg
import motg_l2
from motg import MotgRefusal
from motg_blake3 import blake3_256_hex

# Reference BLAKE3 vectors, pattern input bytes(i % 251), generated
# with the reference implementation (blake3 1.0.12) Dec 28, 2026.
VECTORS = {
    0: "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
    1: "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
    64: "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
    65: "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee",
    1023: "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11",
    1024: "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
    1025: "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
    2048: "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
    3072: "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2",
    10240: "dccc225642830d32489c56d1e65478fb790324dc9ebbcc0de9aaa64944e6fe7e",
    102400: "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085",
}

REC1 = {"content": {"text": "Dan prefers offline tools."},
        "kind": "preference", "provenance": {"by": "user"},
        "record_id": "a1b2c3d4-e5f6-4a7b-8c9d-001122334455",
        "recorded_at": "2026-12-28T17:39:00Z"}
REC2 = {"content": {"text": "MOTG L1 frozen Dec 28."},
        "kind": "decision", "provenance": {"by": "user"},
        "record_id": "b1b2c3d4-e5f6-4a7b-8c9d-001122334455",
        "recorded_at": "2026-12-28T17:40:00Z"}


def make_pkg():
    return motg.create_package(
        [copy.deepcopy(REC1), copy.deepcopy(REC2)],
        package_id="6f1c2c3e-4a5b-4c6d-8e7f-112233445566",
        created_at="2026-12-28T17:39:00Z")


class Blake3Tests(unittest.TestCase):
    def test_reference_vectors(self):
        for n, expected in VECTORS.items():
            data = bytes(i % 251 for i in range(n))
            self.assertEqual(blake3_256_hex(data), expected, f"len {n}")

    def test_one_byte_change_changes_hash(self):
        self.assertNotEqual(blake3_256_hex(b"change order."),
                            blake3_256_hex(b"change order!"))


class EnvelopeTests(unittest.TestCase):
    def test_seal_validate_summary_claims(self):
        env = motg_l2.seal_package(make_pkg())
        data = motg_l2.envelope_bytes(env)
        parsed = motg_l2.parse_envelope(data)
        s = motg_l2.summary(parsed, 2)
        self.assertEqual(s["claim"], ["readable", "intact"])
        self.assertEqual(s["not_claimed"], ["authentic", "confidential"])
        self.assertEqual(s["records"], 2)
        # Inner package is byte-identical to the L1 stored form.
        self.assertEqual(motg_l2.extract_l1(parsed),
                         motg.canonical_bytes(make_pkg()))

    def test_tampered_record_refused(self):
        env = motg_l2.seal_package(make_pkg())
        env["package"]["records"][0]["content"]["text"] = "Edited later."
        with self.assertRaises(MotgRefusal):
            motg_l2.validate_envelope(env)

    def test_tampered_manifest_refused(self):
        env = motg_l2.seal_package(make_pkg())
        m = env["integrity"]["manifest"]
        m["package_blake3"] = "0" * 64
        with self.assertRaises(MotgRefusal):
            motg_l2.validate_envelope(env)
        env = motg_l2.seal_package(make_pkg())
        env["integrity"]["manifest"]["records"] = \
            env["integrity"]["manifest"]["records"][::-1]
        with self.assertRaises(MotgRefusal):
            motg_l2.validate_envelope(env)

    def test_resealed_edit_changes_trusted_hash(self):
        # Unkeyed hash limit, named: an editor can re-seal, but the
        # package hash changes, so a trusted copy catches it.
        env = motg_l2.seal_package(make_pkg())
        trusted = env["integrity"]["manifest"]["package_blake3"]
        pkg = make_pkg()
        pkg["records"][0]["content"]["text"] = "Edited and re-sealed."
        env2 = motg_l2.seal_package(pkg)
        motg_l2.validate_envelope(env2)  # intact against its own manifest
        self.assertNotEqual(
            env2["integrity"]["manifest"]["package_blake3"], trusted)

    def test_exact_keys_algorithm_and_no_bool_claims(self):
        env = motg_l2.seal_package(make_pkg())
        env["extra"] = 1
        with self.assertRaises(MotgRefusal):
            motg_l2.validate_envelope(env)
        env = motg_l2.seal_package(make_pkg())
        env["integrity"]["algorithm"] = "sha256"
        with self.assertRaises(MotgRefusal):
            motg_l2.validate_envelope(env)
        env = motg_l2.seal_package(make_pkg())
        env["integrity"]["verified"] = True
        with self.assertRaises(MotgRefusal):
            motg_l2.validate_envelope(env)

    def test_noncanonical_envelope_refused(self):
        env = motg_l2.seal_package(make_pkg())
        data = motg_l2.envelope_bytes(env)
        with self.assertRaises(MotgRefusal):
            motg_l2.parse_envelope(data + b"\n")
        with self.assertRaises(MotgRefusal):
            motg_l2.parse_envelope(
                json.dumps(env).encode())  # compact, not canonical


class LevelRefusalTests(unittest.TestCase):
    def test_l1_reader_refuses_l2_envelope(self):
        data = motg_l2.envelope_bytes(motg_l2.seal_package(make_pkg()))
        with self.assertRaises(MotgRefusal):
            motg.parse_package(data)

    def test_l2_reader_reads_l1_readable_only(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "m.motg.json"
            motg.save_package(p, make_pkg())
            obj, _, level = motg_l2.read_any(p)
            self.assertEqual(level, 1)
            s = motg_l2.summary(obj, level)
            self.assertEqual(s["claim"], "readable")
            self.assertIn("intact", s["not_claimed"])

    def test_l2_reader_refuses_higher(self):
        with tempfile.TemporaryDirectory() as d:
            for level in (0, 3, 4):
                p = Path(d) / f"m{level}.motg.json"
                pkg = make_pkg()
                pkg["declared_level"] = level
                p.write_bytes(motg_l2._canonical_json_bytes(pkg))
                with self.assertRaises(MotgRefusal):
                    motg_l2.read_any(p)
            # Envelope relabeled level 3 also refused.
            env = motg_l2.seal_package(make_pkg())
            env["declared_level"] = 3
            p = Path(d) / "env3.motg.json"
            p.write_bytes(motg_l2._canonical_json_bytes(env))
            with self.assertRaises(MotgRefusal):
                motg_l2.read_any(p)


class HistoryAndFileTests(unittest.TestCase):
    def test_append_links_previous_and_keeps_history(self):
        env = motg_l2.seal_package(make_pkg())
        old_hash = env["integrity"]["manifest"]["package_blake3"]
        rec3 = copy.deepcopy(REC2)
        rec3["record_id"] = "c1b2c3d4-e5f6-4a7b-8c9d-001122334455"
        rec3["content"]["text"] = "Appended at L2."
        env2 = motg_l2.append_records(env, [rec3],
                                      updated_at="2026-12-28T18:00:00Z")
        motg_l2.validate_envelope(env2)
        self.assertEqual(
            env2["integrity"]["manifest"]["previous_package_blake3"],
            old_hash)
        self.assertEqual(env2["package"]["records"][:2],
                         env["package"]["records"])

    def test_save_growth_rules_and_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "m.motg.json"
            env = motg_l2.seal_package(make_pkg())
            self.assertEqual(motg_l2.save_envelope(p, env), "written")
            self.assertEqual(oct(p.stat().st_mode & 0o777), "0o600")
            self.assertEqual(motg_l2.save_envelope(p, env), "no-op")
            # Re-sealed different history over the same file: refused.
            pkg = make_pkg()
            pkg["records"][0]["content"]["text"] = "Rewritten history."
            with self.assertRaises(MotgRefusal):
                motg_l2.save_envelope(p, motg_l2.seal_package(pkg))
            link = Path(d) / "link.motg.json"
            link.symlink_to(p)
            with self.assertRaises(MotgRefusal):
                motg_l2.save_envelope(link, env)

    def test_transfer_and_cli_smoke(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            l1 = d / "m.motg.json"
            motg.save_package(l1, make_pkg())
            l2 = d / "m2.motg.json"
            self.assertEqual(
                motg_l2.main(["seal", str(l1), "--out", str(l2)]), 0)
            self.assertEqual(motg_l2.main(["validate", str(l2)]), 0)
            self.assertEqual(motg_l2.main(["validate", str(l1)]), 0)
            usb = d / "usb"
            self.assertEqual(
                motg_l2.main(["transfer", str(l2), str(usb)]), 0)
            self.assertEqual((usb / "m2.motg.json").read_bytes(),
                             l2.read_bytes())
            out = d / "back.motg.json"
            self.assertEqual(motg_l2.main(
                ["extract-l1", str(l2), "--out", str(out)]), 0)
            self.assertEqual(out.read_bytes(), l1.read_bytes())


if __name__ == "__main__":
    unittest.main()
