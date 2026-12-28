"""MOTG L2 hardening regressions, Dec 28 2026 (MOTG-L2-H-01..09).

Each test names the reproduced probe vector it closes; mapping in
HARDENING-L2-2026-12-28.md. L1 frozen code untouched.
"""
import copy
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import motg
import motg_l2
from motg import MotgRefusal

REC1 = {"content": {"text": "Dan prefers offline tools."},
        "kind": "preference", "provenance": {"by": "user"},
        "record_id": "a1b2c3d4-e5f6-4a7b-8c9d-001122334455",
        "recorded_at": "2026-12-28T17:39:00Z"}
REC2 = {"content": {"text": "MOTG L1 frozen Dec 28."},
        "kind": "decision", "provenance": {"by": "user"},
        "record_id": "b1b2c3d4-e5f6-4a7b-8c9d-001122334455",
        "recorded_at": "2026-12-28T17:40:00Z"}
REC3 = {"content": {"text": "Appended at L2."},
        "kind": "note", "provenance": {"by": "user"},
        "record_id": "c1b2c3d4-e5f6-4a7b-8c9d-001122334455",
        "recorded_at": "2026-12-28T19:00:00Z"}


def make_pkg():
    return motg.create_package(
        [copy.deepcopy(REC1), copy.deepcopy(REC2)],
        package_id="6f1c2c3e-4a5b-4c6d-8e7f-112233445566",
        created_at="2026-12-28T17:39:00Z")


class L2HardeningTests(unittest.TestCase):
    def test_h01_previous_self_link_refused(self):
        env = motg_l2.seal_package(make_pkg())
        env["integrity"]["manifest"]["previous_package_blake3"] = \
            env["integrity"]["manifest"]["package_blake3"]
        with self.assertRaises(MotgRefusal):
            motg_l2.validate_envelope(env)
        pkg = make_pkg()
        own = motg_l2.build_manifest(pkg)["package_blake3"]
        with self.assertRaises(MotgRefusal):
            motg_l2.seal_package(pkg, previous_package_blake3=own)

    def test_h02_summary_exposes_previous_link(self):
        env = motg_l2.seal_package(make_pkg())
        self.assertNotIn("previous_package_blake3",
                         motg_l2.summary(env, 2))
        env2 = motg_l2.append_records(
            env, [copy.deepcopy(REC3)],
            updated_at="2026-12-28T19:00:00Z")
        s = motg_l2.summary(env2, 2)
        self.assertEqual(
            s["previous_package_blake3"],
            env["integrity"]["manifest"]["package_blake3"])
        self.assertIn("previous_package_blake3", s["intact_against"])

    def test_h03_append_zero_records_refused(self):
        env = motg_l2.seal_package(make_pkg())
        with self.assertRaises(MotgRefusal):
            motg_l2.append_records(env, [],
                                   updated_at="2026-12-28T19:00:00Z")

    def test_h04_updated_at_backwards_refused(self):
        env = motg_l2.seal_package(make_pkg())
        with self.assertRaises(MotgRefusal):
            motg_l2.append_records(env, [copy.deepcopy(REC3)],
                                   updated_at="2020-01-01T00:00:00Z")
        # Fractional-second ordering is by instant, not lexically.
        env2 = motg_l2.append_records(
            env, [copy.deepcopy(REC3)],
            updated_at="2026-12-28T17:39:00.500Z")
        motg_l2.validate_envelope(env2)

    def test_h05_metadata_only_reseal_save_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "m.motg.json"
            env = motg_l2.seal_package(make_pkg())
            motg_l2.save_envelope(p, env)
            before = p.read_bytes()
            pkg = make_pkg()
            pkg["updated_at"] = "2026-12-28T20:00:00Z"
            resealed = motg_l2.seal_package(
                pkg, previous_package_blake3=
                env["integrity"]["manifest"]["package_blake3"])
            with self.assertRaises(MotgRefusal):
                motg_l2.save_envelope(p, resealed)
            self.assertEqual(p.read_bytes(), before)

    def test_h06_type_errors_refuse_not_crash(self):
        for bad in (b"a" * 64, 123, 1.5, True):
            with self.assertRaises(MotgRefusal):
                motg_l2.build_manifest(make_pkg(), bad)
        env = motg_l2.seal_package(make_pkg())
        for bad in (123, {"x": 1}, "record", None):
            with self.assertRaises(MotgRefusal):
                motg_l2.append_records(env, bad)

    def test_h07_summary_level_misuse_refused(self):
        env = motg_l2.seal_package(make_pkg())
        for level in (0, 3, 4, True, "2", 2.0):
            with self.assertRaises(MotgRefusal):
                motg_l2.summary(env, level)

    def test_h08_create_only_never_overwrites_unseen(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            p = d / "m.motg.json"
            env = motg_l2.seal_package(make_pkg())
            motg_l2.save_envelope(p, env)
            before = p.read_bytes()
            grown = motg_l2.append_records(
                env, [copy.deepcopy(REC3)],
                updated_at="2026-12-28T19:00:00Z")
            # Growth-compatible, but create_only (seal --out shape)
            # must refuse rather than overwrite the existing file.
            with self.assertRaises(MotgRefusal):
                motg_l2.save_envelope(p, grown, create_only=True)
            self.assertEqual(p.read_bytes(), before)
            # extract-l1 --out shape: existing victim untouched.
            victim = d / "victim.motg.json"
            victim.write_text("victim")
            self.assertEqual(motg_l2.main(
                ["extract-l1", str(p), "--out", str(victim)]), 3)
            self.assertEqual(victim.read_text(), "victim")
            # New-file save is O_EXCL 0600.
            fresh = d / "fresh.motg.json"
            self.assertEqual(motg_l2.save_envelope(fresh, env), "written")
            self.assertEqual(oct(fresh.stat().st_mode & 0o777), "0o600")

    def test_h09_structural_refusals_before_hashing(self):
        env = motg_l2.seal_package(make_pkg())
        bad = copy.deepcopy(env)
        bad["integrity"]["manifest"]["records"] = \
            [{"blake3": "0" * 64, "record_id": REC1["record_id"]}] * 20000
        with self.assertRaises(MotgRefusal):
            motg_l2.validate_envelope(bad)
        bad = copy.deepcopy(env)
        bad["integrity"]["manifest"]["package_bytes"] = 10 ** 30
        with self.assertRaises(MotgRefusal):
            motg_l2.validate_envelope(bad)
        bad = copy.deepcopy(env)
        bad["integrity"]["manifest"]["records"][0]["extra"] = 1
        with self.assertRaises(MotgRefusal):
            motg_l2.validate_envelope(bad)
        # Non-canonical stored form refuses (canonical check first).
        data = motg_l2.envelope_bytes(env)
        with self.assertRaises(MotgRefusal):
            motg_l2.parse_envelope(data.replace(b"\n", b"\r\n"))

    def test_expected_rejections_still_refuse(self):
        env = motg_l2.seal_package(make_pkg())
        for mutate in (
            lambda e: e["integrity"]["manifest"].__setitem__(
                "package_blake3",
                e["integrity"]["manifest"]["package_blake3"].upper()),
            lambda e: e["integrity"].__setitem__("algorithm", "BLAKE3-256"),
            lambda e: e["integrity"]["manifest"].__setitem__("records", {}),
            lambda e: e["integrity"]["manifest"]["records"][0]
            .__setitem__("record_id", 7),
        ):
            bad = copy.deepcopy(env)
            mutate(bad)
            with self.assertRaises(MotgRefusal):
                motg_l2.validate_envelope(bad)
        with tempfile.TemporaryDirectory() as d:
            fifo = Path(d) / "fifo.motg.json"
            os.mkfifo(fifo)
            with self.assertRaises(MotgRefusal):
                motg_l2.read_any(fifo)


if __name__ == "__main__":
    unittest.main()
