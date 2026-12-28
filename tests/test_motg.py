"""MOTG-001 L1 locks tests. Run: python3 -m unittest discover -s tests -v"""
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import motg  # noqa: E402

PKG_ID = "6f1c2c3e-4a5b-4c6d-8e7f-112233445566"
R1 = "a1b2c3d4-e5f6-4a7b-8c9d-001122334455"
R2 = "b2c3d4e5-f6a7-4b8c-9d0e-112233445566"
R3 = "c3d4e5f6-a7b8-4c9d-8e0f-223344556677"
TS = "2026-12-28T17:39:00Z"


def record(rid=R1, kind="preference",
           text="The sentence the next provider must be able to read.", **kw):
    rec = {"content": {"text": text}, "kind": kind,
           "provenance": {"by": "user"}, "record_id": rid, "recorded_at": TS}
    rec.update(kw)
    return rec


def package(records=None, **kw):
    pkg = {"created_at": TS, "declared_level": 1, "format": 1,
           "motg": "MOTG-001", "package_id": PKG_ID,
           "records": records if records is not None else [record()],
           "updated_at": TS}
    pkg.update(kw)
    return pkg


class CanonicalTests(unittest.TestCase):
    def test_round_trip_exact_bytes(self):
        data = motg.canonical_bytes(package(owner_label="optional human label"))
        self.assertTrue(data.endswith(b"}\n"))
        self.assertFalse(data.endswith(b"}\n\n"))
        self.assertNotIn(b"\r", data)
        self.assertEqual(motg.parse_package(data)["package_id"], PKG_ID)

    def test_noncanonical_refused_not_normalized(self):
        pkg = package()
        good = motg.canonical_bytes(pkg)
        variants = [
            good.rstrip(b"\n"), good + b"\n", good.replace(b"\n", b"\r\n"),
            b"\xef\xbb\xbf" + good,
            json.dumps(pkg, sort_keys=True).encode() + b"\n",
            json.dumps(pkg, indent=4, sort_keys=True).encode() + b"\n",
            good.replace(b'"MOTG-001"', b'"MOTG\\u002d001"'),
        ]
        for bad in variants:
            with self.assertRaises(motg.MotgRefusal, msg=bad[:60]):
                motg.parse_package(bad)

    def test_unsorted_keys_refused(self):
        lines = motg.canonical_bytes(package()).decode().splitlines(True)
        lines[1], lines[2] = lines[2], lines[1]
        with self.assertRaises(motg.MotgRefusal):
            motg.parse_package("".join(lines).encode())

    def test_duplicate_keys_refused(self):
        data = motg.canonical_bytes(package()).replace(
            b'"format": 1,', b'"format": 1,\n  "format": 1,')
        with self.assertRaises(motg.MotgRefusal):
            motg.parse_package(data)

    def test_floats_nulls_nan_refused(self):
        for mutate in (
            lambda p: p.update(owner_label=None),
            lambda p: p["records"][0]["content"].update(data={"x": 1.5}),
            lambda p: p["records"][0]["content"].update(data={"x": None}),
        ):
            pkg = package(); mutate(pkg)
            with self.assertRaises(motg.MotgRefusal):
                motg.validate_package(pkg)
        data = motg.canonical_bytes(package()).replace(
            b'"format": 1', b'"format": NaN')
        with self.assertRaises(motg.MotgRefusal):
            motg.parse_package(data)

    def test_data_preserved_and_claim_booleans_forbidden(self):
        rec = record()
        rec["content"]["data"] = {"n": 3, "ok": True,
                                  "list": [1, "a/b", {"k": False}]}
        data = motg.canonical_bytes(package([rec]))
        self.assertIn(b'"a/b"', data)
        self.assertEqual(
            motg.parse_package(data)["records"][0]["content"]["data"]["n"], 3)
        for key in ("signed", "verified", "encrypted", "trusted"):
            rec["content"]["data"] = {key: True}
            with self.assertRaises(motg.MotgRefusal):
                motg.validate_package(package([rec]))


class StructureTests(unittest.TestCase):
    def test_exact_top_level_keys(self):
        for mutate in (
            lambda p: p.update(security={"integrity": None}),
            lambda p: p.update(level=1),
            lambda p: p.pop("updated_at"),
            lambda p: p.update(cloud_account_id="x"),
            lambda p: p.update(signature="abc"),
            lambda p: p.update(extensions={}),
        ):
            pkg = package(); mutate(pkg)
            with self.assertRaises(motg.MotgRefusal):
                motg.validate_package(pkg)

    def test_lower_reader_refuses_higher(self):
        for level in (0, 2, 3, 4):
            with self.assertRaises(motg.MotgRefusal):
                motg.validate_package(package(declared_level=level))

    def test_format_and_motg_locked(self):
        for kw in ({"format": 2}, {"format": "1"}, {"motg": "MOTG"},
                   {"declared_level": True}):
            with self.assertRaises(motg.MotgRefusal):
                motg.validate_package(package(**kw))

    def test_uuid4_lowercase_only(self):
        for bad in (PKG_ID.upper(), "pkg-123",
                    "6f1c2c3e-4a5b-1c6d-8e7f-112233445566",   # version 1
                    "6f1c2c3e-4a5b-4c6d-ce7f-112233445566"):  # bad variant
            with self.assertRaises(motg.MotgRefusal):
                motg.validate_package(package(package_id=bad))

    def test_timestamps_rfc3339_utc_z(self):
        for bad in ("2026-12-28T17:39:00+00:00", "2026-12-28 17:39:00Z",
                    "2026-13-28T17:39:00Z", "2026-12-28T25:39:00Z"):
            with self.assertRaises(motg.MotgRefusal):
                motg.validate_package(package(created_at=bad))

    def test_kind_shape_and_unknown_carried(self):
        motg.validate_package(package([record(kind="brand_new_kind")]))
        for bad in ("Preference", "1abc", "a" * 33, "has-dash", ""):
            with self.assertRaises(motg.MotgRefusal):
                motg.validate_package(package([record(kind=bad)]))

    def test_record_exact_keys_and_provenance(self):
        rec = record(); rec["tags"] = ["x"]
        with self.assertRaises(motg.MotgRefusal):
            motg.validate_package(package([rec]))
        rec = record()
        rec["provenance"] = {"by": "user", "label": "optional",
                             "provider": "some-unknown-vendor"}
        motg.validate_package(package([rec]))
        rec["provenance"] = {"label": "no by"}
        with self.assertRaises(motg.MotgRefusal):
            motg.validate_package(package([rec]))

    def test_limits(self):
        with self.assertRaises(motg.MotgRefusal):
            motg.validate_package(package([record(text="x" * (64 * 1024 + 1))]))
        motg.validate_package(package([record(text="x" * (64 * 1024))]))
        many = [record(rid=f"a1b2c3d4-e5f6-4a7b-8c9d-{i:012d}")
                for i in range(10_001)]
        with self.assertRaises(motg.MotgRefusal):
            motg.validate_package(package(many))
        with self.assertRaises(motg.MotgRefusal):
            motg.parse_package(b" " * (5 * 1024 * 1024 + 1))


class HistoryTests(unittest.TestCase):
    def test_supersedes_rules(self):
        ok = package([record(), record(R2, kind="correction", supersedes=R1)])
        motg.validate_package(ok)
        self.assertEqual([r["record_id"] for r in motg.current_records(ok)], [R2])
        for pkg in (
            package([record(), record(R2, kind="correction")]),
            package([record(R2, supersedes=R1), record()]),
            package([record(supersedes=R1)]),
            package([record(), record()]),
            package([record(supersedes=R3)]),
        ):
            with self.assertRaises(motg.MotgRefusal):
                motg.validate_package(pkg)

    def test_append_only_save_and_conflict_refusal(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "memory.motg.json"
            pkg = package()
            self.assertEqual(motg.save_package(path, pkg), "written")
            self.assertEqual(motg.save_package(path, pkg), "no-op")
            grown = motg.append_records(
                pkg, [record(R2, kind="correction", supersedes=R1)],
                updated_at="2026-12-28T18:00:00Z")
            self.assertEqual(motg.save_package(path, grown), "written")
            tampered = copy.deepcopy(grown)
            tampered["records"][0]["content"]["text"] = "rewritten"
            with self.assertRaises(motg.MotgRefusal):
                motg.save_package(path, tampered)
            with self.assertRaises(motg.MotgRefusal):
                motg.save_package(path, package())
            with self.assertRaises(motg.MotgRefusal):
                motg.save_package(path, package(package_id=R3))

    def test_import_identical_noop_and_growth(self):
        base = motg.canonical_bytes(package())
        self.assertEqual(motg.import_package(base, base), base)
        grown = motg.canonical_bytes(
            motg.append_records(package(), [record(R2)]))
        self.assertEqual(motg.import_package(base, grown), grown)
        conflict = motg.canonical_bytes(package([record(text="different")]))
        with self.assertRaises(motg.MotgRefusal):
            motg.import_package(base, conflict)

    def test_transfer_byte_for_byte(self):
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "memory.motg.json"
            motg.save_package(src, package())
            dest_dir = Path(td) / "usb"; dest_dir.mkdir()
            self.assertEqual(motg.transfer_package(src, dest_dir), "written")
            self.assertEqual((dest_dir / src.name).read_bytes(), src.read_bytes())
            self.assertEqual(motg.transfer_package(src, dest_dir), "no-op")
            (dest_dir / src.name).write_bytes(b"different")
            with self.assertRaises(motg.MotgRefusal):
                motg.transfer_package(src, dest_dir)

    def test_summary_claims_readable_only(self):
        s = motg.summary(package())
        self.assertEqual(s["claim"], "readable")
        self.assertEqual(s["not_claimed"],
                         ["intact", "authentic", "confidential"])
        self.assertFalse(any(isinstance(v, bool) for v in s.values()))


class CliTests(unittest.TestCase):
    def test_cli_create_validate_append(self):
        with tempfile.TemporaryDirectory() as td:
            records = Path(td) / "records.json"
            records.write_text(json.dumps([{
                "content": {"text": "hello"}, "kind": "note",
                "provenance": {"by": "user"},
                "record_id": R1, "recorded_at": TS}]))
            out = Path(td) / "memory.motg.json"
            self.assertEqual(motg.main(
                ["create", "--records", str(records), "--out", str(out),
                 "--package-id", PKG_ID, "--created-at", TS]), 0)
            self.assertEqual(motg.main(["validate", str(out)]), 0)
            self.assertEqual(motg.main(
                ["create", "--records", str(records), "--out", str(out)]), 3)
            out.write_bytes(
                out.read_bytes().replace(b'"format": 1', b'"format": 2'))
            self.assertEqual(motg.main(["validate", str(out)]), 3)


if __name__ == "__main__":
    unittest.main()
