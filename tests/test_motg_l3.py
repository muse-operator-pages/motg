"""MOTG L3 tests: RFC 8032 vectors, additive claims, refusal paths.

Run: python3 -B -m unittest discover -s tests
"""
import copy
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import motg
import motg_ed25519 as ed
import motg_l2
import motg_l3
from motg import MotgRefusal

# RFC 8032 section 7.1 TEST 1 (empty message). TEST 2/3 public keys
# are RFC values; their signatures below were cross-verified
# byte-for-byte against OpenSSL 3.0.13 pkeyutl on 2026-12-28
# (HARDENING-L3-2026-12-28.md), not transcribed from memory.
RFC_VECTORS = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
     "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555"
     "fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
     "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
     "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
     "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
     "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]

SEED = bytes.fromhex(RFC_VECTORS[0][0])  # example/test key only
SEED2 = bytes.fromhex(RFC_VECTORS[1][0])


def sample_pkg():
    pkg, _ = motg.read_package(
        Path(__file__).resolve().parent.parent
        / "examples" / "sample.motg.json")
    return pkg


def signed(label="EXAMPLE ONLY - test key"):
    return motg_l3.sign_package(sample_pkg(), SEED, signer_label=label)


class TestEd25519(unittest.TestCase):
    def test_rfc8032_vectors(self):
        for sec, pub, msg, sig in RFC_VECTORS:
            self.assertEqual(
                ed.public_key_from_seed(bytes.fromhex(sec)).hex(), pub)
            self.assertEqual(
                ed.sign(bytes.fromhex(sec), bytes.fromhex(msg)).hex(), sig)
            self.assertTrue(ed.verify(bytes.fromhex(pub),
                                      bytes.fromhex(msg),
                                      bytes.fromhex(sig)))

    def test_verify_rejects_tamper_and_malleation(self):
        sec, pub, msg, sig = RFC_VECTORS[0]
        pub_b, sig_b = bytes.fromhex(pub), bytes.fromhex(sig)
        self.assertFalse(ed.verify(pub_b, b"x", sig_b))
        bad = bytearray(sig_b); bad[10] ^= 1
        self.assertFalse(ed.verify(pub_b, b"", bytes(bad)))
        # S + L malleation must refuse even though bare RFC
        # cofactorless check with S mod L would accept.
        L = 2**252 + 27742317777372353535851937790883648493
        S = int.from_bytes(sig_b[32:], "little")
        mal = sig_b[:32] + (S + L).to_bytes(32, "little")
        self.assertFalse(ed.verify(pub_b, b"", mal))

    def test_verify_rejects_small_order_and_identity_keys(self):
        identity = bytes([1]) + bytes(31)
        self.assertFalse(ed.verify(identity, b"", bytes(64)))
        # y = 0 encoding (order-4 point family) refused
        self.assertFalse(ed.verify(bytes(32), b"", bytes(64)))
        self.assertFalse(ed.verify(b"\xff" * 32, b"", bytes(64)))
        self.assertFalse(ed.verify(bytes(31), b"", bytes(64)))
        self.assertFalse(ed.verify(bytes.fromhex(RFC_VECTORS[0][1]),
                                   b"", bytes(63)))


class TestL3Envelope(unittest.TestCase):
    def test_claims_readable_intact_authentic_only(self):
        out = motg_l3.summary(signed(), 3)
        self.assertEqual(out["claim"],
                         ["readable", "intact", "authentic"])
        self.assertEqual(out["not_claimed"], ["confidential"])
        self.assertEqual(out["public_key"], RFC_VECTORS[0][1])
        self.assertEqual(len(out["public_key_fingerprint_blake3"]), 64)

    def test_additive_reader_claims_by_level(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "a.motg.json").write_bytes(
                motg.canonical_bytes(sample_pkg()))
            (td / "b.motg.json").write_bytes(
                motg_l2.envelope_bytes(motg_l2.seal_package(sample_pkg())))
            (td / "c.motg.json").write_bytes(
                motg_l3.envelope_bytes(signed()))
            self.assertEqual(
                motg_l3.summary(*_obj_level(td / "a.motg.json"))["claim"],
                "readable")
            self.assertEqual(
                motg_l3.summary(*_obj_level(td / "b.motg.json"))["claim"],
                ["readable", "intact"])
            self.assertEqual(
                motg_l3.summary(*_obj_level(td / "c.motg.json"))["claim"],
                ["readable", "intact", "authentic"])

    def test_lower_readers_refuse_l3_and_l3_refuses_l4(self):
        data = motg_l3.envelope_bytes(signed())
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "c.motg.json"
            p.write_bytes(data)
            with self.assertRaises(MotgRefusal):
                motg.read_package(p)
            with self.assertRaises(MotgRefusal):
                motg_l2.read_any(p)
            env = signed(); env["declared_level"] = 4
            p.write_bytes(motg_l2._canonical_json_bytes(env))
            with self.assertRaises(MotgRefusal):
                motg_l3.read_any(p)

    def test_tamper_any_signed_field_refused(self):
        base = signed()
        for mutate in (
            lambda e: e["package"]["records"][0]["content"].update(
                text="changed"),
            lambda e: e["authenticity"].update(signer_label="Mallory"),
            lambda e: e["authenticity"].update(
                public_key=RFC_VECTORS[1][1]),
            lambda e: e["integrity"]["manifest"].update(
                package_bytes=1),
            lambda e: e.update(declared_level=2),
        ):
            env = copy.deepcopy(base)
            mutate(env)
            with self.assertRaises(MotgRefusal):
                motg_l3.validate_envelope(env)

    def test_signature_transplant_and_resign_other_key(self):
        # Signature from a different package does not transplant.
        other_pkg = sample_pkg()
        other_pkg["owner_label"] = "someone else"
        other = motg_l3.sign_package(other_pkg, SEED)
        env = signed()
        env["authenticity"]["signature"] = \
            other["authenticity"]["signature"]
        with self.assertRaises(MotgRefusal):
            motg_l3.validate_envelope(env)
        # Re-signing an edit under a different key verifies under
        # THAT key — named limit; summary exposes the key so a
        # trusted-key comparison catches it.
        edited = sample_pkg()
        edited["records"][0]["content"]["text"] = "edited"
        resigned = motg_l3.sign_package(edited, SEED2)
        out = motg_l3.summary(resigned, 3)
        self.assertEqual(out["public_key"], RFC_VECTORS[1][1])
        self.assertNotEqual(out["public_key"], RFC_VECTORS[0][1])

    def test_algorithm_and_shape_locks(self):
        for mutate in (
            lambda e: e["authenticity"].update(algorithm="ml-dsa-65"),
            lambda e: e["authenticity"].update(algorithm="ed25519ph"),
            lambda e: e["authenticity"].update(
                public_key=RFC_VECTORS[0][1].upper()),
            lambda e: e["authenticity"].update(signature="ab" * 32),
            lambda e: e["authenticity"].update(private_key="00" * 32),
            lambda e: e.update(verified=True),
            lambda e: e["authenticity"].update(signer_label=""),
            lambda e: e["authenticity"].update(signer_label="x" * 129),
        ):
            env = signed()
            mutate(env)
            with self.assertRaises(MotgRefusal):
                motg_l3.validate_envelope(env)

    def test_noncanonical_bytes_refused(self):
        data = motg_l3.envelope_bytes(signed())
        with self.assertRaises(MotgRefusal):
            motg_l3.parse_envelope(data.replace(b"\n", b"\r\n"))
        with self.assertRaises(MotgRefusal):
            motg_l3.parse_envelope(data + b"\n")
        env = json.loads(data)
        with self.assertRaises(MotgRefusal):
            motg_l3.parse_envelope(
                json.dumps(env, sort_keys=True).encode() + b"\n")

    def test_private_seed_never_in_envelope_bytes(self):
        data = motg_l3.envelope_bytes(signed())
        self.assertNotIn(SEED.hex().encode(), data)
        self.assertNotIn(b"private", data.lower())


class TestKeysAppendSave(unittest.TestCase):
    def test_key_file_roundtrip_and_refusals(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            key = td / "signer.key"
            pub = motg_l3.write_key_file(key, SEED)
            self.assertEqual(pub, RFC_VECTORS[0][1])
            self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600)
            self.assertEqual(motg_l3.load_seed(key), SEED)
            with self.assertRaises(MotgRefusal):  # no overwrite
                motg_l3.write_key_file(key, SEED2)
            link = td / "link.key"
            link.symlink_to(key)
            with self.assertRaises(MotgRefusal):
                motg_l3.load_seed(link)
            os.chmod(key, 0o644)
            with self.assertRaises(MotgRefusal):  # world-readable
                motg_l3.load_seed(key)
            os.chmod(key, 0o600)
            bad = td / "bad.key"
            bad.write_text("not hex\n"); os.chmod(bad, 0o600)
            with self.assertRaises(MotgRefusal):
                motg_l3.load_seed(bad)

    def test_append_requires_same_signer_and_growth(self):
        env = signed()
        record = {
            "content": {"text": "appended at L3"},
            "kind": "note",
            "provenance": {"by": "user"},
            "record_id": "c3d4e5f6-a7b8-4c9d-8e0f-223344556677",
            "recorded_at": "2026-12-28T18:00:00Z",
        }
        new = motg_l3.append_records(env, [record], SEED,
                                     updated_at="2026-12-28T18:00:00Z")
        out = motg_l3.summary(new, 3)
        self.assertEqual(out["records"], 3)
        self.assertEqual(out["previous_package_blake3"],
                         env["integrity"]["manifest"]["package_blake3"])
        with self.assertRaises(MotgRefusal):  # wrong signer
            motg_l3.append_records(env, [record], SEED2)
        with self.assertRaises(MotgRefusal):  # zero-record re-sign
            motg_l3.append_records(env, [], SEED)

    def test_save_over_signer_change_and_metadata_refused(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "c.motg.json"
            env = signed()
            self.assertEqual(motg_l3.save_envelope(p, env), "written")
            self.assertEqual(motg_l3.save_envelope(p, env), "no-op")
            other_signer = motg_l3.sign_package(sample_pkg(), SEED2)
            with self.assertRaises(MotgRefusal):
                motg_l3.save_envelope(p, other_signer)
            relabeled = signed(label="different label, same records")
            with self.assertRaises(MotgRefusal):  # no growth
                motg_l3.save_envelope(p, relabeled)
            with self.assertRaises(MotgRefusal):  # create-only
                motg_l3.save_envelope(p, env, create_only=True)

    def test_extract_downgrades_are_explicit_and_valid(self):
        env = signed()
        l2 = motg_l2.parse_envelope(motg_l3.extract_l2(env))
        self.assertEqual(motg_l2.summary(l2, 2)["claim"],
                         ["readable", "intact"])
        pkg = motg.parse_package(motg_l3.extract_l1(env))
        self.assertEqual(motg.summary(pkg)["claim"], "readable")

    def test_transfer_and_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            src = td / "c.motg.json"
            src.write_bytes(motg_l3.envelope_bytes(signed()))
            dest_dir = td / "usb"; dest_dir.mkdir()
            self.assertEqual(motg_l3.transfer(src, dest_dir), "written")
            self.assertEqual(motg_l3.transfer(src, dest_dir), "no-op")
            self.assertEqual(motg_l3.main(["validate", str(src)]), 0)
            bad = td / "bad.motg.json"
            data = bytearray(src.read_bytes())
            i = data.find(b"Proof")
            data[i] ^= 1
            bad.write_bytes(bytes(data))
            self.assertEqual(motg_l3.main(["validate", str(bad)]), 3)


def _obj_level(path):
    obj, _data, level = motg_l3.read_any(path)
    return obj, level


if __name__ == "__main__":
    unittest.main()
