"""MOTG L1 hardening adversarial tests (Dec 28, 2026). IDs MOTG-H-NN map
to HARDENING-2026-12-28.md. All expected rejections, fail-closed."""
import json, os, stat, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import motg
PKG="6f1c2c3e-4a5b-4c6d-8e7f-112233445566"; R1="a1b2c3d4-e5f6-4a7b-8c9d-001122334455"; TS="2026-12-28T17:39:00Z"
def pkg(**kw):
 p={"created_at":TS,"declared_level":1,"format":1,"motg":"MOTG-001","package_id":PKG,
    "records":[{"content":{"text":"x"},"kind":"note","provenance":{"by":"user"},
                "record_id":R1,"recorded_at":TS}],"updated_at":TS}; p.update(kw); return p
class HardeningTests(unittest.TestCase):
 def test_h01_deep_nesting_refused_not_crash(self):
  deep={}; cur=deep
  for _ in range(3000): cur["a"]={}; cur=cur["a"]
  p=pkg(); p["records"][0]["content"]["data"]=deep
  for fn in (lambda:motg.validate_package(p), lambda:motg.canonical_bytes(p),
             lambda:motg.summary(p)):
   with self.assertRaises(motg.MotgRefusal): fn()
  nested='{"a":'*3000+'1'+'}'*3000
  data=motg.canonical_bytes(pkg()).decode().replace('"text": "x"','"data": '+nested+', "text": "x"')
  with self.assertRaises(motg.MotgRefusal): motg.parse_package(data.encode())
 def test_h02_surrogate_key_and_huge_int_refused(self):
  p=pkg(); p["records"][0]["content"]["data"]={"\ud800":1}
  with self.assertRaises(motg.MotgRefusal): motg.validate_package(p)
  p=pkg(); p["records"][0]["content"]["data"]={"n":10**5000}
  with self.assertRaises(motg.MotgRefusal): motg.canonical_bytes(p)
 def test_h03_timestamp_ascii_and_fraction(self):
  with self.assertRaises(motg.MotgRefusal):
   motg.validate_package(pkg(created_at="٢٠٢٦-12-28T17:39:00Z"))
  motg.validate_package(pkg(created_at="2026-12-28T17:39:00.1234567Z",
                                  updated_at="2026-12-28T17:39:00.1234567Z"))
 def test_h04_tmp_symlink_cannot_redirect_save(self):
  with tempfile.TemporaryDirectory() as td:
   td=Path(td); victim=td/"victim.txt"; victim.write_text("VICTIM")
   (td/"memory.motg.json.tmp").symlink_to(victim)
   self.assertEqual(motg.save_package(td/"memory.motg.json",pkg()),"written")
   self.assertEqual(victim.read_text(),"VICTIM")
 def test_h05_symlink_destinations_refused(self):
  with tempfile.TemporaryDirectory() as td:
   td=Path(td); src=td/"src.motg.json"; motg.save_package(src,pkg())
   target=td/"elsewhere.txt"; link=td/"out.motg.json"; link.symlink_to(target)
   with self.assertRaises(motg.MotgRefusal): motg.transfer_package(src,link)
   self.assertFalse(target.exists())
   with self.assertRaises(motg.MotgRefusal): motg.save_package(link,pkg())
   self.assertFalse(target.exists())
 def test_h06_fifo_and_oversize_refused_bounded(self):
  with tempfile.TemporaryDirectory() as td:
   td=Path(td)
   if hasattr(os,"mkfifo"):
    fifo=td/"fifo.motg.json"; os.mkfifo(fifo)
    with self.assertRaises(motg.MotgRefusal): motg.read_package(fifo)
    self.assertEqual(motg.main(["validate",str(fifo)]),3)
   big=td/"big.motg.json"
   with open(big,"wb") as fh: fh.truncate(motg.MAX_PACKAGE_BYTES+1)
   with self.assertRaises(motg.MotgRefusal): motg.read_package(big)
   self.assertEqual(motg.main(["validate",str(td)]),3)
 def test_h07_new_files_0600_existing_mode_kept(self):
  with tempfile.TemporaryDirectory() as td:
   td=Path(td); path=td/"memory.motg.json"; motg.save_package(path,pkg())
   self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600)
   os.chmod(path,0o640)
   grown=motg.append_records(pkg(),[{"content":{"text":"y"},"kind":"note",
     "provenance":{"by":"user"},"record_id":"b2c3d4e5-f6a7-4b8c-9d0e-112233445566",
     "recorded_at":TS}],updated_at="2026-12-28T18:00:00Z")
   motg.save_package(path,grown)
   self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o640)
   dest=td/"usb"; motg.transfer_package(path,dest)
   self.assertEqual(stat.S_IMODE((dest/path.name).stat().st_mode),0o600)
if __name__=="__main__": unittest.main()
