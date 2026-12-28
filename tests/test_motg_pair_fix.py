import copy, json, pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import motg, motg_l2, motg_l3
ROOT = pathlib.Path(__file__).resolve().parents[1]
PKG = json.loads((ROOT/'examples/sample.motg.json').read_text())
SEED = bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60')

class PairFix(unittest.TestCase):
    def test_op_d_20261228_27_trailing_newline_refused_all_levels(self):
        cases=[]
        q=copy.deepcopy(PKG); q['records'][0]['kind']='correction\n'; cases.append(lambda: motg.validate_package(q))
        q=copy.deepcopy(PKG); q['package_id']+='\n'; cases.append(lambda: motg.validate_package(q))
        q=copy.deepcopy(PKG); q['records'][1]['record_id']=q['records'][0]['record_id']+'\n'; cases.append(lambda: motg.validate_package(q))
        env=motg_l2.seal_package(copy.deepcopy(PKG))
        e=copy.deepcopy(env); e['integrity']['manifest']['package_blake3']+='\n'; cases.append(lambda: motg_l2.validate_envelope(e))
        e=copy.deepcopy(env); e['integrity']['manifest']['previous_package_blake3']='a'*64+'\n'; cases.append(lambda: motg_l2.validate_envelope(e))
        signed=motg_l3.sign_envelope(env, SEED)
        for field in ('public_key','signature'):
            e=copy.deepcopy(signed); e['authenticity'][field]+='\n'
            cases.append(lambda e=e: motg_l3.validate_envelope(e))
        for fn in cases:
            with self.assertRaises(motg.MotgRefusal): fn()
        # clean controls still pass
        motg.validate_package(copy.deepcopy(PKG)); motg_l2.validate_envelope(env); motg_l3.validate_envelope(signed)

    def test_op_d_20261228_28_seed_in_content_refused_and_claim_honest(self):
        q=copy.deepcopy(PKG); q['records'][0]['content']['data']={'seed': SEED.hex()}
        with self.assertRaises(motg.MotgRefusal): motg_l3.sign_package(q, SEED)
        q['records'][0]['content']['data']={'seed': SEED.hex().upper()}
        with self.assertRaises(motg.MotgRefusal): motg_l3.sign_package(q, SEED)
        spec=(ROOT/'MOTG-001-L3.md').read_text()
        self.assertNotIn('cannot be carried in the package by construction', spec)
        self.assertIn('could\n  carry a seed', spec)
    def test_op_d_20261228_29_signer_label_seed_refused(self):
        # exact, upper, embedded, separator-split: signer refuses all
        for label in (SEED.hex(), SEED.hex().upper(), 'key:'+SEED.hex(),
                      '-'.join(SEED.hex()[i:i+8] for i in range(0,64,8))):
            with self.assertRaises(motg.MotgRefusal):
                motg_l3.sign_package(copy.deepcopy(PKG), SEED, signer_label=label)
        # validator refuses a foreign-signed seed-shaped label too
        env=motg_l3.sign_package(copy.deepcopy(PKG), SEED, signer_label='Dan')
        motg_l3.validate_envelope(env)  # clean control
        bad=copy.deepcopy(env); bad['authenticity']['signer_label']=SEED.hex()
        with self.assertRaises(motg.MotgRefusal): motg_l3.validate_envelope(bad)
        # bidi/format chars refused; ordinary labels still sign
        with self.assertRaises(motg.MotgRefusal):
            motg_l3.sign_package(copy.deepcopy(PKG), SEED, signer_label='Dan\u202e')
if __name__=='__main__': unittest.main()
