import importlib.util
import pathlib
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("renew",pathlib.Path(__file__).with_name("renew-certificate.py"))
r=importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)

class Rotation(unittest.TestCase):
    def test_rotate_and_reuse(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)
            ca=p/"ca"
            r.keygen("-q","-t","ed25519","-N","","-f",ca)
            root=p/"identity"
            calls=[]
            def issuer(public):
                calls.append(public)
                source=p/"sign.pub"
                source.write_text(public+"\n")
                r.keygen("-q","-s",ca,"-I","synthetic","-n",r.PRINCIPAL,"-V","-1m:+55m",source)
                return (p/"sign-cert.pub").read_text()
            self.assertEqual(r.renew(root,p/"ca.pub",issuer),"certificate renewed")
            self.assertEqual(r.renew(root,p/"ca.pub",issuer),"certificate still valid")
            self.assertEqual(len(calls),1)
            cert=root/"id_ed25519-cert.pub"
            old=cert.read_bytes()
            # A mismatched signer must not replace the valid certificate.
            other=p/"other"
            r.keygen("-q","-t","ed25519","-N","","-f",other)
            with self.assertRaises(ValueError):
                r.inspect(cert,root/"id_ed25519.pub",p/"other.pub")
            self.assertEqual(cert.read_bytes(),old)

if __name__=="__main__":
    unittest.main()
