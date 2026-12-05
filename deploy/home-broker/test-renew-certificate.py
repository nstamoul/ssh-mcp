import datetime as dt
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

    def test_recovers_after_signer_outage_without_replacing_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory)
            ca = path / "ca"
            r.keygen("-q", "-t", "ed25519", "-N", "", "-f", ca)
            ca_public = ca.with_suffix(".pub")
            root = path / "identity"
            now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)

            def sign(public, validity):
                source = path / "sign.pub"
                source.write_text(public + "\n")
                r.keygen("-q", "-s", ca, "-I", "synthetic", "-n", r.PRINCIPAL, "-V", validity, source)
                return (path / "sign-cert.pub").read_text()

            def unavailable(_public):
                raise OSError("synthetic signer outage")

            r.renew(root, ca_public, lambda public: sign(public, "-1m:+35m"), now)
            cert = root / "id_ed25519-cert.pub"
            public = root / "id_ed25519.pub"
            original_cert = cert.read_bytes()
            original_fingerprint = r.fingerprint(public)
            with self.assertRaises(OSError):
                r.renew(root, ca_public, unavailable, now + dt.timedelta(minutes=10))
            self.assertEqual(cert.read_bytes(), original_cert)
            with self.assertRaises(ValueError):
                r.inspect(cert, public, ca_public, now + dt.timedelta(minutes=40))
            recovered = r.renew(root, ca_public, lambda key: sign(key, "-1m:+55m"), now + dt.timedelta(minutes=10))
            self.assertEqual(recovered, "certificate renewed")
            self.assertNotEqual(cert.read_bytes(), original_cert)
            self.assertEqual(r.fingerprint(public), original_fingerprint)

if __name__=="__main__":
    unittest.main()
