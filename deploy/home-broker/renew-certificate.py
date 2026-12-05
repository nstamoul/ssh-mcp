#!/usr/bin/env python3
"""Renew only the dedicated MCP certificate, never read device credentials."""
import datetime as dt
import json
import os
import pathlib
import re
import subprocess
import tempfile
import urllib.request

PRINCIPAL = "home-ssh-mcp"
SIGN_URL = "https://vault.nstam.eu/v1/ssh-user-ca/sign/home-ssh-mcp"
ROOT = pathlib.Path("/var/lib/home-ssh-mcp/identity")
TOKEN = pathlib.Path("/run/home-ssh-mcp-vault/token")
CA = pathlib.Path("/etc/home-ssh-mcp/home-ca.pub")
ENV = {**os.environ, "LC_ALL": "C", "TZ": "UTC"}

def keygen(*args):
    return subprocess.check_output(["/usr/bin/ssh-keygen", *map(str,args)], env=ENV, stderr=subprocess.DEVNULL, text=True)

def fingerprint(p):
    return keygen("-lf", p).split()[1]

def inspect(cert, public, ca, now=None):
    now = now or dt.datetime.now(dt.timezone.utc)
    s = keygen("-Lf", cert)
    if " user certificate" not in s or fingerprint(public) != fingerprint(cert):
        raise ValueError("certificate type or key mismatch")
    match = re.search(r"Signing CA: .*?(SHA256:[A-Za-z0-9+/=]+)", s)
    if not match or match[1] != fingerprint(ca):
        raise ValueError("CA fingerprint mismatch")
    principals = s.split("Principals:",1)[1].split("Critical Options:",1)[0].split()
    if principals != [PRINCIPAL]:
        raise ValueError("principal mismatch")
    m = re.search(r"Valid: from (\S+) to (\S+)", s)
    if not m:
        raise ValueError("missing bounded validity")
    start,end = [dt.datetime.fromisoformat(x).replace(tzinfo=dt.timezone.utc) for x in m.groups()]
    if start > now or end <= now or (end-start).total_seconds()>3600:
        raise ValueError("invalid certificate validity")
    return (end-now).total_seconds()

def renew(root, ca, issue, now=None):
    os.umask(0o077)
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    key=root/"id_ed25519"
    pub=root/"id_ed25519.pub"
    cert=root/"id_ed25519-cert.pub"
    if not key.exists():
        keygen("-q","-t","ed25519","-N","","-C",PRINCIPAL,"-f",key)
    if key.stat().st_mode & 0o077:
        raise ValueError("private key permissions invalid")
    if not pub.exists():
        pub.write_text(keygen("-y","-f",key))
    if cert.exists():
        try:
            if inspect(cert,pub,ca,now)>1800:
                return "certificate still valid"
        except (ValueError,subprocess.SubprocessError,IndexError):
            pass
    signed=issue(pub.read_text().strip())
    fd,tmp=tempfile.mkstemp(prefix=".cert-",dir=root)
    try:
        with os.fdopen(fd,"w") as f:
            f.write(signed.strip()+"\n")
        if inspect(tmp,pub,ca,now)<1800:
            raise ValueError("new certificate lifetime too short")
        os.replace(tmp,cert)
    finally:
        pathlib.Path(tmp).unlink(missing_ok=True)
    return "certificate renewed"

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def vault_issue(public):
    req=urllib.request.Request(SIGN_URL,method="POST",
        headers={"X-Vault-Token":TOKEN.read_text().strip(),"Content-Type":"application/json"},
        data=json.dumps({"public_key":public,"valid_principals":PRINCIPAL,"ttl":"55m","cert_type":"user"}).encode())
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    with opener.open(req,timeout=15) as response:
        return json.load(response)["data"]["signed_key"]

if __name__=="__main__":
    try:
        print(renew(ROOT,CA,vault_issue))
    except Exception as exc:
        # Never log a token, a request body or a Vault response.
        print("Certificate renewal failed:",type(exc).__name__)
        raise SystemExit(1)
