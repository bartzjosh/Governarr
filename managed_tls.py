"""Owner-managed LAN HTTPS: stage a CA, activate a timed trial, confirm or roll back.
No Docker socket, host certificate changes, public exposure or persistent CA signing key.
The host-supplied native/proxy TLS configuration always takes precedence.
"""
import datetime as dt
import ipaddress
import json
import os
import re
import secrets
import ssl
import threading
import time
import urllib.request
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
import vault

TRIAL_SECONDS=600
HEX=re.compile(r"^[0-9a-f]{24}$")
LAN_NETWORKS=[ipaddress.ip_network(x) for x in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")]

def base_mode():
    return os.environ.get("UI_TLS_MODE", "proxy" if os.environ.get("SESSION_COOKIE_SECURE","").lower() in ("yes","true","1") else "off").strip()

def valid_ip(bind):
    try:
        ip=ipaddress.IPv4Address(bind)
        return str(ip)==bind and any(ip in n for n in LAN_NETWORKS)
    except ValueError:return False

def blank():
    return {"active":None,"candidate":None,"previous":None,"deadline":None,"event":"Not configured"}

class ManagedTLS:
    def __init__(self,state,bind,port,external_mode="off",clock=time.time):
        self.state=Path(state);self.bind=bind;self.port=int(port);self.external_mode=external_mode;self.clock=clock
        self.root=self.state/"managed-https";self.path=self.state/"managed-https.json";self.lock=threading.RLock()
    @property
    def supported(self):
        return self.external_mode=="off" and valid_ip(self.bind)
    def _load(self):
        if not self.path.exists() and not self.path.is_symlink():return blank()
        if self.path.is_symlink() or self.path.stat().st_size>16384 or not self.path.is_file():raise ValueError("Unsafe managed HTTPS state.")
        try:d=json.loads(self.path.read_text())
        except (ValueError,OSError):raise ValueError("Managed HTTPS state is invalid.") from None
        if not isinstance(d,dict) or set(d)!=set(blank()) or any(d[k] is not None and (not isinstance(d[k],str) or not HEX.fullmatch(d[k])) for k in ("active","candidate","previous")):raise ValueError("Managed HTTPS state is invalid.")
        if d["deadline"] is not None and (type(d["deadline"]) is not int or not d["active"]):raise ValueError("Invalid HTTPS trial state.")
        if d["deadline"] is None and d["previous"] is not None:raise ValueError("Invalid HTTPS rollback state.")
        if not isinstance(d["event"],str) or len(d["event"])>200:raise ValueError("Invalid HTTPS state.")
        return d
    def _save(self,d):
        vault.atomic(self.path,json.dumps(d,separators=(",",":")).encode())
    def _bundle(self,id):
        if not isinstance(id,str) or not HEX.fullmatch(id):raise ValueError("No certificate selected.")
        directory=self.root/id
        if self.root.is_symlink() or directory.is_symlink() or not directory.is_dir():raise ValueError("Certificate directory is missing or unsafe.")
        paths={key:directory/file for key,file in (("cert","server.pem"),("key","server.key"),("ca","ca.pem"),("der","ca.cer"))}
        for key,p in paths.items():
            if p.is_symlink() or not p.is_file() or p.stat().st_size>65536:raise ValueError("A managed certificate file is missing or unsafe.")
            if key=="key" and p.stat().st_mode&0o077:raise ValueError("Managed private key permissions are not private.")
        return paths
    def _metadata(self,id):
        p=self._bundle(id)
        leaf=x509.load_pem_x509_certificate(p["cert"].read_bytes())
        ca=x509.load_pem_x509_certificate(p["ca"].read_bytes())
        if ca.public_bytes(serialization.Encoding.DER)!=p["der"].read_bytes():raise ValueError("CA download does not match the certificate.")
        leaf.verify_directly_issued_by(ca)
        ip=ipaddress.IPv4Address(self.bind)
        if ip not in leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.IPAddress):raise ValueError("Certificate does not match the configured LAN address.")
        expiry=int(leaf.not_valid_after_utc.timestamp())
        return {"id":id,"fingerprint":ca.fingerprint(hashes.SHA256()).hex().upper(),"expires":expiry,"days_left":max(0,(expiry-int(self.clock()))//86400),"ca_path":f"state/managed-https/{id}/ca.cer"}
    def _require_supported(self):
        if not self.supported:raise ValueError("Managed HTTPS requires a private IPv4 bind address and no externally configured TLS or proxy.")
    def view(self):
        with self.lock:
            d=self._load() if self.supported else blank()
            meta={}
            for k in ("active","candidate","previous"):
                meta[k]=None
                if d[k] and self.supported:
                    try:meta[k]=self._metadata(d[k])
                    except Exception:
                        if k=="active":raise
                        # An unusable staged certificate must not break the security page.
                        pass
            return {"supported":self.supported,"external_mode":self.external_mode,"active":meta["active"],"candidate":meta["candidate"],"previous":meta["previous"],"deadline":d["deadline"],"event":d["event"],"https_url":f"https://{self.bind}:{self.port}/#security" if self.supported else None,"http_url":f"http://{self.bind}:{self.port}/#security" if self.supported else None,"trial_seconds":TRIAL_SECONDS}
    def prepare(self):
        with self.lock:
            self._require_supported();d=self._load()
            if d["deadline"]:raise ValueError("Confirm or cancel the current HTTPS trial first.")
            if d["candidate"]:
                try:
                    if self._metadata(d["candidate"])["days_left"]>0:
                        self.context(d["candidate"])
                        return self.view()
                except Exception:
                    # Regenerate invalid staged material without changing active transport.
                    pass
            if self.root.is_symlink():raise ValueError("Unsafe certificate directory.")
            self.root.mkdir(mode=0o700,exist_ok=True)
            if self.root.stat().st_mode&0o077:raise ValueError("Managed certificate directory permissions are not private.")
            id=secrets.token_hex(12);path=self.root/id;path.mkdir(mode=0o700)
            now=dt.datetime.now(dt.timezone.utc);start=now-dt.timedelta(minutes=5)
            rootkey=rsa.generate_private_key(public_exponent=65537,key_size=3072)
            key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
            rootname=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"Governarr local CA "+id)])
            name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,self.bind)])
            def usage(ca):return x509.KeyUsage(digital_signature=not ca,content_commitment=False,key_encipherment=not ca,data_encipherment=False,key_agreement=False,key_cert_sign=ca,crl_sign=ca,encipher_only=False,decipher_only=False)
            root=(x509.CertificateBuilder().subject_name(rootname).issuer_name(rootname).public_key(rootkey.public_key()).serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(now+dt.timedelta(days=400)).add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True).add_extension(usage(True),critical=True).add_extension(x509.SubjectKeyIdentifier.from_public_key(rootkey.public_key()),critical=False).sign(rootkey,hashes.SHA256()))
            leaf=(x509.CertificateBuilder().subject_name(name).issuer_name(rootname).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(now+dt.timedelta(days=365)).add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True).add_extension(usage(False),critical=True).add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),critical=False).add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address(self.bind))]),critical=False).add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),critical=False).add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(rootkey.public_key()),critical=False).sign(rootkey,hashes.SHA256()))
            # CA private key exists in memory only; never written to storage.
            del rootkey
            for filename,data in (("server.key",key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())),("server.pem",leaf.public_bytes(serialization.Encoding.PEM)),("ca.pem",root.public_bytes(serialization.Encoding.PEM)),("ca.cer",root.public_bytes(serialization.Encoding.DER))):
                vault.atomic(path/filename,data)
            del key
            self.context(id)
            d["candidate"]=id;d["event"]="Certificate prepared";self._save(d)
            return self.view()
    def context(self,id):
        self._metadata(id);p=self._bundle(id)
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.minimum_version=ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(str(p["cert"]),str(p["key"]))
        return context
    def download(self,which):
        with self.lock:
            self._require_supported();d=self._load()
            if which not in ("candidate","active") or not d[which]:raise ValueError("No public CA certificate available.")
            return self._bundle(d[which])["der"].read_bytes()
    def activate(self,fingerprint,trust):
        with self.lock:
            self._require_supported();d=self._load()
            if d["deadline"] or not d["candidate"]:raise ValueError("Prepare a certificate first; finish any active trial.")
            m=self._metadata(d["candidate"])
            if trust is not True or fingerprint!=m["fingerprint"] or m["days_left"]<1:raise ValueError("Verify and trust the exact candidate CA before activating.")
            self.context(d["candidate"])
            d.update(previous=d["active"],active=d["candidate"],candidate=None,deadline=int(self.clock())+TRIAL_SECONDS,event="HTTPS trial activated")
            self._save(d);return self.view()
    def confirm(self,active_id):
        with self.lock:
            d=self._load()
            if not d["deadline"] or d["deadline"]<=self.clock() or active_id!=d["active"]:raise ValueError("No current HTTPS trial is eligible for confirmation.")
            d.update(previous=None,deadline=None,event="HTTPS confirmed");self._save(d)
            return self.view()
    def rollback(self,reason="Trial canceled",only_expired=False):
        with self.lock:
            d=self._load()
            if not d["deadline"] or only_expired and d["deadline"]>self.clock():return False
            d.update(candidate=d["active"],active=d["previous"],previous=None,deadline=None,event=reason)
            self._save(d);return True
    def disable(self):
        with self.lock:
            self._require_supported();d=self._load()
            if d["deadline"]:raise ValueError("Cancel or confirm the trial first.")
            if not d["active"]:raise ValueError("HTTPS is already disabled.")
            # Retain the confirmed cert for re-enable without reinstalling trust.
            d.update(candidate=d["active"],active=None,event="HTTPS disabled by owner");self._save(d)
            return self.view()
    def discard(self):
        with self.lock:
            d=self._load()
            if d["deadline"]:raise ValueError("Finish the active trial first.")
            d.update(candidate=None,event="Prepared certificate discarded");self._save(d)
            return self.view()
    def resolve(self):
        # Boot-time resolution. Only explicit trial failure can roll back.
        with self.lock:
            if self.external_mode!="off":return None
            self.rollback("Trial expired before confirmation",only_expired=True)
            d=self._load()
            if not d["active"]:return None
            self._require_supported()
            try:self.context(d["active"])
            except Exception:
                if not d["deadline"]:raise
                self.rollback("Trial certificate could not load")
                return self.resolve()
            return d["active"]
    def reset_offline(self):
        with self.lock:
            d=blank();d["event"]="Managed HTTPS disabled by local recovery";self._save(d)
    def probe(self):
        # Read-only authenticated TLS health validation when managed mode is active.
        d=self._load() if self.external_mode=="off" else blank()
        native=d["active"] if self.supported else None
        scheme="https" if native or self.external_mode=="native" else "http"
        context=ssl.create_default_context(cafile=str(self._bundle(native)["ca"])) if native else ssl._create_unverified_context() if scheme=="https" else None
        handlers=[urllib.request.ProxyHandler({})]
        if context:handlers.append(urllib.request.HTTPSHandler(context=context))
        with urllib.request.build_opener(*handlers).open(f"{scheme}://{self.bind}:{self.port}/healthz",timeout=3) as response:
            if json.loads(response.read(100))!={"status":"up"}:raise ValueError("Health check failed.")
        return scheme

def main():
    import argparse
    p=argparse.ArgumentParser();p.add_argument("action",choices=("probe","status","reset"));p.add_argument("--state",default=os.environ.get("STATE_DIR","/state"));p.add_argument("--bind",default=os.environ.get("BIND_IP","127.0.0.1"));p.add_argument("--port",type=int,default=int(os.environ.get("UI_PORT","8788")))
    a=p.parse_args();m=ManagedTLS(a.state,a.bind,a.port,base_mode())
    if a.action=="probe":print(m.probe())
    elif a.action=="status":print(json.dumps(m.view(),indent=2))
    else:m.reset_offline();print("Managed HTTPS switched off for next startup. Host TLS/proxy settings remain unchanged.")
if __name__=="__main__":main()
