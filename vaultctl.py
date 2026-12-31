"""Offline credential migration, backup, restore and key rotation for Unraid."""
import argparse, copy, getpass, json, os, re, stat, sys
from pathlib import Path
import companion, custom, settings, vault

MOVED=set(settings.FIELDS)|vault.BOOTSTRAP
MAX_TEXT=256*1024

def parse_env(text):
    result={}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):continue
        key,sep,value=line.partition("=")
        if not sep or not re.fullmatch(r"[A-Z][A-Z0-9_]*",key) or key in result:raise vault.VaultError("Invalid or duplicate .env assignment. Inspect locally; values were not printed.")
        result[key]=value.strip()
    return result

def sanitized_env(text):
    # Remove migrated assignments and all comments so comment text cannot retain accidental copies of keys.
    return "# Governarr non-secret bootstrap settings. Credentials are in the encrypted vault.\n"+"".join(k+"="+v+"\n" for k,v in parse_env(text).items() if k not in MOVED)

def text_file(path,limit=MAX_TEXT):
    try:return vault.private_read(path,limit,strict=False).decode("utf-8")
    except FileNotFoundError:return None
    except UnicodeError:raise vault.VaultError("Local configuration is not valid UTF-8.") from None
def validate_payload(data):
    vault.structure(data)
    b=data["bootstrap"]
    if len(b.get("UI_PASSWORD",""))<12 or b["UI_PASSWORD"]=="CHANGE_ME_16_CHARACTERS":raise vault.VaultError("Set a unique UI_PASSWORD with at least 12 characters.")
    if b.get("PROMETHEUS_TOKEN") and len(b["PROMETHEUS_TOKEN"])<24:raise vault.VaultError("Prometheus token must contain at least 24 characters.")
    if b.get("EXTERNAL_API_TOKEN") and b["EXTERNAL_API_TOKEN"] in (b.get("PROMETHEUS_TOKEN"),b.get("UI_PASSWORD")):raise vault.VaultError("Use a dedicated external API token.")
    if not vault.valid_external_token(b.get("EXTERNAL_API_TOKEN","")):raise vault.VaultError("External API token must use 32–128 URL-safe characters, or be empty to disable.")
    for k,v in data["integrations"].items():
        if k not in settings.FIELDS:raise vault.VaultError("Unknown integration configuration.")
        settings.validated(k,v)
    checker=object.__new__(custom.Custom)
    rows=[checker.validate(row,row["id"],None) for row in data["custom"]]
    if len({r["id"] for r in rows})!=len(rows):raise vault.VaultError("Duplicate custom monitors.")
    return rows

def build_payload(env_text,legacy,custom_text):
    raw=parse_env(env_text)
    data=vault.blank()
    data["bootstrap"]={k:raw[k] for k in vault.BOOTSTRAP if k in raw}
    data["integrations"]={k:settings.validated(k,v) for k,v in raw.items() if k in settings.FIELDS}
    if legacy is not None:
        for k,v in parse_env(legacy).items():
            if k not in settings.FIELDS:raise vault.VaultError("Unknown existing GUI integration field.")
            data["integrations"][k]=settings.validated(k,v)
    if custom_text is not None:
        try:data["custom"]=json.loads(custom_text)
        except (ValueError,UnicodeError):raise vault.VaultError("Invalid legacy custom integrations.") from None
    data["custom"]=validate_payload(data)
    # Rollback snapshot is itself encrypted, removed after successful health check.
    data["migration"]={"env":env_text,"integrations":legacy,"custom":custom_text}
    return data

def migrate(store,env_path):
    env_path=Path(env_path)
    old_env=text_file(env_path)
    if old_env is None:raise vault.VaultError("Missing bootstrap .env.")
    legacy_path=store.state/"integrations.env";custom_path=store.state/"custom-integrations.json"
    legacy=text_file(legacy_path);custom_text=text_file(custom_path)
    if store.path.exists() or store.path.is_symlink():
        data=store.read(True)
        if "migration" not in data:
            if any(k in MOVED for k in parse_env(old_env)) or legacy is not None or custom_text is not None:raise vault.VaultError("Plaintext credentials remain beside an existing vault. Refusing to merge; use the GUI or explicit recovery.")
            validate_payload(data);return False
        old=data["migration"]
        if old_env not in (old["env"],sanitized_env(old["env"])) or legacy not in (None,old["integrations"]) or custom_text not in (None,old["custom"]):raise vault.VaultError("Migration inputs changed after staging. Stop and review.")
    else:
        data=build_payload(old_env,legacy,custom_text);store.create(data);old=data["migration"]
    validate_payload(store.read(True))
    # All persistent plaintext copies owned by Governarr are removed only once the authenticated copy verifies.
    vault.atomic(env_path,sanitized_env(old["env"]).encode())
    for path in (legacy_path,custom_path):
        if path.exists():path.unlink()
    return True

def rollback(store,env_path):
    d=store.read(True)
    old=d.get("migration")
    if old is None:raise vault.VaultError("No pending migration rollback.")
    vault.atomic(Path(env_path),old["env"].encode())
    for name,payload in (("integrations.env",old["integrations"]),("custom-integrations.json",old["custom"])):
        p=store.state/name
        if payload is not None:vault.atomic(p,payload.encode(),store.uid,store.gid)
        elif p.exists():p.unlink()
    # Keep the authenticated staged vault until explicit recovery. A retry recognizes the original inputs.
    print("Original configuration restored. Staged encrypted migration is retained for retry.")

def verify_payload(data,env_path):
    validate_payload(data)
    raw=parse_env(text_file(Path(env_path)) or "")
    if set(raw)&MOVED:raise vault.VaultError("Plaintext integration assignments remain in .env.")
    old=dict(os.environ)
    try:
        os.environ.clear();os.environ.update(raw);c=companion.Config(data["bootstrap"])
        settings.apply(c,{**settings.read_values(c),**data["integrations"]})
    finally:os.environ.clear();os.environ.update(old)

def verify(store,env_path):
    verify_payload(store.read(True),env_path)

def check_monitor(env_path):
    d=parse_env(text_file(Path(env_path)) or "")
    if set(d)&MOVED:raise vault.VaultError("Bootstrap still contains migrated fields; complete migration before restore.")
    truth=lambda k:d.get(k,"no").lower() in ("yes","true","1")
    if d.get("CONTROL_MODE","monitor")!="monitor" or d.get("MAINTENANCE_MODE","review")!="review" or any(truth(k) for k in d if k.endswith("_VERIFIED") or k=="ALLOW_AUTO_INCREASE"):raise vault.VaultError("Disable verified write scopes and select monitor/review before restoring credentials.")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--state",default="/state");p.add_argument("--key-dir",default="/vault-key");p.add_argument("--env",default="/config/.env")
    p.add_argument("--owner",default="99:100",help="Credential/key file owner (UID:GID)")
    subs=p.add_subparsers(dest="action",required=True)
    for a in ("migrate","verify","commit","rollback","status","rotate","set-password","set-prometheus-token","set-api-token"):subs.add_parser(a)
    for a in ("backup","restore"):
        q=subs.add_parser(a);q.add_argument("file")
        if a=="restore":q.add_argument("--recover-unreadable",action="store_true",help="Preserve unreadable vault ciphertext and restore authenticated backup using a new key.")
    a=p.parse_args();uid,gid=map(int,a.owner.split(":"));owner=(uid,gid) if os.geteuid()==0 else (None,None)
    v=vault.Vault(a.state,a.key_dir,*owner)
    try:
        if a.action=="migrate":print("Encrypted migration staged." if migrate(v,a.env) else "Encrypted vault already initialized.")
        elif a.action=="verify":verify(v,a.env);print("Encrypted configuration verified.")
        elif a.action=="commit":v.clear_migration();print("Encrypted migration finalized.")
        elif a.action=="rollback":rollback(v,a.env)
        elif a.action=="status":print(json.dumps(v.status()))
        elif a.action=="rotate":v.rotate();print("Credential key rotated; verified encrypted vault.")
        elif a.action in ("set-password","set-prometheus-token","set-api-token"):
            current=v.read(True)["bootstrap"]
            key={"set-password":"UI_PASSWORD","set-prometheus-token":"PROMETHEUS_TOKEN","set-api-token":"EXTERNAL_API_TOKEN"}[a.action]
            value=getpass.getpass("New password (12+ characters): " if key=="UI_PASSWORD" else "New external API token (32–128 URL-safe characters; blank disables): " if a.action=="set-api-token" else "New metrics token (24+ characters; blank disables): ")
            if value!=getpass.getpass("Confirm value: "):raise vault.VaultError("Values differ.")
            new={**current,key:value}
            data=v.read(True);data["bootstrap"]=new;validate_payload(data)
            v.update("bootstrap",current,new);print("Encrypted credential updated. Restart Governarr.")
        elif a.action=="backup":
            out=Path(a.file)
            if out.exists() or out.is_symlink():raise vault.VaultError("Backup destination exists; choose a new filename.")
            pw=getpass.getpass("Backup passphrase (16+ characters): ")
            if pw!=getpass.getpass("Confirm backup passphrase: "):raise vault.VaultError("Passphrases differ.")
            vault.atomic(out,v.backup(pw));print("Encrypted backup saved. Keep its passphrase separately.")
        elif a.action=="restore":
            check_monitor(a.env)
            data=vault.private_read(Path(a.file),vault.MAX_VAULT,strict=False)
            if input("Restore encrypted credentials (replace current vault)? Type RESTORE: ")!="RESTORE":raise vault.VaultError("Restore cancelled.")
            pw=getpass.getpass("Backup passphrase: ")
            v.restore(data,pw,lambda payload:verify_payload(payload,a.env),recover_unreadable=a.recover_unreadable);verify(v,a.env);print("Encrypted credentials restored. Start Governarr.")
        if a.action in ("commit","rotate","backup","restore","set-password","set-prometheus-token","set-api-token"):
            try:
                audit=companion.Store(v.state/"metrics.sqlite3")
                audit.security_audit("Offline vault "+a.action,"completed")
                if v.uid is not None:os.chown(audit.path,v.uid,v.gid);os.chmod(audit.path,0o600)
            except Exception:
                print("Credential operation completed; offline audit could not be recorded.",file=sys.stderr)
    except (vault.VaultError,ValueError,OSError,RuntimeError) as e:
        # Do not print errors that may include URLs, file contents or credentials.
        print(str(e) if isinstance(e,vault.VaultError) else "Credential operation failed. Inspect file permissions/configuration locally; no secrets printed.",file=sys.stderr);return 1
    return 0
if __name__=="__main__":sys.exit(main())
