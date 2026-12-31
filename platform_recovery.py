"""Offline recovery: verify a backup or create isolated restored state; never overwrite live state."""
import argparse,copy,getpass,json,os,sqlite3
from pathlib import Path
import automation,platform_ops,vault,vaultctl,worker_schedule

def verify(path,passphrase):
    data=platform_ops.open_backup(Path(path).read_bytes(),passphrase)
    vaultctl.validate_payload(data["credentials"])
    config=data["config"];worker_schedule.validate(config["schedule"]);automation.validate(config["automation"])
    if not isinstance(config.get("topology"),dict):raise ValueError("Invalid topology.")
    return data
def restore(data,destination):
    root=Path(destination)
    if root.exists() or root.is_symlink():raise ValueError("Choose a new, nonexistent recovery directory.")
    root.mkdir(mode=0o700,parents=False)
    state=root/"state";state.mkdir(mode=0o700);keys=root/"vault-key"
    cred=copy.deepcopy(data["credentials"]);cred.pop("migration",None)
    vault.Vault(state,keys).create(cred)
    c=data["config"]
    vault.atomic(state/"tdarr-schedule.json",vault.jsonbytes(worker_schedule.validate(c["schedule"])))
    policy=automation.validate(c["automation"])
    vault.atomic(state/"automation.json",vault.jsonbytes({"policy":policy,"paused":True,"suspended":False,"override":None}))
    vault.atomic(state/"infrastructure.json",vault.jsonbytes(c["topology"]))
    dbpath=state/"platform.sqlite3"
    with sqlite3.connect(dbpath) as db:
        db.executescript("CREATE TABLE kv(k TEXT PRIMARY KEY,v TEXT NOT NULL);CREATE TABLE profiles(user TEXT,name TEXT,data TEXT,PRIMARY KEY(user,name));")
        for k,val in c.get("platform",{}).items():
            if k=="updates" or k=="plugins":pass
            elif k=="backup_policy":val={"enabled":False,"hour":3}
            elif k=="report_policy":val={"daily":False,"weekly":False,"monthly":False,"hour":7}
            elif k=="public_status" and isinstance(val,dict):val={**val,"enabled":False}
            else:continue
            if val is not None:db.execute("INSERT INTO kv VALUES(?,?)",(k,platform_ops.encode(val)))
        for p in c.get("profiles",[]):db.execute("INSERT INTO profiles VALUES(?,?,?)",(p["user"],p["name"],platform_ops.encode(p["data"])))
    dbpath.chmod(0o600)
    # Verify new encrypted vault before handing off. No source file modified.
    if vault.Vault(state,keys).read(True)!=cred:raise ValueError("Restored vault did not verify.")
    return root
def remove_mfa(state,key_dir,user):
    store=vault.Vault(state,key_dir);b=store.read(True)["bootstrap"];d=json.loads(b.get("PLATFORM_SECRETS","{}"));d.get("totp",{}).pop(user,None);d.get("totp_last",{}).pop(user,None)
    store.update("bootstrap",b,{**b,"PLATFORM_SECRETS":platform_ops.encode(d)})
def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="cmd",required=True)
    for name in ("verify","restore"):
        q=sub.add_parser(name);q.add_argument("file")
        if name=="restore":q.add_argument("destination")
    q=sub.add_parser("reset-mfa");q.add_argument("--state",default="/state");q.add_argument("--key-dir",default="/vault-key");q.add_argument("--user",required=True)
    args=p.parse_args()
    if args.cmd=="reset-mfa":
        if input("Governarr must be stopped. Type the exact username to reset MFA: ")!=args.user:raise SystemExit("Canceled.")
        remove_mfa(args.state,args.key_dir,args.user);print("MFA enrollment removed for that local account.");return
    data=verify(args.file,getpass.getpass("Backup recovery passphrase: "))
    print("Backup authenticated; credential and policy structures validated.")
    if args.cmd=="restore":
        root=restore(data,args.destination);print("Isolated recovery state created:",root,". No live state overwritten; outbound automation paused.")
if __name__=="__main__":main()
