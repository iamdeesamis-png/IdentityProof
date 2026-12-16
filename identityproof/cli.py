import argparse,json
from pathlib import Path
from .core import IdentityStore,ROLES,verify_chain
def main():
 p=argparse.ArgumentParser(prog="identityproof"); p.add_argument("--store",default="./identityproof-state")
 s=p.add_subparsers(dest="cmd",required=True)
 s.add_parser("init"); s.add_parser("status"); s.add_parser("verify-chain"); s.add_parser("seats")
 c=s.add_parser("challenge"); c.add_argument("--identity",required=True); c.add_argument("--enrollment",action="store_true"); c.add_argument("--ttl",type=int,default=120)
 e=s.add_parser("evidence"); e.add_argument("--out",required=True)
 a=p.parse_args(); store=IdentityStore(a.store)
 if a.cmd=="init": print(json.dumps({"initialized":True,"store":a.store})); return
 if a.cmd=="status": print(json.dumps(store.status(),indent=2)); return
 if a.cmd=="verify-chain": print(json.dumps(verify_chain(store.audit_path),indent=2)); return
 if a.cmd=="seats": print(json.dumps({k:sorted(v) for k,v in ROLES.items()},indent=2)); return
 if a.cmd=="challenge": print(json.dumps(store.challenge(a.identity,ttl=a.ttl,enrollment=a.enrollment),indent=2)); return
 if a.cmd=="evidence":
  x=store.evidence(); Path(a.out).write_text(json.dumps(x,indent=2)+"\n"); print(json.dumps({"written":a.out,"digest":x["digest"]}))
if __name__=="__main__": main()
