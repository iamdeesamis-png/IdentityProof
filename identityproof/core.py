from __future__ import annotations
import fcntl, hashlib, hmac, json, os, re, secrets, tempfile, time, uuid
from pathlib import Path
from typing import Any

ZERO="0"*64
ROLES={"david":{"owner","approve","stop","resume","enroll","revoke","rotate"},
       "muse":{"checkpoint","review","stop","enroll","revoke"},
       "chatgpt-penguin":{"build","test","analysis","audit"},
       "copilot":{"review","test","audit"},
       "termux-shizuku":{"device-local","adb-local"},
       "bridge-watcher":{"transport-monitor"}}
class IdentityError(ValueError): pass
class AuthenticationError(IdentityError): pass
class AuthorizationError(IdentityError): pass
class ReplayError(IdentityError): pass
class ExpiredError(IdentityError): pass
class RevokedError(IdentityError): pass
class ChainError(IdentityError): pass
class ConflictError(IdentityError): pass

def canon(x:Any)->str:
 return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False)
def digest_bytes(b:bytes)->str: return hashlib.sha256(b).hexdigest()
def digest(x:Any)->str: return digest_bytes(canon(x).encode())
def redact(x:Any)->Any:
 if isinstance(x,dict):
  return {k:("[REDACTED]" if re.search(r"(?i)(secret|password|token|private.?key|credential|authorization|api.?key|nonce|signature|proof)",str(k)) else redact(v)) for k,v in x.items()}
 if isinstance(x,list): return [redact(v) for v in x]
 if isinstance(x,str):
  x=re.sub(r"(?i)\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9_-]{8,}\b","[REDACTED-KEY]",x)
  return re.sub(r"\b[0-9a-fA-F]{64}\b","[REDACTED-DIGEST]",x)
 return x
def sign_fixture(key:bytes,body:dict)->str:
 """HMAC-SHA256 for tests only. Not a production identity signature."""
 return hmac.new(key,canon(body).encode(),hashlib.sha256).hexdigest()
def verify_fixture(key:bytes,body:dict,proof:str)->bool:
 return hmac.compare_digest(sign_fixture(key,body),proof)
def atomic_json(path:Path,data:dict):
 path.parent.mkdir(parents=True,exist_ok=True)
 fd,tmp=tempfile.mkstemp(prefix=path.name+".",dir=path.parent)
 try:
  with os.fdopen(fd,"w",encoding="utf-8") as f:
   f.write(json.dumps(data,sort_keys=True,indent=2)+"\n"); f.flush(); os.fsync(f.fileno())
  os.replace(tmp,path)
 finally:
  if os.path.exists(tmp): os.unlink(tmp)
def verify_chain(path:Path)->dict:
 if not path.exists(): return {"valid":True,"entries":0,"last_hash":ZERO}
 prev=ZERO; n=0
 for n,line in enumerate(path.read_text().splitlines(),1):
  try: row=json.loads(line)
  except Exception as e: raise ChainError(f"invalid JSON at line {n}") from e
  if row.get("seq")!=n or row.get("prev_hash")!=prev: raise ChainError(f"sequence/previous hash mismatch at line {n}")
  body={k:v for k,v in row.items() if k!="hash"}
  expected=digest_bytes((prev+canon(body)).encode())
  if not hmac.compare_digest(str(row.get("hash","")),expected): raise ChainError(f"hash mismatch at line {n}")
  prev=row["hash"]
 return {"valid":True,"entries":n,"last_hash":prev}
class IdentityStore:
 def __init__(self,root:str|Path):
  self.root=Path(root); self.root.mkdir(parents=True,exist_ok=True)
  self.state_path=self.root/"registry.json"; self.audit_path=self.root/"audit.jsonl"; self.lock_path=self.root/".lock"
  if not self.state_path.exists():
   atomic_json(self.state_path,{"schema":"IdentityProof/1","stop_generation":0,"stopped":False,"session_id":"initial","seats":{},"challenges":{},"nonces_used":[],"governance":{}})
  verify_chain(self.audit_path)
 def _lock(self):
  f=open(self.lock_path,"a+"); fcntl.flock(f,fcntl.LOCK_EX); return f
 def _load(self): return json.loads(self.state_path.read_text())
 def _save(self,s): atomic_json(self.state_path,s)
 def _audit(self,kind,payload):
  lock=self._lock()
  try:
   ch=verify_chain(self.audit_path); prev=ch["last_hash"]
   row={"seq":ch["entries"]+1,"prev_hash":prev,"ts":time.time(),"type":kind,"payload":redact(payload)}
   row["hash"]=digest_bytes((prev+canon(row)).encode())
   with open(self.audit_path,"a",encoding="utf-8") as f:
    fcntl.flock(f,fcntl.LOCK_EX); f.write(canon(row)+"\n"); f.flush(); os.fsync(f.fileno())
   return row
  finally:
   fcntl.flock(lock,fcntl.LOCK_UN); lock.close()
 def enrollment_proof(self,seat,device,role,key_id,key:bytes,challenge,expires_at):
  body={"seat":seat,"device":device,"role":role,"key_id":key_id,"key_fingerprint":digest_bytes(key),"challenge":challenge,"expires_at":expires_at}
  return sign_fixture(key,body)
 def enroll(self,seat,device,role,key_id,key:bytes,challenge,expires_at,proof,now=None):
  now=time.time() if now is None else now
  if seat not in ROLES or role not in ROLES[seat]: raise AuthorizationError("role not permitted for seat")
  if not all(isinstance(x,str) and x for x in (device,key_id,challenge,proof)): raise IdentityError("missing enrollment field")
  s=self._load(); c=s["challenges"].get(challenge)
  if not c or c["used"]: raise ReplayError("challenge missing or already used")
  if c["expires_at"]<now: raise ExpiredError("challenge expired")
  body={"seat":seat,"device":device,"role":role,"key_id":key_id,"key_fingerprint":digest_bytes(key),"challenge":challenge,"expires_at":expires_at}
  if not verify_fixture(key,body,proof): raise AuthenticationError("enrollment proof invalid")
  return self._enroll_finish(s,body,now)
 def _enroll_finish(self,s,body,now):
  if body["expires_at"]<=now: raise ExpiredError("credential expiry must be in future")
  seat=body["seat"]; device=body["device"]; ident=f"{seat}:{device}"
  rec=s["seats"].setdefault(ident,{"seat":seat,"device":device,"keys":[],"roles":[],"capabilities":[],"revoked":False})
  if rec["revoked"]: raise RevokedError("identity revoked; re-enrollment requires explicit new record")
  if any(k["key_id"]==body["key_id"] and not k["revoked"] for k in rec["keys"]): raise ConflictError("active key id already exists")
  rec["keys"].append({"key_id":body["key_id"],"fingerprint":body["key_fingerprint"],"expires_at":body["expires_at"],"revoked":False,"created_at":now})
  if body["role"] not in rec["roles"]: rec["roles"].append(body["role"])
  s["challenges"][body["challenge"]]["used"]=True; self._save(s)
  self._audit("ENROLL",{"identity":ident,"key_id":body["key_id"],"fingerprint":body["key_fingerprint"],"role":body["role"]})
  return {"identity":ident,"key_id":body["key_id"],"fingerprint":body["key_fingerprint"],"role":body["role"]}
 def _test_key_from_proof_unavailable(self): return b""
 def challenge(self,identity,ttl=120,now=None,enrollment=False):
  now=time.time() if now is None else now; s=self._load()
  if s["stopped"]: raise AuthorizationError("STOP latched; challenge issuance blocked")
  if enrollment:
   if ":" not in identity: raise IdentityError("enrollment identity must be seat:device")
   seat,device=identity.split(":",1)
   if seat not in ROLES or not device: raise IdentityError("invalid enrollment identity")
   existing=s["seats"].get(identity)
   if existing and existing["revoked"]: raise RevokedError("identity revoked")
  elif identity not in s["seats"] or s["seats"][identity]["revoked"]: raise RevokedError("unknown or revoked identity")
  nonce=secrets.token_urlsafe(24); s["challenges"][nonce]={"identity":identity,"created_at":now,"expires_at":now+ttl,"used":False}; self._save(s)
  self._audit("CHALLENGE_ISSUED",{"identity":identity,"nonce_fingerprint":digest_bytes(nonce.encode()),"expires_at":now+ttl})
  return {"identity":identity,"nonce":nonce,"expires_at":now+ttl}
 def authenticate(self,identity,key_id,key:bytes,nonce,proof,now=None):
  now=time.time() if now is None else now; s=self._load(); rec=s["seats"].get(identity)
  if s["stopped"]: raise AuthorizationError("STOP latched; authentication blocked")
  if not rec or rec["revoked"]: raise RevokedError("identity missing or revoked")
  c=s["challenges"].get(nonce)
  if not c or c["identity"]!=identity or c["used"]: raise ReplayError("nonce invalid, mismatched or replayed")
  if c["expires_at"]<now: raise ExpiredError("challenge expired")
  k=next((x for x in rec["keys"] if x["key_id"]==key_id),None)
  if not k or k["revoked"]: raise RevokedError("key revoked or unknown")
  if k["expires_at"]<now: raise ExpiredError("key expired")
  if digest_bytes(key)!=k["fingerprint"]: raise AuthenticationError("key fingerprint mismatch")
  body={"identity":identity,"key_id":key_id,"nonce":nonce,"session_id":s["session_id"],"stop_generation":s["stop_generation"]}
  if not verify_fixture(key,body,proof): raise AuthenticationError("challenge response signature invalid")
  c["used"]=True; self._save(s); self._audit("AUTHENTICATED",{"identity":identity,"key_id":key_id,"nonce_fingerprint":digest_bytes(nonce.encode())})
  return {"authenticated":True,"identity":identity,"role":rec["roles"]}
 def response_proof(self,identity,key_id,key:bytes,nonce):
  s=self._load(); body={"identity":identity,"key_id":key_id,"nonce":nonce,"session_id":s["session_id"],"stop_generation":s["stop_generation"]}
  return sign_fixture(key,body)
 def attest(self,identity,key_id,key:bytes,capabilities:list[str],ttl=600,now=None):
  now=time.time() if now is None else now
  s=self._load()
  if s["stopped"]: raise AuthorizationError("STOP latched; attestation blocked")
  auth=self._active_key(identity,key_id,key,now); s=self._load(); rec=s["seats"][identity]
  allowed=set()
  for role in rec["roles"]: allowed.update(ROLES[rec["seat"]])
  if not set(capabilities).issubset(allowed): raise AuthorizationError("capability outside seat role registry")
  body={"identity":identity,"key_id":key_id,"capabilities":sorted(set(capabilities)),"session_id":s["session_id"],"stop_generation":s["stop_generation"],"expires_at":now+ttl}
  proof=sign_fixture(key,body); self._audit("CAPABILITY_ATTESTATION",{"identity":identity,"capabilities":body["capabilities"],"expires_at":body["expires_at"]})
  return {**body,"proof":proof,"proof_scheme":"HMAC-SHA256 TEST FIXTURE ONLY"}
 def verify_attestation(self,att,key:bytes,now=None):
  now=time.time() if now is None else now
  body={k:v for k,v in att.items() if k not in {"proof","proof_scheme"}}
  if body["expires_at"]<now: raise ExpiredError("attestation expired")
  s=self._load()
  if body["stop_generation"]!=s["stop_generation"] or body["session_id"]!=s["session_id"] or s["stopped"]: raise AuthorizationError("stale or STOP-invalidated attestation")
  if not verify_fixture(key,body,att["proof"]): raise AuthenticationError("attestation proof invalid")
  self._active_key(body["identity"],body["key_id"],key,now)
  return {"valid":True,"capabilities":body["capabilities"]}
 def _active_key(self,identity,key_id,key,now):
  s=self._load(); rec=s["seats"].get(identity)
  if not rec or rec["revoked"]: raise RevokedError("identity revoked")
  k=next((x for x in rec["keys"] if x["key_id"]==key_id),None)
  if not k or k["revoked"]: raise RevokedError("key revoked")
  if k["expires_at"]<now: raise ExpiredError("key expired")
  if digest_bytes(key)!=k["fingerprint"]: raise AuthenticationError("key fingerprint mismatch")
  return k
 def rotate(self,identity,old_key_id,new_key_id,new_key:bytes,new_expiry,actor,now=None):
  now=time.time() if now is None else now
  if actor not in {"david","muse"}: raise AuthorizationError("only David/Muse may rotate credentials")
  s=self._load(); rec=s["seats"].get(identity)
  if not rec or rec["revoked"]: raise RevokedError("identity unavailable")
  old=next((k for k in rec["keys"] if k["key_id"]==old_key_id),None)
  if not old or old["revoked"] or old["expires_at"]<now: raise RevokedError("old key not active")
  if new_expiry<=now or any(k["key_id"]==new_key_id for k in rec["keys"]): raise ConflictError("invalid new key id/expiry")
  old["revoked"]=True; rec["keys"].append({"key_id":new_key_id,"fingerprint":digest_bytes(new_key),"expires_at":new_expiry,"revoked":False,"created_at":now})
  self._save(s); self._audit("KEY_ROTATED",{"identity":identity,"old_key_id":old_key_id,"new_key_id":new_key_id,"actor":actor})
  return {"rotated":True,"old_key_revoked":True,"new_key_id":new_key_id}
 def revoke(self,identity,key_id,actor):
  if actor not in {"david","muse"}: raise AuthorizationError("only David/Muse may revoke")
  s=self._load(); rec=s["seats"].get(identity)
  if not rec: raise IdentityError("identity not found")
  if key_id=="*": rec["revoked"]=True
  else:
   k=next((x for x in rec["keys"] if x["key_id"]==key_id),None)
   if not k: raise IdentityError("key not found")
   k["revoked"]=True
  self._save(s); self._audit("REVOKE",{"identity":identity,"key_id":key_id,"actor":actor})
  return {"revoked":True,"identity":identity,"key_id":key_id}
 def checkpoint(self,proposal_digest,actor):
  if actor!="muse": raise AuthorizationError("only Muse may checkpoint")
  if not re.fullmatch(r"[0-9a-f]{64}",proposal_digest): raise IdentityError("invalid proposal digest")
  s=self._load()
  if s["stopped"]: raise AuthorizationError("STOP latched")
  s["governance"][proposal_digest]={"checkpoint":{"seat":"muse","generation":s["stop_generation"]},"approval":None}
  self._save(s); self._audit("MUSE_CHECKPOINT",{"proposal_digest":proposal_digest,"actor":actor})
 def approve(self,proposal_digest,actor):
  if actor!="david": raise AuthorizationError("only David may approve")
  s=self._load()
  if s["stopped"]: raise AuthorizationError("STOP latched")
  g=s["governance"].get(proposal_digest)
  if not g or not g.get("checkpoint") or g["checkpoint"]["generation"]!=s["stop_generation"]: raise AuthorizationError("current Muse checkpoint required")
  g["approval"]={"seat":"david","generation":s["stop_generation"]}; self._save(s)
  self._audit("DAVID_APPROVAL",{"proposal_digest":proposal_digest,"actor":actor})
 def authorize(self,proposal_digest):
  s=self._load(); g=s["governance"].get(proposal_digest)
  if s["stopped"] or not g or not g.get("checkpoint") or not g.get("approval"): raise AuthorizationError("STOP/checkpoint/approval gate not satisfied")
  if g["checkpoint"]["generation"]!=s["stop_generation"] or g["approval"]["generation"]!=s["stop_generation"]: raise AuthorizationError("stale governance generation")
  return True
 def stop(self,actor):
  if actor not in {"david","muse"}: raise AuthorizationError("STOP authority denied")
  s=self._load(); s["stop_generation"]+=1; s["stopped"]=True; s["governance"]={}; s["challenges"]={}; self._save(s)
  self._audit("STOP",{"actor":actor,"generation":s["stop_generation"]})
  return s["stop_generation"]
 def resume(self,actor,new_session):
  if actor!="david": raise AuthorizationError("only David may resume")
  s=self._load()
  if not s["stopped"] or not new_session or new_session==s["session_id"]: raise AuthorizationError("STOP latched or new session id required")
  s["session_id"]=new_session; s["stopped"]=False; self._save(s); self._audit("RESUME",{"actor":actor,"session_id":new_session,"generation":s["stop_generation"]})
 def status(self):
  s=self._load(); chain=verify_chain(self.audit_path)
  return {"schema":s["schema"],"identities":len(s["seats"]),"active_identities":sum(not x["revoked"] for x in s["seats"].values()),"stop_generation":s["stop_generation"],"stopped":s["stopped"],"session_id":s["session_id"],"audit":chain}
 def evidence(self):
  s=self._load(); chain=verify_chain(self.audit_path)
  safe=dict(s); safe["challenges"]={"redacted_count":len(s.get("challenges",{}))}; safe["nonces_used"]={"redacted_count":len(s.get("nonces_used",[]))}
  b={"schema":"IdentityProofEvidence/1","status":self.status(),"registry":redact(safe),"audit_head":chain["last_hash"]}
  b["digest"]=digest(b); return b

def verify_evidence_bundle(bundle:dict)->bool:
 if not isinstance(bundle,dict) or bundle.get("schema")!="IdentityProofEvidence/1": return False
 body={k:v for k,v in bundle.items() if k!="digest"}
 return hmac.compare_digest(str(bundle.get("digest","")),digest(body))
