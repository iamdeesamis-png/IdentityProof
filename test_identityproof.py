import copy, json, random, tempfile, unittest
from pathlib import Path
import subprocess, sys
from identityproof.core import *

class IdentityProofTests(unittest.TestCase):
 def setUp(self):
  self.t=tempfile.TemporaryDirectory(); self.addCleanup(self.t.cleanup)
  self.store=IdentityStore(self.t.name); self.now=1800000000
  self.key=b"fixture-only-key-alpha-not-production"
  self.identity="muse:penguin-seat"
  self._enroll()
 def _enroll(self,seat="muse",role="checkpoint",device="penguin-seat",key=None,key_id="key-1",expiry=None):
  key=key or self.key; expiry=expiry or self.now+5000
  ch=self.store.challenge(f"{seat}:{device}",ttl=300,now=self.now,enrollment=True)
  proof=self.store.enrollment_proof(seat,device,role,key_id,key,ch["nonce"],expiry)
  result=self.store.enroll(seat,device,role,key_id,key,ch["nonce"],expiry,proof,now=self.now)
  self.identity=result["identity"]
  return result
 def _auth(self,identity=None,key_id="key-1",key=None,now=None):
  identity=identity or self.identity; key=key or self.key; now=self.now if now is None else now
  ch=self.store.challenge(identity,ttl=300,now=now)
  proof=self.store.response_proof(identity,key_id,key,ch["nonce"])
  return self.store.authenticate(identity,key_id,key,ch["nonce"],proof,now=now)
 def test_enrollment_proof_and_identity_record(self):
  r=self.store.status(); self.assertEqual(r["identities"],1); self.assertEqual(self.identity,"muse:penguin-seat")
 def test_challenge_response_authenticates(self):
  self.assertTrue(self._auth()["authenticated"])
 def test_impersonation_wrong_key_blocked(self):
  ch=self.store.challenge(self.identity,now=self.now)
  proof=self.store.response_proof(self.identity,"key-1",b"attacker-key",ch["nonce"])
  with self.assertRaises(AuthenticationError): self.store.authenticate(self.identity,"key-1",b"attacker-key",ch["nonce"],proof,now=self.now)
 def test_impersonation_wrong_seat_role_blocked(self):
  with self.assertRaises(AuthorizationError): self._enroll(seat="chatgpt-penguin",role="approve",device="fake")
 def test_enrollment_challenge_expiry(self):
  ch=self.store.challenge("copilot:late",ttl=1,now=self.now,enrollment=True); key=b"late-key"
  proof=self.store.enrollment_proof("copilot","late","review","late-key",key,ch["nonce"],self.now+100)
  with self.assertRaises(ExpiredError):
   self.store.enroll("copilot","late","review","late-key",key,ch["nonce"],self.now+100,proof,now=self.now+2)
 def test_role_escalation_rejected_for_known_seat(self):
  ch=self.store.challenge("david:fake-device",now=self.now,enrollment=True); key=b"fake"
  proof=self.store.enrollment_proof("david","fake-device","checkpoint","fake-key",key,ch["nonce"],self.now+1000)
  with self.assertRaises(AuthorizationError):
   self.store.enroll("david","fake-device","checkpoint","fake-key",key,ch["nonce"],self.now+1000,proof,now=self.now)
 def test_invalid_enrollment_proof_blocked(self):
  ch=self.store.challenge("copilot:fake",now=self.now,enrollment=True)
  with self.assertRaises(AuthenticationError):
   self.store.enroll("copilot","fake","review","k",b"some-key",ch["nonce"],self.now+1000,"0"*64,now=self.now)
 def test_enrollment_challenge_replay_blocked(self):
  ch=self.store.challenge("copilot:dev",now=self.now,enrollment=True); key=b"copilot-fixture"
  proof=self.store.enrollment_proof("copilot","dev","review","k",key,ch["nonce"],self.now+1000)
  self.store.enroll("copilot","dev","review","k",key,ch["nonce"],self.now+1000,proof,now=self.now)
  with self.assertRaises(ReplayError): self.store.enroll("copilot","dev","review","k",key,ch["nonce"],self.now+1000,proof,now=self.now)
 def test_challenge_nonce_replay_blocked(self):
  ch=self.store.challenge(self.identity,now=self.now); proof=self.store.response_proof(self.identity,"key-1",self.key,ch["nonce"])
  self.store.authenticate(self.identity,"key-1",self.key,ch["nonce"],proof,now=self.now)
  with self.assertRaises(ReplayError): self.store.authenticate(self.identity,"key-1",self.key,ch["nonce"],proof,now=self.now)
 def test_challenge_expiry(self):
  ch=self.store.challenge(self.identity,ttl=2,now=self.now); proof=self.store.response_proof(self.identity,"key-1",self.key,ch["nonce"])
  with self.assertRaises(ExpiredError): self.store.authenticate(self.identity,"key-1",self.key,ch["nonce"],proof,now=self.now+3)
 def test_credential_expiry(self):
  key=b"short-key"; r=self._enroll(seat="copilot",role="review",device="short",key=key,key_id="short",expiry=self.now+2)
  ch=self.store.challenge(r["identity"],now=self.now); proof=self.store.response_proof(r["identity"],"short",key,ch["nonce"])
  with self.assertRaises(ExpiredError): self.store.authenticate(r["identity"],"short",key,ch["nonce"],proof,now=self.now+3)
 def test_revoked_key_blocked(self):
  self.store.revoke(self.identity,"key-1","muse")
  with self.assertRaises(RevokedError): self._auth()
 def test_revoked_identity_blocked(self):
  self.store.revoke(self.identity,"*","david")
  with self.assertRaises(RevokedError): self._auth()
 def test_rotation_revokes_old_and_accepts_new(self):
  new=b"fixture-only-key-beta"
  self.store.rotate(self.identity,"key-1","key-2",new,self.now+5000,"david",now=self.now)
  with self.assertRaises(RevokedError): self._auth()
  self.assertTrue(self._auth(key_id="key-2",key=new)["authenticated"])
 def test_rotation_wrong_actor_blocked(self):
  with self.assertRaises(AuthorizationError): self.store.rotate(self.identity,"key-1","key-2",b"new",self.now+500,"copilot",now=self.now)
 def test_duplicate_key_id_conflict(self):
  with self.assertRaises(ConflictError): self._enroll(device="penguin-seat",key_id="key-1")
 def test_capability_attestation_valid(self):
  att=self.store.attest(self.identity,"key-1",self.key,["checkpoint"],now=self.now)
  self.assertTrue(self.store.verify_attestation(att,self.key,now=self.now)["valid"])
 def test_capability_escalation_blocked(self):
  with self.assertRaises(AuthorizationError): self.store.attest(self.identity,"key-1",self.key,["approve"],now=self.now)
 def test_attestation_tamper_blocked(self):
  att=self.store.attest(self.identity,"key-1",self.key,["checkpoint"],now=self.now); att["capabilities"]=["approve"]
  with self.assertRaises(AuthenticationError): self.store.verify_attestation(att,self.key,now=self.now)
 def test_attestation_expiry(self):
  att=self.store.attest(self.identity,"key-1",self.key,["checkpoint"],ttl=2,now=self.now)
  with self.assertRaises(ExpiredError): self.store.verify_attestation(att,self.key,now=self.now+3)
 def test_attestation_invalidated_by_stop(self):
  att=self.store.attest(self.identity,"key-1",self.key,["checkpoint"],now=self.now)
  self.store.stop("muse")
  with self.assertRaises(AuthorizationError): self.store.verify_attestation(att,self.key,now=self.now)
 def test_only_muse_checkpoint(self):
  with self.assertRaises(AuthorizationError): self.store.checkpoint("a"*64,"david")
 def test_only_david_approval(self):
  self.store.checkpoint("a"*64,"muse")
  with self.assertRaises(AuthorizationError): self.store.approve("a"*64,"muse")
 def test_approval_requires_checkpoint(self):
  with self.assertRaises(AuthorizationError): self.store.approve("a"*64,"david")
 def test_digest_bound_checkpoint_and_approval(self):
  self.store.checkpoint("a"*64,"muse"); self.store.approve("a"*64,"david")
  self.assertTrue(self.store.authorize("a"*64))
  with self.assertRaises(AuthorizationError): self.store.authorize("b"*64)
 def test_stop_authority_and_generation(self):
  with self.assertRaises(AuthorizationError): self.store.stop("copilot")
  self.assertEqual(self.store.stop("muse"),1)
  with self.assertRaises(AuthorizationError): self.store.authorize("a"*64)
 def test_resume_only_david_and_new_session(self):
  self.store.stop("david")
  with self.assertRaises(AuthorizationError): self.store.resume("muse","new-session")
  with self.assertRaises(AuthorizationError): self.store.resume("david","initial")
  self.store.resume("david","session-2")
  self.assertFalse(self.store.status()["stopped"])
 def test_audit_chain_and_tamper_detection(self):
  self.store.challenge(self.identity,now=self.now)
  self.assertTrue(verify_chain(self.store.audit_path)["valid"])
  lines=self.store.audit_path.read_text().splitlines(); row=json.loads(lines[0]); row["type"]="TAMPER"; lines[0]=canon(row)
  self.store.audit_path.write_text("\n".join(lines)+"\n")
  with self.assertRaises(ChainError): verify_chain(self.store.audit_path)
 def test_evidence_redaction(self):
  b=self.store.evidence(); self.assertEqual(b["schema"],"IdentityProofEvidence/1")
  self.assertNotIn(self.key.decode(errors="ignore"),canon(b))
  self.assertIn("[REDACTED]",canon(redact({"api_secret":"never-show"})))
 def test_fixture_hmac_not_production_signature(self):
  body={"purpose":"test"}; sig=sign_fixture(self.key,body)
  self.assertTrue(verify_fixture(self.key,body,sig))
  self.assertFalse(verify_fixture(b"wrong",body,sig))
 def test_hash_chain_reorder_detected(self):
  self.store.challenge(self.identity,now=self.now); self.store.challenge(self.identity,now=self.now)
  lines=self.store.audit_path.read_text().splitlines()
  with self.assertRaises(ChainError): verify_chain_from_lines(lines[::-1])
 def test_fuzz_malformed_role_and_proof(self):
  rng=random.Random(9)
  for _ in range(150):
   seat=rng.choice(["muse","david","copilot","intruder",None])
   role=rng.choice(["checkpoint","approve","owner","admin","",None])
   if seat in ROLES and role in ROLES[seat]: continue
   with self.assertRaises(AuthorizationError):
    self.store.enroll(seat or "intruder","x",role or "admin","kid",b"k","nonce",self.now+100,"bad",now=self.now)
 def test_stop_invalidates_outstanding_nonce(self):
  ch=self.store.challenge(self.identity,now=self.now)
  proof=self.store.response_proof(self.identity,"key-1",self.key,ch["nonce"])
  self.store.stop("muse")
  with self.assertRaises(AuthorizationError): self.store.authenticate(self.identity,"key-1",self.key,ch["nonce"],proof,now=self.now)
 def test_stop_blocks_new_challenge_and_auth(self):
  self.store.stop("david")
  with self.assertRaises(AuthorizationError): self.store.challenge(self.identity,now=self.now)
 def test_evidence_bundle_digest_verifies_and_tamper_fails(self):
  b=self.store.evidence(); self.assertTrue(verify_evidence_bundle(b))
  b["registry"]["session_id"]="tampered"; self.assertFalse(verify_evidence_bundle(b))
 def test_cli_status_and_chain(self):
  c=subprocess.run([sys.executable,"-m","identityproof","--store",self.t.name,"status"],capture_output=True,text=True)
  self.assertEqual(c.returncode,0,c.stderr); self.assertTrue(json.loads(c.stdout)["audit"]["valid"])
  c=subprocess.run([sys.executable,"-m","identityproof","--store",self.t.name,"verify-chain"],capture_output=True,text=True)
  self.assertEqual(c.returncode,0,c.stderr); self.assertTrue(json.loads(c.stdout)["valid"])
 def test_evidence_does_not_disclose_pending_nonces(self):
  ch=self.store.challenge(self.identity,now=self.now)
  b=self.store.evidence()
  self.assertNotIn(ch["nonce"],canon(b["registry"]))
  self.assertIn("redacted_count",canon(b["registry"]))
 def test_no_network_or_phone_mutation_imports(self):
  for p in Path("identityproof").glob("*.py"):
   s=p.read_text()
   for forbidden in ("socket","urllib","requests","subprocess","adb shell","appops set","settings put","os.system"):
    self.assertNotIn(forbidden,s)
def verify_chain_from_lines(lines):
 prev=ZERO
 for n,line in enumerate(lines,1):
  row=json.loads(line)
  if row.get("seq")!=n or row.get("prev_hash")!=prev: raise ChainError("sequence/previous hash mismatch")
  body={k:v for k,v in row.items() if k!="hash"}
  if row.get("hash")!=digest_bytes((prev+canon(body)).encode()): raise ChainError("hash mismatch")
  prev=row["hash"]
 return True
if __name__=="__main__": unittest.main(verbosity=2)
