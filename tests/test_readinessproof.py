import json,tempfile,unittest
from pathlib import Path
from datetime import datetime,timezone,timedelta
from readinessproof.core import *
from readinessproof.audit import Audit
class ReadinessProofTests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.work=Path.home()/"work"
  cls.report=report_binding(cls.work)
 def test_live_readiness_is_blocked_and_owner_receipts_missing(self):
  r=evaluate_live(self.work)
  self.assertEqual(r["readiness_verdict"],"BLOCKED")
  self.assertEqual(r["owner_authority"]["authority_quorum"],"0/3")
  self.assertEqual(r["owner_authority"]["muse_checkpoint"],"MISSING")
  self.assertEqual(r["owner_authority"]["david_approval"],"MISSING")
  self.assertEqual(r["readiness"]["level"],"L0_BLOCKED")
  self.assertFalse(r["execution_permitted"])
 def test_exactly_11_live_gaps(self):
  self.assertEqual(len(GAPS),11)
  self.assertEqual(set(GAP_IDS),{"authority-quorum","muse-checkpoint","david-approval","production-identity","trust-anchors","independent-witnesses","authenticated-attestation","transparency-checkpoint","signer-binding","dependency-policy","execution-authorization"})
 def test_all_23_upstream_manifests_are_valid(self):
  for repo in REPOS:
   mf=self.work/repo/"MANIFEST.sha256"
   self.assertTrue(mf.is_file(),repo)
   for line in mf.read_text().splitlines():
    if not line.strip():continue
    h,rel=line.split("  ",1)
    self.assertEqual(hashlib.sha256((mf.parent/rel).read_bytes()).hexdigest(),h,repo+":"+rel)
 def test_acceptance_report_digest_is_current(self):
  p=self.work/"AcceptanceProof/examples/live-acceptance-report.json"
  self.assertEqual(self.report,filehash(p))
 def test_dependency_order_acyclic_and_dependencies_precede(self):
  order=dependency_order();self.assertEqual(len(order),11)
  for gid in order:
   for dep in GAP_BY_ID[gid]["dependencies"]:self.assertLess(order.index(dep),order.index(gid))
 def test_open_to_submitted_requires_digest_bound_fixture(self):
  st=initial_state(self.report);g="muse-checkpoint";ev=self._evidence(g)
  transition(st,g,"EVIDENCE_SUBMITTED","issuer",{"evidence":ev})
  self.assertEqual(st["gaps"][g]["status"],"EVIDENCE_SUBMITTED")
 def test_out_of_order_closure_rejected(self):
  st=initial_state(self.report)
  with self.assertRaises(ValueError):transition(st,"muse-checkpoint","CLOSED","closer")
 def test_wrong_evidence_schema_rejected(self):
  st=initial_state(self.report);ev=self._evidence("muse-checkpoint");ev["schema"]="Forged/1"
  with self.assertRaises(ValueError):transition(st,"muse-checkpoint","EVIDENCE_SUBMITTED","issuer",{"evidence":ev})
 def test_evidence_from_old_acceptance_digest_rejected(self):
  st=initial_state(self.report);ev=self._evidence("muse-checkpoint");ev["acceptance_report_sha256"]="0"*64
  with self.assertRaises(ValueError):transition(st,"muse-checkpoint","EVIDENCE_SUBMITTED","issuer",{"evidence":ev})
 def test_real_evidence_not_claimed_by_offline_fixture_verifier(self):
  st=initial_state(self.report);ev=self._evidence("muse-checkpoint");ev["synthetic"]=False
  with self.assertRaises(ValueError):transition(st,"muse-checkpoint","EVIDENCE_SUBMITTED","issuer",{"evidence":ev})
 def test_submitter_cannot_verify_own_evidence(self):
  st=initial_state(self.report);transition(st,"muse-checkpoint","EVIDENCE_SUBMITTED","same",{"evidence":self._evidence("muse-checkpoint")})
  with self.assertRaises(ValueError):transition(st,"muse-checkpoint","VERIFIED","same")
 def test_verifier_can_verify_after_dependencies_closed(self):
  st=self._synthetic_closed_state()
  self.assertTrue(verify_state(st))
  self.assertEqual(readiness_level(st)["level"],"L4_READY_DECISION_ONLY")
 def test_self_closure_rejected(self):
  st=self._synthetic_closed_state()
  rec=st["gaps"]["trust-anchors"]
  rec["status"]="VERIFIED";rec["closed_by"]=None
  with self.assertRaises(ValueError):transition(st,"trust-anchors","CLOSED",rec["verified_by"])
 def test_out_of_order_dependency_closure_rejected(self):
  st=initial_state(self.report)
  ev=self._evidence("execution-authorization")
  transition(st,"execution-authorization","EVIDENCE_SUBMITTED","issuer",{"evidence":ev})
  with self.assertRaises(ValueError):transition(st,"execution-authorization","VERIFIED","verifier")
 def test_stale_evidence_rejected(self):
  st=initial_state(self.report);ev=self._evidence("muse-checkpoint")
  ev["issued_at"]=(datetime.now(timezone.utc)-timedelta(days=3)).isoformat()
  with self.assertRaises(ValueError):transition(st,"muse-checkpoint","EVIDENCE_SUBMITTED","issuer",{"evidence":ev})
 def test_expired_evidence_rejected(self):
  st=initial_state(self.report);ev=self._evidence("muse-checkpoint")
  ev["expires_at"]=(datetime.now(timezone.utc)-timedelta(seconds=1)).isoformat()
  with self.assertRaises(ValueError):transition(st,"muse-checkpoint","EVIDENCE_SUBMITTED","issuer",{"evidence":ev})
 def test_challenge_bound_owner_receipt_passes_synthetic_only(self):
  ch=challenge("muse_checkpoint",self.report,"ch-1","n"*32,nowiso(),(datetime.now(timezone.utc)+timedelta(minutes=5)).isoformat())
  receipt=make_synthetic_receipt("muse_checkpoint","synthetic-muse-principal",ch,self.report)
  r=verify_owner_receipt(receipt,ch,"muse_checkpoint",self.report)
  self.assertTrue(r["valid"]);self.assertFalse(r["production_authenticated"])
 def test_forged_owner_receipt_rejected(self):
  ch=challenge("david_approval",self.report,"ch-2","d"*32,nowiso(),(datetime.now(timezone.utc)+timedelta(minutes=5)).isoformat())
  receipt=make_synthetic_receipt("david_approval","synthetic-david-principal",ch,self.report)
  receipt["decision"]="DENY"
  self.assertFalse(verify_owner_receipt(receipt,ch,"david_approval",self.report)["valid"])
 def test_full_authority_quorum_synthetic_three_distinct_principals(self):
  roles=("muse_checkpoint","david_approval","execution_authorization")
  challenges=[];receipts=[];previous=None
  for role in roles:
   ch=challenge(role,self.report,"chain-"+role,("n"+role)*8,nowiso(),(datetime.now(timezone.utc)+timedelta(minutes=5)).isoformat())
   challenges.append(ch)
   rec=make_synthetic_receipt(role,"principal-"+role,ch,self.report,previous)
   receipts.append(rec);previous=digest(rec)
  result=verify_authority_quorum(receipts,challenges,self.report)
  self.assertTrue(result["valid"]);self.assertEqual(result["quorum"],"3/3")
  self.assertFalse(result["production_authenticated"])
 def test_authority_quorum_rejects_principal_reuse(self):
  roles=("muse_checkpoint","david_approval","execution_authorization")
  challenges=[];receipts=[];previous=None
  for role in roles:
   ch=challenge(role,self.report,"dup-"+role,("q"+role)*8,nowiso(),(datetime.now(timezone.utc)+timedelta(minutes=5)).isoformat())
   challenges.append(ch)
   rec=make_synthetic_receipt(role,"same-principal",ch,self.report,previous)
   receipts.append(rec);previous=digest(rec)
  self.assertFalse(verify_authority_quorum(receipts,challenges,self.report)["valid"])
 def test_authority_quorum_rejects_out_of_order_roles(self):
  roles=("muse_checkpoint","david_approval","execution_authorization")
  challenges=[];receipts=[];previous=None
  for role in roles:
   ch=challenge(role,self.report,"order-"+role,("o"+role)*8,nowiso(),(datetime.now(timezone.utc)+timedelta(minutes=5)).isoformat())
   challenges.append(ch)
   rec=make_synthetic_receipt(role,"principal-"+role,ch,self.report,previous)
   receipts.append(rec);previous=digest(rec)
  receipts[0],receipts[1]=receipts[1],receipts[0]
  self.assertFalse(verify_authority_quorum(receipts,challenges,self.report)["valid"])
 def test_challenge_digest_tampering_rejected(self):
  ch=challenge("muse_checkpoint",self.report,"ch-tamper","t"*32,nowiso(),(datetime.now(timezone.utc)+timedelta(minutes=5)).isoformat())
  ch["nonce"]="u"*32
  rec=make_synthetic_receipt("muse_checkpoint","p",ch,self.report)
  self.assertFalse(verify_owner_receipt(rec,ch,"muse_checkpoint",self.report)["valid"])
 def test_expired_challenge_rejected(self):
  ch=challenge("muse_checkpoint",self.report,"ch-expired","e"*32,(datetime.now(timezone.utc)-timedelta(minutes=10)).isoformat(),(datetime.now(timezone.utc)-timedelta(minutes=1)).isoformat())
  rec=make_synthetic_receipt("muse_checkpoint","p",ch,self.report)
  self.assertFalse(verify_owner_receipt(rec,ch,"muse_checkpoint",self.report)["valid"])
 def test_forged_signature_rejected(self):
  ch=challenge("muse_checkpoint",self.report,"ch-sig","s"*32,nowiso(),(datetime.now(timezone.utc)+timedelta(minutes=5)).isoformat())
  rec=make_synthetic_receipt("muse_checkpoint","p",ch,self.report)
  rec["signature"]["value"]="f"*64
  self.assertFalse(verify_owner_receipt(rec,ch,"muse_checkpoint",self.report)["valid"])
 def test_replayed_challenge_rejected(self):
  ch=challenge("muse_checkpoint",self.report,"ch-3","r"*32,nowiso(),(datetime.now(timezone.utc)+timedelta(minutes=5)).isoformat())
  rec=make_synthetic_receipt("muse_checkpoint","p",ch,self.report);rec["nonce"]="x"*32
  self.assertFalse(verify_owner_receipt(rec,ch,"muse_checkpoint",self.report)["valid"])
 def test_wrong_report_digest_owner_receipt_rejected(self):
  ch=challenge("david_approval",self.report,"ch-4","z"*32,nowiso(),(datetime.now(timezone.utc)+timedelta(minutes=5)).isoformat())
  rec=make_synthetic_receipt("david_approval","p",ch,self.report);rec["acceptance_report_sha256"]="0"*64
  self.assertFalse(verify_owner_receipt(rec,ch,"david_approval",self.report)["valid"])
 def test_gap_status_tampering_detected(self):
  st=initial_state(self.report);st["gaps"]["muse-checkpoint"]["status"]="CLOSED"
  self.assertFalse(verify_state(st))
 def test_history_order_tampering_detected(self):
  st=self._synthetic_closed_state()
  hist=st["gaps"]["trust-anchors"]["history"]
  hist[0]["status"]="CLOSED"
  self.assertFalse(verify_state(st))
 def test_evidence_digest_tampering_detected_in_state(self):
  st=self._synthetic_closed_state()
  st["gaps"]["trust-anchors"]["evidence"]["acceptance_report_sha256"]="0"*64
  self.assertFalse(verify_state(st))
 def test_gap_set_tampering_detected(self):
  st=initial_state(self.report);del st["gaps"]["david-approval"]
  self.assertFalse(verify_state(st))
 def test_synthetic_all_gaps_ready_decision_only(self):
  sim=simulate_ready(self.report)
  self.assertEqual(sim["verdict"],"READY_DECISION_ONLY")
  self.assertEqual(sim["readiness"]["closed"],11)
  self.assertTrue(sim["all_synthetic"]);self.assertFalse(sim["production_authenticated"])
  self.assertFalse(sim["execution_permitted"]);self.assertFalse(sim["release_authorized"])
 def test_live_readiness_never_consumes_synthetic_simulation(self):
  sim=simulate_ready(self.report)
  live=evaluate_live(self.work)
  self.assertEqual(live["readiness"]["level"],"L0_BLOCKED")
  self.assertEqual(live["owner_authority"]["authority_quorum"],"0/3")
 def test_audit_redaction_and_chain(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"audit.jsonl";a=Audit(p);a.append({"event":"x","api_token":"fake"})
   self.assertNotIn("fake",p.read_text());self.assertTrue(a.verify()["valid"])
 def test_audit_tamper_rejected(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/"audit.jsonl";a=Audit(p);a.append({"decision":"BLOCK"})
   p.write_text(p.read_text().replace("BLOCK","ALLOW"))
   with self.assertRaises(ValueError):a.verify()
 def test_level_one_requires_foundation_pair(self):
  st=initial_state(self.report)
  st["gaps"]["trust-anchors"]["status"]="CLOSED"
  self.assertEqual(readiness_level(st)["level"],"L0_BLOCKED")
  st["gaps"]["production-identity"]["status"]="CLOSED"
  self.assertEqual(readiness_level(st)["level"],"L1_FOUNDATION")
 def test_level_two_requires_both_owner_roles_and_quorum(self):
  st=initial_state(self.report)
  for gid in ("trust-anchors","production-identity","muse-checkpoint","david-approval"):
   st["gaps"][gid]["status"]="CLOSED"
  self.assertEqual(readiness_level(st)["level"],"L1_FOUNDATION")
  st["gaps"]["authority-quorum"]["status"]="CLOSED"
  self.assertEqual(readiness_level(st)["level"],"L2_OWNER_AUTHORITY")
 def test_level_three_requires_all_technical_gates(self):
  st=initial_state(self.report)
  for gid in ("trust-anchors","production-identity","muse-checkpoint","david-approval","authority-quorum","independent-witnesses","authenticated-attestation","transparency-checkpoint","signer-binding"):
   st["gaps"][gid]["status"]="CLOSED"
  self.assertEqual(readiness_level(st)["level"],"L2_OWNER_AUTHORITY")
  st["gaps"]["dependency-policy"]["status"]="CLOSED"
  self.assertEqual(readiness_level(st)["level"],"L3_TECHNICAL_ASSURANCE")
 def test_readiness_score_only_counts_closed(self):
  st=initial_state(self.report);self.assertEqual(readiness_level(st)["score"],0)
 def test_fuzz_gap_status_values_fail_closed(self):
  for value in ("READY","APPROVED","ALLOW","DONE",None,[],{}):
   st=initial_state(self.report);st["gaps"]["muse-checkpoint"]["status"]=value
   self.assertFalse(verify_state(st))
 def _evidence(self,gid):
  g=GAP_BY_ID[gid];ev={"schema":g["evidence_schema"],"acceptance_report_sha256":self.report,"synthetic":True,"issued_at":nowiso(),"expires_at":(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat(),"verifier_result":"PASS","verifier_id":"verifier","verified_at":nowiso()}
  for k in g["required"]:ev.setdefault(k,"SYNTHETIC-"+k)
  return ev
 def _synthetic_closed_state(self):
  st=initial_state(self.report)
  for gid in dependency_order():
   ev=self._evidence(gid)
   transition(st,gid,"EVIDENCE_SUBMITTED","issuer",{"evidence":ev})
   transition(st,gid,"VERIFIED","verifier")
   transition(st,gid,"CLOSED","separate-closer")
  return st
if __name__=="__main__":unittest.main(verbosity=2)
