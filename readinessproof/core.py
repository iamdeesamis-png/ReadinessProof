from __future__ import annotations
import hashlib,hmac,json,re
from datetime import datetime,timezone,timedelta
from pathlib import Path

SCHEMA="ReadinessReport/1"; BUNDLE="ReadinessBundle/1"; ZERO="0"*64
TEST_LABEL="READINESSPROOF-PUBLIC-SYNTHETIC-FIXTURE-NOT-A-SECRET"
STATES=("OPEN","EVIDENCE_SUBMITTED","VERIFIED","CLOSED")
REPOS=("GateProof","TransportProof","ApkProof","CommsProof","IdentityProof","SignProof","DependencyProof","BuildProof","ReleaseGateProof","ArtifactBindingProof","AttestationProof","TransparencyProof","RoundTable","PluginProof","PolicyProof","AuthorityProof","ExecutionProof","BoundaryProof","TrustAnchorProof","WitnessProof","ContinuityProof","RecoveryProof","AcceptanceProof")
GAPS=[
 {"id":"authority-quorum","title":"AuthorityProof mandatory authority quorum","proposed_owner":"Authority system maintainer — UNASSIGNED","owner_approval":"Three distinct mandatory roles; no role conflation","criteria":"AuthorityProof independently verifies ordered 3/3 Muse, David and execution-authorization receipts, all bound to current AcceptanceProof report digest and current challenges.","evidence_schema":"AuthorityQuorumEvidence/1","dependencies":["muse-checkpoint","david-approval","production-identity"],"required":["muse_receipt_sha256","david_receipt_sha256","execution_authorization_receipt_sha256","authority_chain_sha256","acceptance_report_sha256"]},
 {"id":"muse-checkpoint","title":"Independent Muse checkpoint","proposed_owner":"Muse checkpoint seat — identity NOT VERIFIED","owner_approval":"Muse must answer an issued fresh challenge independently; no synthetic substitute.","criteria":"Authenticated Muse checkpoint receipt binds current report digest, challenge nonce, checkpoint ID, timestamp and policy version; independently verified against production identity/trust.","evidence_schema":"MuseCheckpointEvidence/1","dependencies":["production-identity","trust-anchors"],"required":["checkpoint_id","principal_id","challenge_sha256","nonce","acceptance_report_sha256","issued_at","expires_at","signature"]},
 {"id":"david-approval","title":"Independent David owner approval","proposed_owner":"David — approval subject only; no approval presumed","owner_approval":"David must personally approve exact digest and scope through an independently authenticated channel.","criteria":"Authenticated David approval receipt binds exact AcceptanceProof report digest, scope, current challenge, expiry and explicit approval statement.","evidence_schema":"DavidApprovalEvidence/1","dependencies":["production-identity","trust-anchors"],"required":["approval_id","principal_id","challenge_sha256","nonce","acceptance_report_sha256","scope","decision","issued_at","expires_at","signature"]},
 {"id":"production-identity","title":"Production identity authentication","proposed_owner":"IdentityProof maintainer — UNASSIGNED","owner_approval":"Independent identity authority and verifier; no self-enrollment.","criteria":"Production identity provider and signer identities authenticated with verifiable certificate/key status, identity binding and revocation checks.","evidence_schema":"ProductionIdentityEvidence/1","dependencies":["trust-anchors"],"required":["identity_registry_sha256","principal_bindings","issuer_chain_sha256","revocation_status","verified_at","verifier_receipt"]},
 {"id":"trust-anchors","title":"Production trust anchors and authenticated time","proposed_owner":"TrustAnchorProof maintainer — UNASSIGNED","owner_approval":"Independent root governance and verifier; test HMAC prohibited.","criteria":"Pinned production trust roots, validated issuer chains, authenticated timestamp tokens, revocation evidence and rotation/expiry controls.","evidence_schema":"ProductionTrustEvidence/1","dependencies":[],"required":["root_fingerprints","issuer_chain_sha256","tsa_token_sha256","revocation_evidence_sha256","verified_at","verifier_receipt"]},
 {"id":"independent-witnesses","title":"Independent witness quorum","proposed_owner":"WitnessProof maintainer — UNASSIGNED","owner_approval":"Independent witness operators; no producer self-witnessing or shared operator identity.","criteria":"Production witness registry and independent quorum checkpoint signatures agree on tree ID, size, root, sequence and prior root.","evidence_schema":"ProductionWitnessEvidence/1","dependencies":["production-identity","trust-anchors"],"required":["witness_registry_sha256","checkpoint_sha256","distinct_operator_count","quorum_policy","verified_at","verifier_receipt"]},
 {"id":"authenticated-attestation","title":"Authenticated build attestation","proposed_owner":"Build/Attestation maintainer — UNASSIGNED","owner_approval":"Independent builder identity and attestation verifier.","criteria":"Authenticated provenance attestation binds source revision, builder identity, toolchain, build inputs and artifact digest; verifies under production trust.","evidence_schema":"AuthenticatedAttestationEvidence/1","dependencies":["production-identity","trust-anchors"],"required":["artifact_sha256","source_revision","builder_identity","toolchain_digest","attestation_sha256","verified_at","verifier_receipt"]},
 {"id":"transparency-checkpoint","title":"Production transparency checkpoint","proposed_owner":"TransparencyProof maintainer — UNASSIGNED","owner_approval":"Independent log operator and witness verification.","criteria":"Production transparency log provides signed tree head, inclusion and consistency proof, freshness and independent witness confirmation.","evidence_schema":"TransparencyCheckpointEvidence/1","dependencies":["trust-anchors","independent-witnesses"],"required":["log_id","tree_size","tree_root","signed_tree_head_sha256","inclusion_proof_sha256","consistency_proof_sha256","verified_at","verifier_receipt"]},
 {"id":"signer-binding","title":"Artifact-to-release-signer binding","proposed_owner":"Sign/ArtifactBinding maintainer — UNASSIGNED","owner_approval":"Independent signer-certificate verifier.","criteria":"Exact release artifact digest bound to approved production signing certificate, valid chain, key usage, validity and revocation state.","evidence_schema":"SignerBindingEvidence/1","dependencies":["production-identity","trust-anchors","authenticated-attestation"],"required":["artifact_sha256","certificate_fingerprint","issuer_chain_sha256","key_usage","revocation_status","verified_at","verifier_receipt"]},
 {"id":"dependency-policy","title":"Production dependency policy","proposed_owner":"DependencyProof/PolicyProof maintainer — UNASSIGNED","owner_approval":"Independent policy owner and evidence verifier.","criteria":"Pinned dependency inventory/SBOM, current advisory data, license/provenance policy and signed policy decision; no unresolved prohibited dependency.","evidence_schema":"DependencyPolicyEvidence/1","dependencies":["authenticated-attestation","production-identity"],"required":["sbom_sha256","advisory_snapshot_sha256","policy_version","decision","exceptions","verified_at","verifier_receipt"]},
 {"id":"execution-authorization","title":"Explicit execution authorization","proposed_owner":"ExecutionProof authority — UNASSIGNED","owner_approval":"Distinct third mandatory authority role; separate from Muse and David.","criteria":"A separately issued, scoped, expiring, one-use production authorization explicitly permits the named operation; acceptance/readiness tools never execute it.","evidence_schema":"ExecutionAuthorizationEvidence/1","dependencies":["authority-quorum","muse-checkpoint","david-approval","production-identity","trust-anchors","independent-witnesses","authenticated-attestation","transparency-checkpoint","signer-binding","dependency-policy"],"required":["authorization_id","operation_scope","acceptance_report_sha256","challenge_sha256","nonce","issued_at","expires_at","single_use","signature","verifier_receipt"]}
]
GAP_IDS=tuple(x["id"] for x in GAPS)
GAP_BY_ID={x["id"]:x for x in GAPS}
def canon(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False)
def digest(x):return hashlib.sha256(canon(x).encode()).hexdigest()
def filehash(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def nowiso():return datetime.now(timezone.utc).isoformat().replace("+00:00","Z")
def parse_time(v):
 if not isinstance(v,str):raise ValueError("timezone-aware ISO timestamp required")
 d=datetime.fromisoformat(v.replace("Z","+00:00"))
 if d.tzinfo is None:raise ValueError("timezone required")
 return d.astimezone(timezone.utc)
def fresh(v,now=None,max_age=86400):
 try:
  d=parse_time(v); n=now or datetime.now(timezone.utc); age=(n-d).total_seconds()
  return -120<=age<=max_age
 except Exception:return False
def report_binding(work):
 p=Path(work)/"AcceptanceProof/examples/live-acceptance-report.json"
 if not p.is_file():return None
 x=json.loads(p.read_text(encoding="utf-8"))
 if x.get("schema")!="AcceptanceReport/1" or x.get("system_acceptance_verdict")!="PASS" or x.get("live_release_verdict")!="BLOCK":return None
 return filehash(p)
def dependency_order(gaps=GAPS):
 seen=set();order=[]
 def visit(gid,stack):
  if gid in stack:raise ValueError("gap dependency cycle: "+gid)
  if gid in seen:return
  if gid not in GAP_BY_ID:raise ValueError("unknown dependency "+gid)
  for dep in GAP_BY_ID[gid]["dependencies"]:visit(dep,stack+(gid,))
  seen.add(gid);order.append(gid)
 for g in gaps:visit(g["id"],())
 return order
def initial_state(report_sha):
 return {"schema":"ReadinessState/1","acceptance_report_sha256":report_sha,"gaps":{g:{"status":"OPEN","evidence":None,"submitted_by":None,"verified_by":None,"closed_by":None,"history":[]} for g in GAP_IDS}}
def _record(state,gid,status,actor,details):
 rec=state["gaps"][gid];rec["status"]=status;rec["history"].append({"status":status,"actor":actor,"at":nowiso(),"details":details})
def transition(state,gid,target,actor,details=None):
 if gid not in GAP_BY_ID:raise ValueError("unknown gap")
 if not isinstance(actor,str) or not actor.strip():raise ValueError("actor required")
 rec=state["gaps"][gid];cur=rec["status"];details=details or {}
 if target not in STATES or STATES.index(target)!=STATES.index(cur)+1:raise ValueError("out-of-order transition")
 if target=="EVIDENCE_SUBMITTED":
  ev=details.get("evidence")
  if not isinstance(ev,dict) or ev.get("schema")!=GAP_BY_ID[gid]["evidence_schema"]:raise ValueError("evidence schema mismatch")
  if ev.get("acceptance_report_sha256")!=state["acceptance_report_sha256"]:raise ValueError("evidence not bound to current AcceptanceProof report")
  if ev.get("synthetic") is not True:raise ValueError("intake accepts only explicitly labelled synthetic fixtures in this offline build")
  issued=parse_time(ev.get("issued_at"));expires=parse_time(ev.get("expires_at"));current=datetime.now(timezone.utc)
  if not fresh(ev.get("issued_at")) or expires<=current or expires<=issued or expires>issued+timedelta(days=30):raise ValueError("evidence stale or expired")
  missing=[k for k in GAP_BY_ID[gid]["required"] if k not in ev]
  if missing:raise ValueError("evidence missing fields: "+",".join(missing))
  rec["evidence"]=ev;rec["submitted_by"]=actor
 if target=="VERIFIED":
  if actor==rec["submitted_by"]:raise ValueError("submitter cannot verify own evidence")
  ev=rec.get("evidence")
  if not ev or ev.get("synthetic") is not True:raise ValueError("evidence absent or not test-only fixture")
  if ev.get("acceptance_report_sha256")!=state["acceptance_report_sha256"]:raise ValueError("evidence digest mismatch")
  if ev.get("verifier_result")!="PASS" or ev.get("verifier_id")!=actor:raise ValueError("independent verifier receipt missing")
  if not fresh(ev.get("verified_at")):raise ValueError("verification stale")
  deps=GAP_BY_ID[gid]["dependencies"]
  if any(state["gaps"][d]["status"]!="CLOSED" for d in deps):raise ValueError("dependencies not closed: "+",".join(d for d in deps if state["gaps"][d]["status"]!="CLOSED"))
  rec["verified_by"]=actor
 if target=="CLOSED":
  if actor in (rec["submitted_by"],rec["verified_by"]):raise ValueError("no self-closure; closer must be distinct from submitter and verifier")
  if rec.get("verified_by") is None:raise ValueError("independent verification required before closure")
  deps=GAP_BY_ID[gid]["dependencies"]
  if any(state["gaps"][d]["status"]!="CLOSED" for d in deps):raise ValueError("dependencies not closed")
  rec["closed_by"]=actor
 _record(state,gid,target,actor,details.get("note",""))
 return state
def challenge(role,report_sha,challenge_id,nonce,issued_at,expires_at):
 if role not in ("muse_checkpoint","david_approval","execution_authorization"):raise ValueError("unsupported owner role")
 payload={"schema":"ReadinessChallenge/1","challenge_id":challenge_id,"role":role,"nonce":nonce,"acceptance_report_sha256":report_sha,"issued_at":issued_at,"expires_at":expires_at,"challenge_authenticator":"LOCAL_SYNTHETIC_ONLY_NOT_PRODUCTION_SIGNED","synthetic":True}
 payload["challenge_sha256"]=digest(payload);return payload
def verify_owner_receipt(receipt,ch,expected_role,report_sha,now=None):
 if not isinstance(receipt,dict):return {"valid":False,"reason":"receipt missing"}
 if not isinstance(ch,dict):return {"valid":False,"reason":"challenge missing"}
 required={"schema","receipt_id","principal_id","role","challenge_id","nonce","challenge_sha256","acceptance_report_sha256","previous_receipt_sha256","decision","issued_at","expires_at","signature","synthetic"}
 if set(receipt)!=required or receipt.get("schema")!="ReadinessOwnerReceipt/1":return {"valid":False,"reason":"receipt schema/fields invalid"}
 if receipt.get("synthetic") is not True or receipt.get("signature",{}).get("algorithm")!="HMAC-SHA256-TEST-ONLY":return {"valid":False,"reason":"production authentication NOT VERIFIED; only synthetic test receipt supported"}
 if ch.get("schema")!="ReadinessChallenge/1" or ch.get("synthetic") is not True or ch.get("challenge_authenticator")!="LOCAL_SYNTHETIC_ONLY_NOT_PRODUCTION_SIGNED":return {"valid":False,"reason":"challenge is not a supported synthetic fixture"}
 chbody={k:v for k,v in ch.items() if k!="challenge_sha256"}
 if not hmac.compare_digest(str(ch.get("challenge_sha256","")),digest(chbody)):return {"valid":False,"reason":"challenge digest invalid"}
 if not fresh(ch.get("issued_at"),now) or parse_time(ch.get("expires_at"))<=(now or datetime.now(timezone.utc)):return {"valid":False,"reason":"challenge expired or stale"}
 if receipt["role"]!=expected_role or ch.get("role")!=expected_role:return {"valid":False,"reason":"role mismatch"}
 if receipt["challenge_id"]!=ch.get("challenge_id") or receipt["nonce"]!=ch.get("nonce") or receipt["challenge_sha256"]!=ch.get("challenge_sha256"):return {"valid":False,"reason":"challenge response/replay mismatch"}
 if receipt["acceptance_report_sha256"]!=report_sha or ch.get("acceptance_report_sha256")!=report_sha:return {"valid":False,"reason":"AcceptanceProof report digest mismatch"}
 if receipt["decision"]!="APPROVE":return {"valid":False,"reason":"explicit approval absent"}
 n=now or datetime.now(timezone.utc)
 if not fresh(receipt["issued_at"],n) or parse_time(receipt["expires_at"])<=n or parse_time(receipt["expires_at"])>parse_time(ch["expires_at"]):return {"valid":False,"reason":"receipt stale or expired"}
 sig=receipt["signature"]
 payload={k:v for k,v in receipt.items() if k!="signature"}
 expected=hmac.new(TEST_LABEL.encode(),canon(payload).encode(),hashlib.sha256).hexdigest()
 if not hmac.compare_digest(str(sig.get("value","")),expected):return {"valid":False,"reason":"synthetic fixture signature invalid"}
 return {"valid":True,"synthetic":True,"production_authenticated":False,"principal_id":receipt["principal_id"],"receipt_sha256":digest(receipt)}
def make_synthetic_receipt(role,principal,ch,report_sha,previous_receipt_sha256=None):
 x={"schema":"ReadinessOwnerReceipt/1","receipt_id":"SYNTH-"+role,"principal_id":principal,"role":role,"challenge_id":ch["challenge_id"],"nonce":ch["nonce"],"challenge_sha256":ch["challenge_sha256"],"acceptance_report_sha256":report_sha,"previous_receipt_sha256":previous_receipt_sha256,"decision":"APPROVE","issued_at":nowiso(),"expires_at":ch["expires_at"],"synthetic":True}
 x["signature"]={"algorithm":"HMAC-SHA256-TEST-ONLY","value":hmac.new(TEST_LABEL.encode(),canon(x).encode(),hashlib.sha256).hexdigest()}
 return x
def verify_authority_quorum(receipts,challenges,report_sha,now=None):
 roles=("muse_checkpoint","david_approval","execution_authorization")
 if not isinstance(receipts,list) or len(receipts)!=3:return {"valid":False,"quorum":"0/3","reason":"exactly three mandatory receipts required"}
 if not isinstance(challenges,list) or len(challenges)!=3:return {"valid":False,"quorum":"0/3","reason":"three issued challenges required"}
 by_id={c.get("challenge_id"):c for c in challenges if isinstance(c,dict)}
 if len(by_id)!=3:return {"valid":False,"quorum":"0/3","reason":"challenge IDs duplicate or malformed"}
 principals=set();previous=None;verified=[]
 for index,(receipt,role) in enumerate(zip(receipts,roles)):
  if receipt.get("role")!=role:return {"valid":False,"quorum":f"{index}/3","reason":"mandatory role order invalid"}
  if receipt.get("principal_id") in principals:return {"valid":False,"quorum":f"{index}/3","reason":"principal reuse/self-approval"}
  principals.add(receipt.get("principal_id"))
  if receipt.get("previous_receipt_sha256")!=previous:return {"valid":False,"quorum":f"{index}/3","reason":"receipt chain parent mismatch"}
  ch=by_id.get(receipt.get("challenge_id"))
  result=verify_owner_receipt(receipt,ch,role,report_sha,now)
  if not result.get("valid"):return {"valid":False,"quorum":f"{index}/3","reason":result.get("reason")}
  verified.append(result);previous=digest(receipt)
 return {"valid":True,"quorum":"3/3","roles":list(roles),"receipts":verified,"production_authenticated":False,"synthetic":True,"chain_sha256":previous}
def readiness_level(state):
 closed={g for g,r in state["gaps"].items() if r["status"]=="CLOSED"}
 n=len(closed)
 gates=[
  ("L1_FOUNDATION",{"trust-anchors","production-identity"}),
  ("L2_OWNER_AUTHORITY",{"trust-anchors","production-identity","muse-checkpoint","david-approval","authority-quorum"}),
  ("L3_TECHNICAL_ASSURANCE",{"trust-anchors","production-identity","muse-checkpoint","david-approval","authority-quorum","independent-witnesses","authenticated-attestation","transparency-checkpoint","signer-binding","dependency-policy"}),
  ("L4_READY_DECISION_ONLY",set(GAP_IDS))]
 level="L0_BLOCKED";next_gate="L1_FOUNDATION requires trust-anchors + production-identity"
 for name,required in gates:
  if required.issubset(closed):level=name
 if level=="L1_FOUNDATION":next_gate="L2_OWNER_AUTHORITY requires Muse checkpoint, David approval and AuthorityProof 3/3"
 elif level=="L2_OWNER_AUTHORITY":next_gate="L3_TECHNICAL_ASSURANCE requires witnesses, attestation, transparency, signer binding and dependency policy"
 elif level=="L3_TECHNICAL_ASSURANCE":next_gate="L4_READY_DECISION_ONLY requires explicit execution authorization evidence"
 elif level=="L4_READY_DECISION_ONLY":next_gate="Separate human-controlled release authorization; readiness never executes"
 return {"level":level,"score":n,"out_of":len(GAP_IDS),"closed":n,"required_next":next_gate}
def evaluate_live(work=None):
 work=Path(work or Path.home()/"work").resolve();binding=report_binding(work)
 if binding is None:raise ValueError("AcceptanceProof report missing, invalid, or not system PASS/live BLOCK")
 state=initial_state(binding)
 intake=work/"ReadinessProof/examples/live-intake"
 reasons={}
 for gid in GAP_IDS:
  f=intake/(gid+".json")
  if f.is_file():
   try:
    obj=json.loads(f.read_text())
    reasons[gid]="SUBMITTED_NOT_VERIFIED" if obj.get("synthetic") is not True else "SYNTHETIC_FIXTURE_NOT_LIVE_EVIDENCE"
   except Exception:reasons[gid]="MALFORMED_INTAKE"
  else:reasons[gid]="MISSING"
 return {"schema":SCHEMA,"created_at":nowiso(),"acceptance_report_sha256":binding,"source_acceptance_report":"AcceptanceProof/examples/live-acceptance-report.json","gap_count":len(GAP_IDS),"gaps":[{"id":g,"title":GAP_BY_ID[g]["title"],"status":"OPEN","live_evidence":reasons.get(g,"MISSING"),"proposed_owner":GAP_BY_ID[g]["proposed_owner"],"dependencies":GAP_BY_ID[g]["dependencies"],"closure_criteria":GAP_BY_ID[g]["criteria"]} for g in GAP_IDS],"owner_authority":{"muse_checkpoint":"MISSING","david_approval":"MISSING","authority_quorum":"0/3","production_authenticated":False},"readiness":readiness_level(state),"readiness_verdict":"BLOCKED","synthetic_fixtures_used":False,"execution_permitted":False,"release_authorized":False,"release_executed":False,"limitations":["No production trust roots, identity keys, authenticated time or external verification service are configured.","Local synthetic HMAC fixture material is public test data, not a real key or owner signature.","The live intake folder is empty; no Muse checkpoint, David approval or execution authorization is asserted.","This readiness verifier does not issue execution capability or release authorization."]}
def simulate_ready(report_sha):
 state=initial_state(report_sha);events=[]
 for gid in dependency_order():
  g=GAP_BY_ID[gid];issued=nowiso();expires=(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat().replace("+00:00","Z")
  ev={"schema":g["evidence_schema"],"acceptance_report_sha256":report_sha,"synthetic":True,"issued_at":issued,"expires_at":expires,"verifier_result":"PASS","verifier_id":"independent-test-verifier","verified_at":issued}
  for k in g["required"]:ev.setdefault(k,"SYNTHETIC-"+k)
  transition(state,gid,"EVIDENCE_SUBMITTED","synthetic-evidence-issuer",{"evidence":ev})
  transition(state,gid,"VERIFIED","independent-test-verifier")
  transition(state,gid,"CLOSED","synthetic-closure-authority")
  events.append({"gap":gid,"status":"CLOSED","synthetic":True})
 level=readiness_level(state)
 return {"schema":"SyntheticReadinessSimulation/1","verdict":"READY_DECISION_ONLY" if level["level"]=="L4_READY_DECISION_ONLY" else "BLOCKED","readiness":level,"events":events,"all_synthetic":True,"production_authenticated":False,"execution_permitted":False,"release_authorized":False,"release_executed":False}
def verify_state(state):
 if not isinstance(state,dict) or state.get("schema")!="ReadinessState/1" or not isinstance(state.get("acceptance_report_sha256"),str) or not re.fullmatch(r"[0-9a-f]{64}",state["acceptance_report_sha256"]) or set(state.get("gaps",{}))!=set(GAP_IDS):return False
 for gid,rec in state["gaps"].items():
  if rec.get("status") not in STATES:return False
  hist=rec.get("history",[])
  expected=STATES[1:len(hist)+1]
  if len(hist)>len(STATES) or [x.get("status") for x in hist]!=list(expected) or (hist[-1].get("status") if hist else "OPEN")!=rec["status"]:return False
  if rec["status"] in ("EVIDENCE_SUBMITTED","VERIFIED","CLOSED"):
   ev=rec.get("evidence")
   if not isinstance(ev,dict) or ev.get("schema")!=GAP_BY_ID[gid]["evidence_schema"] or ev.get("acceptance_report_sha256")!=state["acceptance_report_sha256"] or ev.get("synthetic") is not True:return False
   if not rec.get("submitted_by"):return False
  if rec["status"] in ("VERIFIED","CLOSED"):
   if not rec.get("verified_by") or rec.get("verified_by")==rec.get("submitted_by"):return False
   if any(state["gaps"][d]["status"]!="CLOSED" for d in GAP_BY_ID[gid]["dependencies"]):return False
  if rec["status"]=="CLOSED":
   if not rec.get("closed_by") or rec["closed_by"] in (rec.get("submitted_by"),rec.get("verified_by")):return False
 return True

