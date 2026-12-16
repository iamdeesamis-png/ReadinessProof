import argparse,json,uuid
from pathlib import Path
from datetime import datetime,timezone,timedelta
from .core import *
from .audit import Audit
ROOT=Path(__file__).resolve().parents[1]; WORK=Path.home()/"work"
def write_json(path,obj):
 Path(path).parent.mkdir(parents=True,exist_ok=True);Path(path).write_text(json.dumps(obj,indent=2,sort_keys=True)+"\n")
def bundle(report,audit):
 x={"schema":BUNDLE,"version":1,"created_at":report["created_at"],"acceptance_report_sha256":report["acceptance_report_sha256"],"gap_count":report["gap_count"],"gaps":report["gaps"],"owner_authority":report["owner_authority"],"readiness":report["readiness"],"readiness_verdict":report["readiness_verdict"],"remaining_limitations":report["limitations"],"audit":audit,"synthetic_fixtures_used":False,"execution_permitted":False,"release_authorized":False,"release_executed":False,"read_only":True}
 x["report_sha256"]=digest(report);x["bundle_sha256"]=digest(x);return x
def verify_bundle(x):
 b={k:v for k,v in x.items() if k!="bundle_sha256"}
 ok=(x.get("schema")==BUNDLE and digest(b)==x.get("bundle_sha256") and x.get("readiness_verdict")=="BLOCKED" and x.get("execution_permitted") is False and x.get("release_authorized") is False and x.get("synthetic_fixtures_used") is False)
 return {"valid":ok,"readiness_verdict":x.get("readiness_verdict"),"level":x.get("readiness",{}).get("level"),"gaps":x.get("gap_count"),"execution_permitted":False}
def main():
 p=argparse.ArgumentParser(prog="readinessproof",description="Offline readiness gap closure verifier; never executes/releases.")
 s=p.add_subparsers(dest="cmd",required=True)
 for name in ("evaluate-live","simulate-ready","verify-audit","verify-bundle","intake-status"):s.add_parser(name)
 v=s.add_parser("verify-owner-receipt");v.add_argument("--receipt",required=True);v.add_argument("--challenge",required=True);v.add_argument("--role",required=True,choices=("muse_checkpoint","david_approval","execution_authorization"))
 c=s.add_parser("issue-challenge");c.add_argument("--role",required=True,choices=("muse_checkpoint","david_approval","execution_authorization"))
 a=p.parse_args()
 try:
  if a.cmd=="verify-audit":
   print(json.dumps(Audit(ROOT/"examples/readiness-audit.jsonl").verify(),indent=2));return 0
  if a.cmd=="verify-bundle":
   x=json.loads((ROOT/"examples/offline-readiness-bundle.json").read_text());v=verify_bundle(x);print(json.dumps(v,indent=2));return 0 if v["valid"] else 2
  if a.cmd=="intake-status":
   x=evaluate_live(WORK);print(json.dumps({"owner_authority":x["owner_authority"],"gaps":[{"id":g["id"],"live_evidence":g["live_evidence"]} for g in x["gaps"]]},indent=2));return 0
  if a.cmd=="verify-owner-receipt":
   binding=report_binding(WORK)
   receipt=json.loads(Path(a.receipt).read_text());ch=json.loads(Path(a.challenge).read_text())
   result=verify_owner_receipt(receipt,ch,a.role,binding)
   print(json.dumps(result,indent=2));return 0 if result.get("valid") else 2
  if a.cmd=="issue-challenge":
   binding=report_binding(WORK)
   if not binding:raise ValueError("AcceptanceProof report unavailable or not PASS/BLOCK")
   issued=nowiso();expires=(datetime.now(timezone.utc)+timedelta(minutes=10)).isoformat().replace("+00:00","Z")
   ch=challenge(a.role,binding,"SYNTH-CH-"+uuid.uuid4().hex,uuid.uuid4().hex+uuid.uuid4().hex,issued,expires)
   ch["synthetic"]=True
   out=ROOT/"examples/synthetic"/(a.role+"-challenge.json");write_json(out,ch)
   print(json.dumps({"created":str(out),"challenge_sha256":ch["challenge_sha256"],"synthetic":True,"production_signed":False,"note":"Fixture only. Not a real request for owner approval."},indent=2));return 0
  binding=report_binding(WORK)
  if not binding:raise ValueError("AcceptanceProof report unavailable or not PASS/BLOCK")
  if a.cmd=="simulate-ready":
   sim=simulate_ready(binding);write_json(ROOT/"examples/synthetic/readiness-simulation.json",sim)
   audit=Audit(ROOT/"examples/readiness-audit.jsonl");audit.append({"event":"synthetic-all-gaps-closed-simulation","verdict":sim["verdict"],"readiness":sim["readiness"],"production_authenticated":False,"execution_permitted":False})
   print(json.dumps(sim,indent=2));return 0 if sim["verdict"]=="READY_DECISION_ONLY" else 2
  report=evaluate_live(WORK);write_json(ROOT/"examples/live-readiness-report.json",report)
  audit=Audit(ROOT/"examples/readiness-audit.jsonl")
  audit.append({"event":"live-readiness-evaluation","acceptance_report_sha256":binding,"readiness":report["readiness"],"owner_authority":report["owner_authority"],"gaps":[{"id":g["id"],"status":g["status"],"live_evidence":g["live_evidence"]} for g in report["gaps"]],"execution_permitted":False,"release_authorized":False})
  ast=audit.verify();write_json(ROOT/"examples/offline-readiness-bundle.json",bundle(report,ast))
  print(json.dumps({"readiness_verdict":report["readiness_verdict"],"readiness":report["readiness"],"gaps":report["gaps"],"owner_authority":report["owner_authority"],"audit":ast,"bundle":verify_bundle(json.loads((ROOT/"examples/offline-readiness-bundle.json").read_text())),"execution_permitted":False,"release_authorized":False},indent=2))
  return 0
 except Exception as e:
  print(json.dumps({"verdict":"BLOCKED","error":type(e).__name__,"message":str(e)}));return 2
if __name__=="__main__":raise SystemExit(main())
