import hashlib,hmac,json,re
from pathlib import Path
from .core import canon,digest,ZERO
SENSITIVE=re.compile(r"(?i)(secret|password|token|private.?key|credential|email|phone|address|nonce|signature|authorization)")
def redact(x):
 if isinstance(x,dict):return {str(k):("[REDACTED]" if SENSITIVE.search(str(k)) else redact(v)) for k,v in x.items()}
 if isinstance(x,list):return [redact(v) for v in x]
 if isinstance(x,str):return re.sub(r"(?i)(token|password|secret)=\S+",r"\1=[REDACTED]",x)
 return x
class Audit:
 def __init__(self,path):self.path=Path(path)
 def verify(self):
  prev=ZERO;n=0
  if not self.path.exists():return {"valid":True,"entries":0,"head":prev}
  for line in self.path.read_text().splitlines():
   n+=1;r=json.loads(line);body={k:v for k,v in r.items() if k!="record_hash"}
   if r.get("sequence")!=n or r.get("previous_hash")!=prev:raise ValueError("audit sequence/fork")
   if not hmac.compare_digest(r.get("record_hash",""),hashlib.sha256((prev+canon(body)).encode()).hexdigest()):raise ValueError("audit tamper")
   prev=r["record_hash"]
  return {"valid":True,"entries":n,"head":prev}
 def append(self,event):
  st=self.verify();row={"sequence":st["entries"]+1,"previous_hash":st["head"],"event":redact(event)}
  row["record_hash"]=hashlib.sha256((st["head"]+canon(row)).encode()).hexdigest()
  self.path.parent.mkdir(parents=True,exist_ok=True)
  with self.path.open("a") as f:f.write(canon(row)+"\n")
  return row
