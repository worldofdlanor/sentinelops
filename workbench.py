"""Single-user investigation desk. Run locally; never expose to the internet."""
import collections, datetime as dt, hashlib, json, sqlite3, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from contextlib import contextmanager
from generate_demo import sample
from sentinelops import detect, RULES

ROOT=Path(__file__).resolve().parent
LIMIT=2_000_000
GUIDANCE={
 "AUTH-001":"Compare failures against expected source addresses and password changes.",
 "AUTH-002":"Correlate failures and the successful sign-in. Verify source and account owner.",
 "PROC-001":"Review the command line and approved administrative activity.",
 "IAM-001":"Verify the change ticket and intended group membership.",
 "LOG-001":"Confirm scheduled maintenance and preserve available evidence."
}

def parse(raw):
    events=[]; seen=set()
    for i,line in enumerate(raw.splitlines(),1):
        if not line.strip(): continue
        try:
            e=json.loads(line)
            if not isinstance(e,dict) or not {"id","timestamp","event_id"}<=e.keys(): raise ValueError()
            for k in ("id","timestamp","user","host","source_ip","command_line"):
                if k in e and (not isinstance(e[k],str) or len(e[k])>4096): raise ValueError()
            t=dt.datetime.fromisoformat(e["timestamp"])
            if t.tzinfo is None or not e["id"] or e["id"] in seen or type(e["event_id"]) is not int: raise ValueError()
            if "privileged" in e and type(e["privileged"]) is not bool: raise ValueError()
            e["timestamp"]=t.astimezone(dt.timezone.utc).isoformat()
        except (ValueError,TypeError,OverflowError,RecursionError) as exc:
            raise ValueError(f"Invalid event on line {i}") from exc
        seen.add(e["id"]); events.append(e)
        if len(events)>10000: raise ValueError("Maximum 10,000 events")
    if not events: raise ValueError("No events found")
    return sorted(events,key=lambda e:(e["timestamp"],e["id"]))

@contextmanager
def database(path):
    db=sqlite3.connect(path)
    try:
        with db:
            yield db
    finally:
        db.close()

class Desk:
    def __init__(self,path):
        self.path=str(path); self.lock=threading.RLock()
        with database(self.path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS cases(dataset TEXT, alert TEXT, state TEXT, note TEXT, PRIMARY KEY(dataset,alert))")
        self.load(sample(),"Training data")
    def load(self,events,label):
        with self.lock:
            self.events=events; self.label=label
            self.dataset=hashlib.sha256(json.dumps(events,sort_keys=True).encode()).hexdigest()
            self.alerts=[]
            for a in detect(events):
                key=hashlib.sha256(json.dumps([a["rule"],a["event_id"]]).encode()).hexdigest()[:24]
                self.alerts.append(dict(a,key=key,guidance=GUIDANCE[a["rule"]]))
    def report(self):
        with self.lock,database(self.path) as db:
            notes={k:{"state":s,"note":n} for k,s,n in db.execute("SELECT alert,state,note FROM cases WHERE dataset=?",(self.dataset,))}
            return {"dataset":self.dataset,"label":self.label,"events":len(self.events),
             "alerts":[dict(a,**notes.get(a["key"],{"state":"new","note":""})) for a in self.alerts],
             "event_types":dict(collections.Counter(str(e["event_id"]) for e in self.events)),
             "rules":[{"id":k,"title":v[0],"technique":v[1]} for k,v in RULES.items()]}
    def evidence(self,key):
        with self.lock:
            a=next((a for a in self.alerts if a["key"]==key),None)
            if a is None: raise KeyError(key)
            trigger=next(e for e in self.events if e["id"]==a["event_id"])
            time=dt.datetime.fromisoformat(trigger["timestamp"])
            def identity(event):
                user, ip = event.get("user"), event.get("source_ip")
                if not isinstance(user, str) or not user.strip() or not isinstance(ip, str) or not ip.strip():
                    return None
                return user.strip().casefold(), ip.strip().casefold()
            target = identity(trigger)
            related = [trigger] if target is None else [
                e for e in self.events if identity(e) == target
                and abs((dt.datetime.fromisoformat(e["timestamp"]) - time).total_seconds()) <= 600
            ]
            related.sort(key=lambda e: (dt.datetime.fromisoformat(e["timestamp"]), e["id"]))
            return {"trigger":trigger,"related":related[:100],"count":len(related)}
    def save(self,b):
        state,note=b.get("state"),b.get("note")
        if state not in ("new","reviewing","resolved") or not isinstance(note,str) or len(note)>2000: raise ValueError("Invalid disposition")
        if state=="resolved" and not note.strip(): raise ValueError("Add an evidence note before resolving")
        with self.lock,database(self.path) as db:
            if b.get("dataset")!=self.dataset: raise ValueError("Dataset changed; refresh")
            if not any(a["key"]==b.get("key") for a in self.alerts): raise KeyError("Alert not found")
            db.execute("INSERT INTO cases VALUES(?,?,?,?) ON CONFLICT(dataset,alert) DO UPDATE SET state=excluded.state,note=excluded.note",(self.dataset,b["key"],state,note))

def handler(desk):
    class Handler(BaseHTTPRequestHandler):
        def reply(self,code,data,mime="application/json"):
            raw=json.dumps(data).encode() if mime=="application/json" else data
            self.send_response(code); self.send_header("Content-Type",mime)
            self.send_header("Content-Length",str(len(raw)));self.send_header("Cache-Control","no-store")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("Content-Security-Policy","default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'")
            self.end_headers();self.wfile.write(raw)
        def do_GET(self):
            routes={"/":("index.html","text/html; charset=utf-8"),"/app.js":("app.js","text/javascript"),"/style.css":("style.css","text/css")}
            try:
                if self.path in routes:
                    name,mime=routes[self.path];self.reply(200,(ROOT/"web"/name).read_bytes(),mime)
                elif self.path=="/api/report": self.reply(200,desk.report())
                elif self.path.startswith("/api/evidence/"): self.reply(200,desk.evidence(self.path.rsplit("/",1)[-1]))
                else: self.reply(404,{"error":"Not found"})
            except KeyError: self.reply(404,{"error":"Alert not found"})
        def do_POST(self):
            host=self.headers.get("Host");origin=self.headers.get("Origin")
            if host not in (f"localhost:{self.server.server_port}",f"127.0.0.1:{self.server.server_port}") or (origin and origin!="http://"+host) or self.headers.get("X-SentinelOps")!="desk":
                return self.reply(403,{"error":"Local requests only"})
            try:
                size=int(self.headers.get("Content-Length","0"))
                if not 0<size<=LIMIT: return self.reply(413,{"error":"Request too large"})
                b=json.loads(self.rfile.read(size))
                if not isinstance(b,dict): raise ValueError("Expected object")
                if self.path=="/api/import":
                    if not isinstance(b.get("raw"),str): raise ValueError("Expected JSONL")
                    desk.load(parse(b["raw"]),"Imported data")
                elif self.path=="/api/reset": desk.load(sample(),"Training data")
                elif self.path=="/api/save": desk.save(b)
                else: return self.reply(404,{"error":"Not found"})
                self.reply(200,desk.report())
            except (ValueError,TypeError,RecursionError) as e: self.reply(400,{"error":str(e)})
            except KeyError: self.reply(404,{"error":"Alert not found"})
    return Handler

if __name__=="__main__":
    import argparse
    p=argparse.ArgumentParser();p.add_argument("--port",type=int,default=8765);p.add_argument("--db",default=str(ROOT/"desk.sqlite3"));args=p.parse_args()
    with ThreadingHTTPServer(("127.0.0.1",args.port),handler(Desk(args.db))) as server:
        print(f"Investigation desk: http://127.0.0.1:{args.port}",flush=True)
        server.serve_forever()
