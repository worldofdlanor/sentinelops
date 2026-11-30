"""Build the public browser-only demo from the tested Python detection engine."""
import json
import pathlib
import tempfile
from generate_demo import sample
from workbench import Desk

ROOT=pathlib.Path(__file__).resolve().parent

def build():
    target=ROOT/"docs"
    target.mkdir(exist_ok=True)
    source=ROOT/"web"
    events=sample()
    scenarios={
        "full":("Full investigation shift",events),
        "auth":("Authentication investigation",[e for e in events if e["event_id"] in (4624,4625)]),
        "clean":("Routine sign-ins",[e for e in events if e.get("user","").startswith("normal-")]),
    }
    bundles={}
    with tempfile.TemporaryDirectory() as tmp:
        desk=Desk(pathlib.Path(tmp)/"demo.db")
        for key,(label,rows) in scenarios.items():
            desk.load(rows,label)
            report=desk.report()
            bundles[key]={"report":report,"evidence":{a["key"]:desk.evidence(a["key"]) for a in report["alerts"]}}
    (target/"scenarios.json").write_text(json.dumps(bundles,indent=2),encoding="utf-8")
    html=(source/"index.html").read_text(encoding="utf-8")
    html=html.replace('href="/style.css"','href="./style.css"').replace('src="/app.js"','src="./app.js"')
    html=html.replace("LOCAL LAB","PUBLIC DEMO").replace("LOCAL SESSION","SYNTHETIC DATA")
    html=html.replace('<button id="reset">Load training data</button><label class="button primary" for="upload">Import JSONL +</label><input type="file" id="upload" accept=".jsonl,.ndjson,.txt" hidden>','<label>Scenario<select id="scenario"><option value="full">Full investigation shift</option><option value="auth">Authentication investigation</option><option value="clean">Routine sign-ins</option></select></label><button id="reset">Reset scenario</button>')
    html=html.replace('<p id="dataset"','<p class="muted">Public sandbox. All events are fictional; notes are held in this browser tab and cleared on reload. <a href="https://github.com/worldofdlanor/sentinelops" class="accent">Source and local edition</a></p><p id="dataset"')
    html=html.replace("offline security lab","browser-only demonstration")
    (target/"index.html").write_text(html,encoding="utf-8")
    (target/"style.css").write_text((source/"style.css").read_text(encoding="utf-8"),encoding="utf-8")
    js=(source/"app.js").read_text(encoding="utf-8")
    start=js.index("async function api(");end=js.index("function notice(",start)
    adapter='''let bundles, active="full", current;
async function api(path,body){
 if(!bundles){const response=await fetch("./scenarios.json");if(!response.ok)throw new Error("Demo data unavailable");bundles=await response.json();current=structuredClone(bundles[active].report);}
 if(path==="/api/report")return current;
 if(path==="/api/reset"){active=$("scenario").value;current=structuredClone(bundles[active].report);return current;}
 if(path.startsWith("/api/evidence/")){const evidence=bundles[active].evidence[path.split("/").pop()];if(!evidence)throw new Error("Alert not found");return evidence;}
 if(path==="/api/save"){
   if(body.dataset!==current.dataset)throw new Error("Scenario changed");
   const a=current.alerts.find(x=>x.key===body.key);
   if(!a||!["new","reviewing","resolved"].includes(body.state)||typeof body.note!=="string"||body.note.length>2000)throw new Error("Invalid disposition");
   if(body.state==="resolved"&&!body.note.trim())throw new Error("Add an evidence note before resolving");
   a.state=body.state;a.note=body.note;return current;
 }
 throw new Error("Only synthetic scenarios are available in the public demo");
}
'''
    js=js[:start]+adapter+js[end:]
    js=js.replace(" / local analysis"," / synthetic demonstration").replace("Disposition saved locally.","Disposition saved for this tab.")
    js="\n".join(line for line in js.splitlines() if not line.startswith('$("upload").onchange'))
    js=js.replace('$("reset").onclick=async()=>{try{apply(await api("/api/reset",{}));notice("Training data loaded.");}catch(e){notice(e.message);}};', 'async function resetScenario(){try{selected=null;apply(await api("/api/reset",{}));notice("Scenario loaded.");}catch(e){notice(e.message);}}\n$("reset").onclick=resetScenario;\n$("scenario").onchange=resetScenario;')
    (target/"app.js").write_text(js+"\n",encoding="utf-8")
    (target/".nojekyll").write_text("",encoding="utf-8")
    print("Built",[(k,v["report"]["events"],len(v["report"]["alerts"])) for k,v in bundles.items()])

if __name__=="__main__":
    build()
