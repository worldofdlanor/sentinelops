"use strict";
const $=id=>document.getElementById(id);
let report,selected=null,requestId=0;
function el(tag,text,cls){const n=document.createElement(tag);if(text!==undefined)n.textContent=text;if(cls)n.className=cls;return n;}
let bundles, active="full", current;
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
function notice(s){$("notice").textContent=s;}
function apply(data){
 report=data;$("dataset").textContent=data.label+" / "+data.dataset.slice(0,12)+" / synthetic demonstration";
 $("events").textContent=data.events;$("count").textContent=data.alerts.length;
 $("high").textContent=data.alerts.filter(a=>a.severity==="high").length;$("open").textContent=data.alerts.filter(a=>a.state!=="resolved").length;
 $("composition").replaceChildren(...Object.entries(data.event_types).map(([id,count])=>{const d=el("div",id+" / "+count+" events","event-type"),m=el("meter");m.min=0;m.max=data.events;m.value=count;d.append(m);return d;}));
 $("rules").replaceChildren(...data.rules.map(r=>{const d=el("div",undefined,"rule");d.append(el("code",r.id),el("span",r.title),el("span",r.technique));return d;}));
 if(!data.alerts.some(a=>a.key===selected))selected=null;queue();review();
}
function queue(){
 const q=$("search").value.toLowerCase(),s=$("severity").value,t=$("state").value;
 const matches=report.alerts.filter(a=>(!s||a.severity===s)&&(!t||a.state===t)&&[a.title,a.user,a.rule,a.source_ip].join(" ").toLowerCase().includes(q));
 $("alerts").replaceChildren(...matches.map(a=>{const b=el("button",undefined,"alert "+a.severity+(selected===a.key?" selected":""));b.setAttribute("aria-pressed",String(selected===a.key));const d=el("div");d.append(el("strong",a.title),el("small",a.rule+" / "+a.user+" / "+a.source_ip),el("small",a.state.toUpperCase()+" | "+a.timestamp.slice(11,19)+" UTC"));b.append(el("span",undefined,"stripe"),d,el("span",a.severity,"tag "+a.severity));b.onclick=()=>{selected=a.key;queue();review();};return b;}));
 if(!matches.length)$("alerts").append(el("p","No matching detections.","muted"));
}
async function review(){
 const token=++requestId,a=report.alerts.find(a=>a.key===selected),d=$("detail");d.replaceChildren();$("case-form").hidden=!a;$("case-id").textContent=a?a.rule:"NO SELECTION";
 if(!a){d.append(el("p","Select a detection to inspect its evidence.","muted"));return;}
 d.append(el("h2",a.title));const list=el("dl");for(const [k,v] of Object.entries({Account:a.user,Host:a.host,Source:a.source_ip,Technique:a.technique,Time:a.timestamp,Event:a.event_id}))list.append(el("dt",k),el("dd",v||"Unknown"));d.append(list,el("p",a.guidance,"hint"));
 $("disposition").value=a.state;$("note").value=a.note;const pre=el("pre","Loading evidence...");d.append(pre);
 try{const e=await api("/api/evidence/"+a.key);if(token!==requestId)return;pre.textContent="TRIGGER\n"+JSON.stringify(e.trigger,null,2)+"\n\nRELATED EVENTS ("+e.count+")\n"+e.related.map(x=>x.timestamp+" | "+x.event_id+" | "+x.id).join("\n");}catch(e){if(token===requestId)pre.textContent=e.message;}
}
for(const id of ["severity","state","search"])$(id).addEventListener("input",()=>{if(report)queue();});
async function resetScenario(){try{selected=null;apply(await api("/api/reset",{}));notice("Scenario loaded.");}catch(e){notice(e.message);}}
$("reset").onclick=resetScenario;
$("scenario").onchange=resetScenario;
$("case-form").onsubmit=async e=>{e.preventDefault();try{apply(await api("/api/save",{key:selected,dataset:report.dataset,state:$("disposition").value,note:$("note").value}));notice("Disposition saved for this tab.");}catch(e){notice(e.message);}};
$("export").onclick=()=>{if(!report)return;const url=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:"application/json"}));const a=el("a");a.href=url;a.download="sentinelops-report.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);};
api("/api/report").then(apply).catch(e=>notice(e.message));
