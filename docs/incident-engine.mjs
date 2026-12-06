/* SentinelOps incident correlation, AI-assisted. Synthetic/authorized data only. */
export const stages={
  "AUTH-001": {
    "name": "Authentication pressure",
    "weight": 15,
    "technique": "T1110"
  },
  "AUTH-002": {
    "name": "Suspicious sign-in",
    "weight": 30,
    "technique": "T1110"
  },
  "PROC-001": {
    "name": "Script execution",
    "weight": 25,
    "technique": "T1059.001"
  },
  "IAM-001": {
    "name": "Privilege change",
    "weight": 20,
    "technique": "T1098"
  },
  "LOG-001": {
    "name": "Audit log cleared",
    "weight": 10,
    "technique": "T1070.001"
  }
};
export function correlate(input){
 if(!Array.isArray(input)||input.length>10000)throw Error("Expected up to 10,000 alerts");
 const norm=x=>typeof x==="string"?x.trim().toLowerCase():"";
 const ids=new Set(),rows=[];
 for(const a of input){
  if(!a||typeof a!=="object"||!Object.hasOwn(stages,a.rule)||typeof a.event_id!=="string"||!a.event_id.trim()||typeof a.timestamp!=="string"||!/T.*(?:Z|[+-]\d\d:\d\d)$/.test(a.timestamp)||!Number.isFinite(Date.parse(a.timestamp)))throw Error("Invalid or unsupported alert");
  for(const k of ["user","host","source_ip"])if(a[k]!=null&&typeof a[k]!=="string")throw Error("Invalid identity field");
  const id=JSON.stringify([a.rule,a.event_id]);if(ids.has(id))throw Error("Duplicate rule/event identifier");ids.add(id);
  rows.push({rule:a.rule,event_id:a.event_id,timestamp:new Date(a.timestamp).toISOString(),user:norm(a.user),host:norm(a.host),source_ip:norm(a.source_ip),time:Date.parse(a.timestamp)});
 }
 rows.sort((a,b)=>a.time-b.time||a.event_id.localeCompare(b.event_id)||a.rule.localeCompare(b.rule));
 const byIdentity=new Map(), assigned=new Set(),cases=[];
 const key=a=>JSON.stringify([a.user,a.host]);
 for(const a of rows){
  if(!a.user||!a.host)continue;
  const k=key(a);if(!byIdentity.has(k))byIdentity.set(k,[]);byIdentity.get(k).push(a);
 }
 for(const list of byIdentity.values()){
  const anchors=list.filter(a=>a.rule==="AUTH-002"&&a.source_ip);
  const buckets=new Map(anchors.map(a=>[a,[a]]));
  const pressures=list.filter(a=>a.rule==="AUTH-001"&&a.source_ip);
  for(const p of pressures){
   const next=anchors.find(a=>a.source_ip===p.source_ip&&a.time>=p.time&&a.time-p.time<=600000);
   if(next)buckets.get(next).push(p);
  }
  for(const a of list){
   if(a.rule==="AUTH-001"||a.rule==="AUTH-002")continue;
   const previous=anchors.filter(x=>x.time<=a.time&&a.time-x.time<=1800000);
   if(previous.length){
    const latest=previous[previous.length-1];
    if(previous.filter(x=>x.time===latest.time).length===1)buckets.get(latest).push(a);
   }
  }
  for(const [anchor,evidence] of buckets){
   evidence.sort((a,b)=>a.time-b.time||a.event_id.localeCompare(b.event_id)||a.rule.localeCompare(b.rule));
   evidence.forEach(a=>assigned.add(a));
   const distinct=[...new Set(evidence.map(a=>a.rule))];
   const score=distinct.reduce((s,r)=>s+stages[r].weight,0);
   cases.push({id:anchor.event_id,user:anchor.user,host:anchor.host,source_ip:anchor.source_ip,score,priority:score>=80?"Critical":score>=50?"High":"Review",duration_minutes:(evidence.at(-1).time-evidence[0].time)/60000,drivers:distinct.map(r=>({rule:r,...stages[r]})),evidence:evidence.map(({time,...a})=>a)});
  }
 }
 cases.sort((a,b)=>b.score-a.score||a.id.localeCompare(b.id));
 return {schema:"sentinelops.incident.v1",alerts:rows.length,incidents:cases,unassigned:rows.filter(a=>!assigned.has(a)).map(({time,...a})=>a)};
}
export function fixture(){
 const r=(rule,n,min,extra={})=>({rule,event_id:"evt-"+n,timestamp:new Date(Date.UTC(2026,0,1,0,min)).toISOString(),user:"demo-user",host:"lab-windows",source_ip:"192.0.2.10",...extra});
 return [r("AUTH-001",5,4),r("AUTH-002",6,5),r("PROC-001",7,7),r("IAM-001",8,9),r("LOG-001",9,10)];
}
export function runTests(){
 let passed=0;
 function check(label,condition){if(!condition)throw Error("FAILED "+label);passed++}
 function rejects(fn){try{fn();return false}catch{return true}}
 const f=fixture(),c=correlate(f);
 check("all five distinct stages",c.incidents.length===1&&c.incidents[0].score===100&&c.incidents[0].evidence.length===5);
 check("chronological reconstruction",JSON.stringify(c)===JSON.stringify(correlate([...f].reverse())));
 check("case and whitespace normalization",correlate(f.map((a,i)=>i===2?{...a,user:" DEMO-USER ",host:" LAB-WINDOWS "}:a)).incidents[0].score===100);
 check("separate host",correlate(f.map((a,i)=>i===2?{...a,host:"other"}:a)).incidents[0].score===75);
 check("missing host",correlate(f.map((a,i)=>i===2?{...a,host:""}:a)).unassigned.length===1);
 check("different source IP on auth",correlate(f.map((a,i)=>i===0?{...a,source_ip:"198.51.100.9"}:a)).incidents[0].score===85);
 check("out of window",correlate(f.map((a,i)=>i===2?{...a,timestamp:"2026-01-01T00:36:00Z"}:a)).unassigned.length===1);
 check("exact 30 minute boundary",correlate(f.map((a,i)=>i===2?{...a,timestamp:"2026-01-01T00:35:00Z"}:a)).incidents[0].score===100);
 check("distinct stage weights",correlate([...f,{...f[2],event_id:"another"}]).incidents[0].score===100);
 check("empty baseline",correlate([]).incidents.length===0);
 check("no anchor",correlate([f[2]]).unassigned.length===1);
 check("duplicate rejects",rejects(()=>correlate([...f,f[0]])));
 check("invalid time rejects",rejects(()=>correlate([{...f[0],timestamp:"invalid"}])));
 check("unknown rule rejects",rejects(()=>correlate([{...f[0],rule:"unknown"}])));
 check("ambiguous same-time anchor not assigned",correlate([...f,{...f[1],event_id:"another"}]).unassigned.length===3);
 check("nearest preceding anchor",correlate([...f,{...f[1],event_id:"another",timestamp:"2026-01-01T00:06:00Z"}]).incidents.find(a=>a.id==="another").score===85);
 check("missing anchor IP",correlate(f.map((a,i)=>i===1?{...a,source_ip:""}:a)).incidents.length===0);
 return passed;
}
