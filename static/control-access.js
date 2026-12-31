"use strict";
(()=>{
const $=id=>document.getElementById(id),root=$("access"),body=$("access-body");
if(!root)return;
const kinds={transcodecpu:"CPU transcode",transcodegpu:"GPU transcode",healthcheckcpu:"CPU health check",healthcheckgpu:"GPU health check"},labels={arr_remove_failed:"Remove eligible failed queue record",sab_archive_completed:"Archive eligible completed history",sab_clear_warnings:"Clear eligible warnings"};
let view,preview=null,busy=false,selected="transcodecpu";
const draft=new Map();
function node(p,tag,text,cls){const n=document.createElement(tag);if(text!=null)n.textContent=text;if(cls)n.className=cls;p.append(n);return n}
function button(p,t,fn,cls="secondary-button"){const n=node(p,"button",t,cls);n.type="button";n.onclick=fn;return n}
function box(p,t,d){let n=node(p,"article",null,"panel access-card");node(n,"h3",t);if(d)node(n,"p",d,"muted");return n}
function label(v){return v==="auto"?"Automatic control":v==="manual"?"Manual control":"Read-only"}
function status(m,error=false){
  $("access-result").textContent=m;$("access-result").classList.toggle("schedule-error-text",error);
  if(error && draft.size){$("access-draft-summary").textContent=m;$("access-draft-summary").classList.add("schedule-error-text")}
}
const csrf=()=>document.querySelector('form[action="/logout"] input[name="csrf"]').value;
async function post(a,b){const r=await fetch("/api/access/"+a,{method:"POST",headers:{"Content-Type":"application/json","X-CSRF-Token":csrf()},body:JSON.stringify(b)});const j=await r.json();if(!r.ok||!j.ok)throw Error(j.message||j.error||"Permission request failed.");return j}
async function load(){
  if(root.hidden||busy)return;
  busy=true;
  try{
    const r=await fetch("/api/access");if(!r.ok)throw Error("Could not read authorization status.");
    const next=await r.json();
    const changed=view&&(next.revision!==view.revision||next.settings_revision!==view.settings_revision);
    if(changed&&draft.size){draft.clear();status("Permissions or integration settings changed. Your unsaved selections were cleared; review the current permissions.")}
    if(changed)preview=null;
    view=next;render();
  }catch(e){status(e.message,true)}finally{busy=false}
}
function key(row){return row.service+":"+row.action}
function proposedTdarr(){return draft.get("tdarr")||{action:"mode",mode:view.tdarr.mode,increase:view.tdarr.increase}}
function stageTdarr(mode,increase){
  if(busy)return;
  increase=mode==="auto"&&increase;
  if(mode===view.tdarr.mode&&increase===view.tdarr.increase)draft.delete("tdarr");
  else draft.set("tdarr",{action:"mode",mode,increase});
  status("");render()
}
function stageMaintenance(row,mode){
  if(busy)return;
  if(mode===row.mode)draft.delete(key(row));else draft.set(key(row),{action:"maintenance",service:row.service,kind:row.action,mode});
  status("");render()
}
function describe(change){
  if(change.action==="mode")return "Tdarr: "+label(view.tdarr.mode)+" → "+label(change.mode)+(change.mode==="auto"?" · automatic increases "+(change.increase?"allowed":"blocked"):"");
  const row=view.maintenance.find(r=>r.service===change.service&&r.action===change.kind);
  return change.service+" · "+labels[change.kind]+": "+label(row.mode)+" → "+label(change.mode);
}
function renderDraft(){
  const count=draft.size,bar=$("access-draft");
  bar.hidden=!count;$("access-draft-count").textContent=count+" unsaved permission "+(count===1?"change":"changes");
  $("access-draft-summary").classList.remove("schedule-error-text");
  $("access-draft-summary").textContent="Nothing will change until you review and authorize the batch.";
  $("access-apply").disabled=!count;$("access-discard").disabled=!count;
}
async function applyDraft(){
  if(busy||!draft.size||!view)return;
  busy=true;
  const changes=Array.from(draft.values(),x=>({...x}));
  const revision=view.revision,settings_revision=view.settings_revision;
  let password=null;
  try{
    password=await GovernarrDialog.password({
      title:"Authorize "+changes.length+" permission "+(changes.length===1?"change":"changes"),
      message:changes.map(c=>"• "+describe(c)).join("\n")+"\n\nAutomatic permissions may send future eligible requests under your existing rules. All changes will be validated and saved together. No worker verification is included.",
      label:"Primary administrator password",accept:"Authorize & apply"
    });
    if(password===null)return;
    status("Saving permission changes…");
    const request=post("batch",{changes,revision,settings_revision,password,confirm:true});
    password=null;
    const data=await request;
    draft.clear();preview=null;view=data.access;render();status(data.message);window.GovernarrExtras?.updated()
  }catch(e){status(e.message+" No unsaved selections were cleared. Refresh status if settings changed.",true)}
  finally{password=null;busy=false}
}
async function action(a,b,title){
  if(busy)return;
  const probe=a==="probe",verify=a==="verify",revoke=a==="revoke-all"||a==="revoke-tdarr";
  if(verify&&draft.size){status("Apply or discard your pending permission changes before testing a real worker adjustment.",true);return}
  busy=true;let password=null;
  try{
    if(verify){
      password=await GovernarrDialog.password({title,message:"This is a real Tdarr worker-limit change ("+b.current+" → "+b.desired+"), followed by readback. It does not modify library files. The previous limit is not automatically restored.",label:"Primary administrator password",accept:"Verify actual change",danger:true});
      if(password===null)return;
    }else if(revoke){
      const message="This immediately revokes the selected control permissions. "+(draft.size?"All unsaved permission selections will also be discarded. ":"")+"No new commands are authorized.";
      if(!(await GovernarrDialog.confirm({title,message,accept:"Revoke permission",danger:true})))return;
    }
    status("Working…");
    const payload={...b,confirm:true};if(verify)payload.password=password;
    const request=post(a,payload);
    delete payload.password;password=null;
    const data=await request;
    if(probe){preview=data;render();status(data.message)}
    else{if(revoke)draft.clear();preview=null;view=data.access;render();status(data.message);window.GovernarrExtras?.updated()}
  }catch(e){status(e.message,true)}
  finally{password=null;busy=false}
}
function modeButton(parent,mode,current,fn,disabled){
  const n=button(parent,label(mode),fn,current===mode?"primary-button compact-button":"secondary-button");
  n.setAttribute("aria-pressed",String(current===mode));n.disabled=disabled;return n
}
function render(){
  if(!view)return;
  body.replaceChildren();const grid=node(body,"div",null,"access-grid");
  let t=box(grid,"Tdarr · "+label(view.tdarr.mode));
  node(t,"p",view.configured.tdarr?"Connection settings saved. "+(view.connected?"Latest telemetry confirms the selected node.":"Waiting for a successful connection."):"Configure Tdarr URL, API key and node name in Integrations.","muted");
  node(t,"p",view.control_status||"Waiting for evaluation");
  node(t,"p","Effective CPU target: "+(view.target??"Unknown")+" · current: "+(view.observed?.transcodecpu??"Unknown"));
  for(const b of view.blockers||[])node(t,"p",b,"auto-warning");
  if(view.paused)node(t,"p","Emergency pause is active. No new commands are allowed.","auto-warning");
  if(view.legacy)node(t,"p","Legacy bootstrap automatic permission is active. Revoke it before switching to guided control.","auto-warning");
  button(t,"Open Tdarr integration",()=>document.querySelector('[data-tab="integrations"]').click());
  button(t,"Revoke Tdarr permission",()=>action("revoke-tdarr",{},"Turn Tdarr read-only?"));
  let verify=box(grid,"1. Test real worker control","Read tests only confirm API access. A separately confirmed one-worker decrease proves this worker type can be changed. Use the test node when possible.");
  const sel=node(verify,"select");sel.setAttribute("aria-label","Worker type");
  for(const [k,title]of Object.entries(kinds)){const o=node(sel,"option",title+(view.tdarr.proofs[k]?" · verified":""));o.value=k}
  sel.value=selected;sel.onchange=()=>{selected=sel.value;preview=null;render()};
  button(verify,"Read current worker limit",()=>action("probe",{kind:selected},""));
  if(preview){
    node(verify,"p",preview.node+" · "+kinds[preview.kind]+": "+preview.current+" → "+preview.desired,"auto-warning");
    const b=button(verify,"Verify actual change",()=>action("verify",{kind:preview.kind,node_id:preview.node_id,current:preview.current,desired:preview.desired},"Send this real one-worker decrease?"),"primary-button compact-button");
    b.disabled=!!draft.size;if(draft.size)node(verify,"p","Apply or discard pending changes before live verification.","muted");
  }
  let mode=box(grid,"2. Choose control level","Choose your desired level. Once CPU control is verified, Manual lets you apply a saved schedule for a single step. Automatic follows the weekly schedule and resource policy on every poll.");
  const td=proposedTdarr(),pending=draft.has("tdarr");
  if(pending)node(mode,"p","Pending: "+label(td.mode)+(td.mode==="auto"?(td.increase?" · increases allowed":" · increases blocked"):""),"access-pending");
  for(const x of ["read","manual","auto"])modeButton(mode,x,td.mode,()=>stageTdarr(x,td.increase),x!=="read"&&!view.tdarr.proofs.transcodecpu);
  const inc=node(mode,"label",null,"auto-check"),check=node(inc,"input");check.type="checkbox";check.checked=td.increase;check.disabled=td.mode!=="auto"||!view.tdarr.proofs.transcodecpu;check.onchange=()=>stageTdarr(td.mode,check.checked);node(inc,"span","Allow automatic increases (needed for 2 → 4 overnight)");
  node(mode,"p","One step at a time · cooldown "+view.cooldown+" seconds · confirmed telemetry and safety checks still apply.","muted");
  button(mode,"Open worker schedule",()=>{document.querySelector('[data-tab="control"]').click();document.querySelector("#tdarr-schedule-panel")?.scrollIntoView()});
  if(view.manual_result)node(mode,"p",view.manual_result.message,"auto-warning");
  node(body,"h2","Maintenance permissions");node(body,"p","Choose control levels for the specific cleanup actions you want. Automatic SAB maintenance becomes available after a real manual action of that type is verified. Arr failures always require individual approval.","muted");
  const mg=node(body,"div",null,"access-grid");
  for(const row of view.maintenance){
    const card=box(mg,row.service+" · "+label(row.mode),labels[row.action]);
    node(card,"p",row.verified?"A manual action has been verified.":"No successful write/readback recorded yet.","muted");
    const next=draft.get(key(row));if(next)node(card,"p","Pending: "+label(next.mode),"access-pending");
    for(const m of ["read","manual",...(row.supports_auto?["auto"]:[])])modeButton(card,m,next?.mode||row.mode,()=>stageMaintenance(row,m),(m!=="read"&&!view.configured[row.service])||(m==="auto"&&!row.verified));
    button(card,"Open Action Center",()=>document.querySelector('[data-tab="operations"]').click())
  }
  renderDraft()
}
$("access-refresh").onclick=load;
$("access-revoke").onclick=()=>action("revoke-all",{},"Revoke all integration control permissions?");
$("access-apply").onclick=applyDraft;
$("access-discard").onclick=()=>{if(busy)return;draft.clear();status("Unsaved permission changes discarded.");render()};
window.GovernarrAccess={tab:n=>{if(n==="access")load()}};
})();
