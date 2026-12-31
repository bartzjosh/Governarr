"use strict";
(()=>{
let view=null,busy=false,action="";
const e=id=>document.getElementById(id);
const status=v=>e("security-status").textContent=v;
const say=(id,v)=>e(id).textContent=v;
const make=(r,tag,v,cls)=>{const x=document.createElement(tag);x.textContent=v??"";if(cls)x.className=cls;r.append(x);return x};
const stamp=v=>v?new Date(v*1000).toLocaleString():"Not yet";
async function load(){
 if(busy||transportBusy)return;
 try{view=await get("/api/security");renderTransport(view.managed_https,view.can_manage_https);const v=view.vault;const https=location.protocol==="https:";
 say("vault-encrypted",v.initialized?"AES-256":"Unavailable");say("vault-key-status",v.initialized?(v.migration_pending?"Migration awaiting finalization":view.key_separate?"Authenticated vault · separate key directory":"Authenticated vault · local key directory"):"Check vault settings");
 say("security-transport",https?"HTTPS":"HTTP");say("security-tls-mode",https?"Encrypted browser connection":"Browser login and settings not encrypted. Set up HTTPS.");
 say("security-http-count",String(view.insecure_integrations.length));say("security-key-id",v.key_id||"—");say("security-rotated",stamp(v.rotated));
 const list=e("security-http-list");list.replaceChildren();
 if(view.insecure_integrations.length)for(const app of view.insecure_integrations)make(list,"div",app+" · HTTP credential transport","security-warning-row");else make(list,"p","No configured credential-bearing HTTP integrations.","empty");
 const log=e("security-events");log.replaceChildren();for(const r of view.events){const row=make(log,"div","","event-row");make(row,"span","","event-dot");const body=make(row,"div","");make(body,"strong",r.action+" · "+r.result);make(body,"div",stamp(r.ts)+(r.detail?" · "+r.detail:""),"event-meta");}
 if(!view.events.length)make(log,"p","No security events recorded yet.","empty");
 for(const id of ["security-rotate","security-backup"])e(id).disabled=!https||!view.rotation_available||!v.initialized||v.migration_pending;
 say("external-api-state",view.external_api_enabled?"Enabled":"Disabled");e("external-api-state").className="health-pill "+(view.external_api_enabled?"":"neutral");
 const endpoints=e("external-api-resources");endpoints.replaceChildren();for(const resource of view.external_api_resources||[])make(endpoints,"code","GET /api/v1/"+resource,"api-resource");
 e("external-api-enable").disabled=!https||!view.rotation_available||!v.initialized||v.migration_pending;
 e("external-api-disable").disabled=e("external-api-enable").disabled||!view.external_api_enabled;
 status(!https?"Credential backup and rotation are available using HTTPS or the offline Unraid utility.":"");
 }catch{status("Security status unavailable; check the credential vault.");}
}
function open(kind){
 action=kind;clear();e("security-passphrase-fields").hidden=kind!=="backup";e("security-api-fields").hidden=kind!=="api-token";
 const descriptions={rotate:["Rotate encryption key","Existing credentials will be re-encrypted with a new key; the app will verify the new vault before removing older keys."],backup:["Encrypted credential backup","Choose a strong, unique passphrase. Keep it separately; it is required to recover this backup."],"api-token":["Generate external API token","Copy this new token before saving. Saving revokes the previous token; connected apps must use the new value."],"api-disable":["Disable external API?","Revoke the active read-only API credential. External applications will no longer be able to retrieve information."]};
 say("security-dialog-title",descriptions[kind][0]);say("security-dialog-detail",descriptions[kind][1]);say("security-dialog-status","");say("security-api-copy-status","");
 if(kind==="api-token"){const bytes=crypto.getRandomValues(new Uint8Array(32));e("security-api-token").value=Array.from(bytes,b=>b.toString(16).padStart(2,"0")).join("");}
 e("security-dialog").showModal();
}
function clear(){for(const id of ["security-password","security-passphrase","security-repeat","security-api-token"])e(id).value="";e("security-confirm").checked=false;}
e("security-api-copy").onclick=async()=>{try{await navigator.clipboard.writeText(e("security-api-token").value);say("security-api-copy-status","Copied. Store the token securely.");}catch{e("security-api-token").select();say("security-api-copy-status","Select and copy the token manually.");}};
e("external-api-enable").onclick=()=>open("api-token");e("external-api-disable").onclick=()=>open("api-disable");
e("security-dialog").addEventListener("close",clear);
e("security-rotate").onclick=()=>open("rotate");e("security-backup").onclick=()=>open("backup");e("security-refresh").onclick=load;
e("security-restore-help").onclick=()=>{e("security-restore-info").hidden=!e("security-restore-info").hidden;};
e("security-submit").onclick=async()=>{
 if(busy||location.protocol!=="https:"||!e("security-confirm").checked||!e("security-password").value){say("security-dialog-status","Confirm the action and enter your current password over HTTPS.");return;}
 let body={confirm:true,password:e("security-password").value};
 if(action==="api-token")body.token=e("security-api-token").value;
 if(action==="backup"){body.passphrase=e("security-passphrase").value;body.repeat=e("security-repeat").value;if(body.passphrase.length<16||body.passphrase!==body.repeat){say("security-dialog-status","Use matching passphrases of at least 16 characters.");return;}}
 busy=true;e("security-submit").disabled=true;const finish=window.GovernarrExtras?.track("Credential "+action);let ok=false;
 try{const csrf=document.querySelector('form[action="/logout"] input[name="csrf"]').value;const res=await fetch("/api/security/"+action,{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json","X-CSRF-Token":csrf},body:JSON.stringify(body)});
 if(res.status===401){location.assign("/login");return;}
 if(!res.ok){const result=await res.json();throw Error(result.message||result.error||"Credential operation failed");}
 if(action==="backup"){const blob=await res.blob(),url=URL.createObjectURL(blob),a=document.createElement("a");a.href=url;a.download="governarr-credentials.encrypted.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);say("security-dialog-status","Encrypted backup downloaded.");}else{const result=await res.json();say("security-dialog-status",result.message||"Credential operation completed.");}
 ok=true;
 }catch(err){say("security-dialog-status",err.message);}finally{clear();busy=false;e("security-submit").disabled=false;finish?.(ok);load();}
};
e("security-export-events").onclick=()=>{const rows=[["Timestamp","Action","Result","Detail"],...(view?.events||[]).map(x=>[stamp(x.ts),x.action,x.result,x.detail])];const esc=x=>'"'+String(x??"").replace(/"/g,'""').replace(/^(\s*[=+@-])/,"'$1")+'"';const b=new Blob([rows.map(r=>r.map(esc).join(",")).join("\r\n")],{type:"text/csv"});const url=URL.createObjectURL(b),a=document.createElement("a");a.href=url;a.download="governarr-security-audit.csv";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)};
let transport=null,transportOwner=false,transportBusy=false,transportAction="";
const td=e("managed-https-dialog");
const tlsDescriptions={
 prepare:["Prepare local HTTPS","Governarr generates the certificate for the configured LAN IP. The current connection remains unchanged until you activate the trial."],
 discard:["Discard prepared certificate","The current connection will not change."],
 activate:["Activate HTTPS trial","Verify the certificate fingerprint directly on Unraid, import the downloaded public CA, and sign in at the new HTTPS address. You have ten minutes to confirm; otherwise the previous transport is restored. Your current session ends and write grants must be revoked."],
 confirm:["Keep HTTPS enabled","Confirm that you can reach this dashboard over trusted HTTPS. This makes the connection permanent."],
 disable:["Disable HTTPS?","This returns the dashboard to unencrypted LAN HTTP, disables HTTPS-only credential operations and restarts the container. Your existing login session will end."],
 cancel:["Cancel HTTPS trial","Restore the previous connection and restart the dashboard. Sign in again after it is available."]
};
function renderTransport(v,owner){
 if(!v)return;transport=v;transportOwner=!!owner;
 const active=!!v.active,candidate=!!v.candidate,trial=!!v.deadline,external=v.external_mode!=="off",editable=owner&&v.supported&&!transportBusy;
 const badge=e("managed-https-state");badge.textContent=external?"Externally managed":trial?"Trial active":active?"Enabled":candidate?"Prepared":"Disabled";badge.className="health-pill "+(trial?"warning":active||external?"":"neutral");
 const toggle=e("managed-https-toggle");toggle.checked=active||external;toggle.disabled=!editable||trial;
 say("managed-https-description",external?"Configured by the host or trusted reverse proxy. Change its transport outside Governarr.":!v.supported?"Managed HTTPS requires a private IPv4 LAN bind address.":active?"Native HTTPS is active. Only explicitly authorized owner actions can modify transport.":candidate?"Certificate ready. Verify and trust the public CA before activating.":"Generate and trust a local certificate, then activate HTTPS.");
 e("managed-https-details").hidden=!(candidate||active);const meta=v.candidate||v.active;
 if(meta){const url=e("managed-https-url");url.href=v.https_url;url.textContent=v.https_url?.replace("#security","")||"—";say("managed-https-expiry-label",candidate?"Prepared certificate expires":"Active certificate expires");say("managed-https-expires",stamp(meta.expires)+(meta.days_left<=30?" · renew soon":""));say("managed-https-fingerprint",meta.fingerprint?.match(/.{1,2}/g)?.join(":")||"—");say("managed-https-path","sha256sum /mnt/user/appdata/media-companion/"+meta.ca_path);}
 const download=e("managed-https-download");download.hidden=!owner||!meta;download.href="/api/security/https-ca-"+(candidate?"candidate":"active");
 for(const [id,show] of [["prepare",!active&&!candidate&&!trial],["activate",candidate&&!trial],["discard",candidate&&!trial],["confirm",trial],["cancel",trial],["renew",active&&!trial&&!candidate]])e("managed-https-"+id).hidden=!editable||!show;
 updateTrial();
}
function updateTrial(){
 const t=e("managed-https-trial");t.hidden=!transport?.deadline;
 if(transport?.deadline){const seconds=Math.max(0,Math.ceil(transport.deadline-Date.now()/1000));t.textContent="Confirmation window: "+Math.floor(seconds/60)+":"+String(seconds%60).padStart(2,"0")+" remaining. Sign in over trusted HTTPS and confirm before time expires; otherwise the prior transport returns."}
}
setInterval(updateTrial,1000);
function openTransport(action){
 if(!transportOwner||transportBusy||!transport?.supported)return;
 transportAction=action;
 const d=tlsDescriptions[action];say("managed-https-dialog-title",d[0]);say("managed-https-dialog-description",d[1]+(location.protocol==="http:"?" This initial setup uses your existing unencrypted HTTP connection. If that LAN is not trusted, use the bundled offline HTTPS helper instead.":""));say("managed-https-dialog-result","");e("managed-https-password").value="";e("managed-https-consent").checked=false;
 say("managed-https-consent-text",action==="activate"?"I independently verified the displayed CA fingerprint and imported its public certificate. I authorize a trial restart.":action==="disable"?"I understand login traffic will be unencrypted and authorize the restart.":"I authorize this change.");
 td.showModal();
}
td.addEventListener("close",()=>{e("managed-https-password").value="";e("managed-https-consent").checked=false;});
e("managed-https-toggle").onchange=()=>{
 const wanted=e("managed-https-toggle").checked;e("managed-https-toggle").checked=!!transport?.active;
 if(wanted)openTransport(transport?.candidate?"activate":"prepare");else openTransport("disable");
};
for(const a of ["prepare","activate","discard","confirm","cancel"])e("managed-https-"+a).onclick=()=>openTransport(a);
e("managed-https-renew").onclick=()=>openTransport("prepare");
e("managed-https-submit").onclick=async()=>{
 if(transportBusy||!e("managed-https-consent").checked||!e("managed-https-password").value){say("managed-https-dialog-result","Enter current owner password and confirm.");return;}
 const action=transportAction,body={confirm:true,password:e("managed-https-password").value, trusted:action==="activate",fingerprint:transport?.candidate?.fingerprint};
 const csrf=document.querySelector('form[action="/logout"] input[name="csrf"]').value;
 transportBusy=true;e("managed-https-submit").disabled=true;say("managed-https-dialog-result","Processing securely on this server…");
 let restarting=false;
 try{
  const res=await fetch("/api/security/https-"+action,{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json","X-CSRF-Token":csrf},body:JSON.stringify(body)}),j=await res.json();
  if(!res.ok||!j.ok)throw Error(j.message||j.error||"Unable to complete the HTTPS change.");
  restarting=!!j.restart;td.close();say("managed-https-result",j.message);
  if(restarting){
   const link=e("managed-https-reconnect");link.href=j.transport.active?j.transport.https_url:j.transport.http_url;link.hidden=false;
   say("managed-https-result",j.message+" Wait for the container to restart, then use the link below.");
   e("managed-https-toggle").disabled=true;for(const b of e("managed-https-actions").querySelectorAll("button"))b.disabled=true;
  }else renderTransport(j.transport,transportOwner);
 }catch(err){say("managed-https-dialog-result",err.message);}
 finally{e("managed-https-password").value="";e("managed-https-consent").checked=false;transportBusy=false;e("managed-https-submit").disabled=false;if(!restarting)load();}
};
window.GovernarrSecurity={tab(n){if(n==="security")load()}};
if(active==="security")load();
})();
