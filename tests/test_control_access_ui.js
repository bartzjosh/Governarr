const assert=require("node:assert/strict"),fs=require("node:fs"),vm=require("node:vm");
class Element{
  constructor(tag="div"){this.tagName=tag;this.children=[];this.value="";this.hidden=false;this.attributes={};this.classList={toggle(){},add(){},remove(){}}}
  append(n){this.children.push(n)}
  replaceChildren(){this.children=[]}
  setAttribute(k,v){this.attributes[k]=v}
}
const elements=new Map(),get=id=>{if(!elements.has(id))elements.set(id,new Element());return elements.get(id)};
const document={getElementById:get,createElement:t=>new Element(t),querySelector:()=>({value:"test-csrf"})};
const view={revision:"r1",settings_revision:"s1",tdarr:{mode:"manual",increase:false,proofs:{transcodecpu:{}}},configured:{tdarr:true,sonarr:true,radarr:true},maintenance:[{service:"sonarr",action:"arr_remove_failed",mode:"read",verified:false},{service:"radarr",action:"arr_remove_failed",mode:"read",verified:false}],cooldown:60};
let posts=[],dialogs=[],password=null,reject=false;
const window={GovernarrExtras:{updated(){}}};
const context=vm.createContext({document,window,console,GovernarrDialog:{password:async opts=>{dialogs.push(opts);return password},confirm:async()=>true},fetch:async(url,options)=>{
  if(!options)return {ok:true,json:async()=>view};
  const b=JSON.parse(options.body);posts.push({url,b});
  if(reject)return {ok:false,json:async()=>({ok:false,message:"Invalid password"})};
  return {ok:true,json:async()=>({ok:true,message:"Saved",access:{...view,revision:"r2"}})}
}});
vm.runInContext(fs.readFileSync("static/control-access.js","utf8"),context);
const descendants=n=>[n,...n.children.flatMap(descendants)];
const btn=(card,title)=>descendants(card).find(x=>x.tagName==="button"&&x.textContent===title);
const cardByTitle=prefix=>descendants(get("access-body")).find(x=>x.tagName==="article"&&x.children[0]?.textContent.startsWith(prefix));
async function main(){
  await get("access-refresh").onclick();
  btn(cardByTitle("2. Choose"),"Automatic control").onclick();
  descendants(cardByTitle("2. Choose")).find(x=>x.tagName==="input").checked=true;
  descendants(cardByTitle("2. Choose")).find(x=>x.tagName==="input").onchange();
  btn(cardByTitle("sonarr"),"Manual control").onclick();btn(cardByTitle("radarr"),"Manual control").onclick();
  assert.equal(dialogs.length,0);assert.equal(posts.length,0);assert.equal(get("access-draft-count").textContent,"3 unsaved permission changes");
  await get("access-apply").onclick();assert.equal(dialogs.length,1);assert.equal(posts.length,0);
  password="test-password";reject=true;
  await get("access-apply").onclick();assert.equal(posts.length,1);assert.equal(get("access-draft").hidden,false);
  reject=false;await get("access-apply").onclick();
  assert.equal(posts.length,2);assert.equal(posts[1].url,"/api/access/batch");assert.equal(posts[1].b.changes.length,3);assert.equal(posts[1].b.changes[0].increase,true);
  assert.equal(posts[1].b.password,"test-password");assert.equal(posts[1].b.revision,"r1");assert.equal(get("access-draft").hidden,true);
  btn(cardByTitle("sonarr"),"Manual control").onclick();get("access-discard").onclick();assert.equal(posts.length,2);assert.equal(get("access-draft").hidden,true);
  console.log("Staged multi-scope edits, cancellation, retry, one-request authorization and discard passed.");
}
main().catch(err=>{console.error(err);process.exitCode=1});
