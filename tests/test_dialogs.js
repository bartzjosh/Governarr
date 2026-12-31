const assert=require("node:assert/strict"),fs=require("node:fs"),vm=require("node:vm");
class Element {
 constructor(){this.events={};this.isConnected=true;this.children=[];this.open=false;this.value="";this.classList={toggle:()=>{}};}
 addEventListener(type,fn){this.events[type]=fn;}
 fire(type){let prevented=false;this.events[type]?.({preventDefault(){prevented=true;}});return prevented;}
 focus(){document.activeElement=this;}
 select(){this.selected=true;}
 replaceChildren(){this.children=[];}
 append(node){this.children.push(node);if(this.children.length===1)this.value=node.value;}
 showModal(){this.open=true;}
 close(){this.open=false;this.fire("close");}
}
const elements=new Map(),document={activeElement:new Element(),getElementById:id=>{if(!elements.has(id))elements.set(id,new Element());return elements.get(id)},createElement:()=>new Element()};
let ctx=vm.createContext({window:{},document,console});vm.runInContext(fs.readFileSync("static/dialogs.js","utf8"),ctx);
const dlg=ctx.window.GovernarrDialog,e=id=>document.getElementById(id);
async function main(){
 let originating=document.activeElement;
 let pending=dlg.confirm({title:"Save",message:"Test",accept:"Save schedule"});
 assert.equal(e("app-dialog-title").textContent,"Save");assert.equal(e("app-dialog-accept").textContent,"Save schedule");
 assert.equal(document.activeElement,e("app-dialog-cancel"));
 assert.equal(await dlg.confirm({title:"Duplicate"}),false);
 e("app-dialog-cancel").fire("click");assert.equal(await pending,false);assert.equal(document.activeElement,originating);
 pending=dlg.confirm({title:"Save"});assert.equal(e("app-dialog-form").fire("submit"),true);assert.equal(await pending,true);
 pending=dlg.confirm({title:"Save"});assert.equal(e("app-dialog").fire("cancel"),true);assert.equal(await pending,false);
 pending=dlg.text({title:"Rename",value:"Old label"});assert.equal(e("app-dialog-input").value,"Old label");assert.equal(document.activeElement,e("app-dialog-input"));
 e("app-dialog-input").value=" ";e("app-dialog-form").fire("submit");assert.equal(e("app-dialog").open,true);
 e("app-dialog-input").value="  New label  ";e("app-dialog-form").fire("submit");assert.equal(await pending,"New label");
 pending=dlg.password({title:"Authorize 2 permission changes",label:"Administrator password"});
 assert.equal(e("app-dialog-input").type,"password");
 assert.equal(e("app-dialog-input").autocomplete,"current-password");
 assert.equal(e("app-dialog-input").value,"");
 e("app-dialog-input").value="  test password  ";e("app-dialog-form").fire("submit");assert.equal(await pending,"  test password  ");
 assert.equal(e("app-dialog-input").value,"");assert.equal(e("app-dialog-input").type,"text");
 pending=dlg.password({title:"Authorize"});e("app-dialog-input").value="not submitted";e("app-dialog").fire("cancel");assert.equal(await pending,null);assert.equal(e("app-dialog-input").value,"");
 pending=dlg.choose({title:"Hide",choices:[["3600000","1 hour"],["always","Always"]]});e("app-dialog-choices").value="always";e("app-dialog-form").fire("submit");assert.equal(await pending,"always");
 pending=dlg.choose({title:"Hide",choices:[["3600000","1 hour"]]});e("app-dialog").fire("cancel");assert.equal(await pending,null);
 for(const file of ["app.js","extras.js","schedule.js"]){assert.doesNotMatch(fs.readFileSync("static/"+file,"utf8"),/(?:^|[^.\w])(?:window\.)?(?:confirm|prompt|alert)\(/m);}
 // Evaluate the isolated persistence/filter block using a fixed clock.
 const code=fs.readFileSync("static/extras.js","utf8"),block=code.slice(code.indexOf('const hiddenKey='),code.indexOf('const fmt=(v,d=1)'));
 const rec={id:"queue-Failed download",title:"Failed download",level:"warning",category:"Queues"};
 let local=JSON.stringify([{id:rec.id,title:rec.title,until:10000},{id:"forever",title:"Always",until:"always"},{id:"expired",title:"Expired",until:100}]);let now=1000;
 let rctx=vm.createContext({console,Number,Map,JSON,Date:{now:()=>now},localStorage:{getItem:()=>local,setItem:(k,v)=>{local=v;}},clampText:v=>v,p:{levels:{warning:true},cats:{Queues:true}},$:()=>({}),setInterval:()=>{}});
 vm.runInContext(block+"\nthis.visible=recommendationVisible;this.expire=expireHidden;this.hidden=hiddenRecs;",rctx);
 assert.equal(rctx.hidden.size,2);assert.equal(rctx.visible(rec),false);
 assert.equal(rctx.visible({...rec,id:"forever"}),false);now=10001;assert.equal(rctx.expire(),true);
 assert.equal(rctx.visible(rec),true);assert.equal(rctx.visible({...rec,id:"forever"}),false);assert.equal(JSON.parse(local).length,1);
 console.log("Theme-aware dialog behavior, safe cancellation, native prompt removal, and persisted recommendation expiration assertions passed");
}
main().catch(err=>{console.error(err);process.exitCode=1});
