"use strict";
// A single accessible, theme-aware dialog for confirmation and short text input.
// No browser-native blocking prompts, and no queued duplicate operations.
(()=>{
 const dialog=document.getElementById("app-dialog"),form=document.getElementById("app-dialog-form");
 const title=document.getElementById("app-dialog-title"),detail=document.getElementById("app-dialog-detail");
 const field=document.getElementById("app-dialog-field"),input=document.getElementById("app-dialog-input");
 const label=document.getElementById("app-dialog-label"),choices=document.getElementById("app-dialog-choices");
 const cancel=document.getElementById("app-dialog-cancel"),accept=document.getElementById("app-dialog-accept");
 let active=null;
 function finish(value){if(!active)return;active.value=value;dialog.close();}
 form.addEventListener("submit",event=>{
  event.preventDefault();
  if(!active)return;
  if(active.mode==="text"){if(!input.value.trim()){input.focus();return;}finish(input.value.trim());}
  else if(active.mode==="password"){if(!input.value){input.focus();return;}finish(input.value);}
  else if(active.mode==="choice"){finish(choices.value);}
  else finish(true);
 });
 cancel.addEventListener("click",()=>finish(active?.mode==="confirm"?false:null));
 dialog.addEventListener("cancel",event=>{event.preventDefault();finish(active?.mode==="confirm"?false:null);});
 dialog.addEventListener("close",()=>{
  if(!active)return;const old=active;active=null;
  input.value="";input.type="text";input.autocomplete="off";choices.replaceChildren();
  if(old.focus?.isConnected)old.focus.focus({preventScroll:true});
  old.resolve(old.value);
 });
 function open(mode,options){
  const fallback=mode==="confirm"?false:null;
  if(active||dialog.open)return Promise.resolve(fallback);
  return new Promise(resolve=>{
   active={mode,resolve,value:fallback,focus:document.activeElement};
   title.textContent=options.title||"Confirm action";detail.textContent=options.message||"";
   detail.hidden=!options.message;label.textContent=options.label||"Display name";
   const hasInput=mode==="text"||mode==="password";
   field.hidden=!hasInput;input.disabled=!hasInput;input.required=hasInput;
   input.type=mode==="password"?"password":"text";input.autocomplete=mode==="password"?"current-password":"off";
   input.value=mode==="password"?"":options.value||"";input.maxLength=mode==="password"?1024:options.maxLength||60;
   choices.hidden=mode!=="choice";choices.disabled=mode!=="choice";choices.replaceChildren();
   for(const [v,text] of options.choices||[]){const option=document.createElement("option");option.value=v;option.textContent=text;choices.append(option);}
   accept.textContent=options.accept||"Continue";accept.classList.toggle("dialog-danger",Boolean(options.danger));
   try{dialog.showModal();if(hasInput){input.focus();if(mode==="text")input.select();}else if(mode==="choice"){choices.focus();}else cancel.focus();}
   catch{active=null;input.value="";input.type="text";input.autocomplete="off";resolve(fallback);}
  });
 }
 window.GovernarrDialog={confirm:options=>open("confirm",options),text:options=>open("text",options),choose:options=>open("choice",options),password:options=>open("password",options)};
})();
