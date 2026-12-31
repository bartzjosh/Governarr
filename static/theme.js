"use strict";
(() => {
const palettes={
 dark:["#0a1020","#10182a","#131e32","#18243a","#f1f5ff","#a2b2cc","#283850","#ad9cff","#56d8ee","#55e4ad","#ffc26d","#77a9ff","#ff879b"],
 light:["#eef2f7","#ffffff","#ffffff","#e6ecf5","#19263a","#586980","#cad5e3","#5845a8","#007b91","#087b50","#a66000","#245aaa","#aa304b"],
 midnight:["#05070b","#0b0e14","#10141c","#151a25","#f5f6fb","#9faabd","#29313d","#ad9cff","#56d8ee","#55e4ad","#ffc26d","#77a9ff","#ff879b"],
 ocean:["#071925","#0c2431","#123044","#173c50","#e5f8ff","#9cc9d8","#275267","#75c8ff","#4fe0d6","#71e7a1","#ffd08a","#8eaaff","#ff9aa4"],
 forest:["#101c19","#142620","#1a3328","#214437","#f0faf1","#aac7af","#385747","#b9e789","#72e0c5","#5ada90","#ffcd80","#8abfc8","#f79ca5"],
 sunset:["#201722","#2b202d","#37283a","#443148","#fff4ed","#d5b8c5","#65445b","#e5a9ff","#ffaed5","#a9e1b8","#ffc780","#9bc2ff","#ff8790"],
 slate:["#151920","#1d232c","#242b35","#2c3642","#edf2f8","#aebac9","#3b4755","#b1c6ff","#6ce0e6","#79e3af","#ffc586","#9fc4ff","#ff939f"],
 lavender:["#f4f1fb","#faf8ff","#ffffff","#eae4f6","#2e2346","#655777","#d9d0e8","#6842a0","#126c80","#087950","#985800","#365eab","#ad375b"],
 paper:["#f8f5ee","#fffdfa","#ffffff","#eee9df","#292622","#605a51","#dcd5c8","#725498","#257988","#08784b","#995700","#305e9a","#a8394f"],
 nord:["#202630","#28313e","#303a49","#394655","#eef4fa","#b9c8d9","#49596d","#b4b7ed","#7dd7e6","#9ddba6","#f3cb92","#92b9f4","#f3a0aa"]
};
const names={system:"System (automatic)",dark:"Governarr dark",light:"Cloud light",midnight:"Midnight OLED",ocean:"Ocean",forest:"Evergreen",sunset:"Sunset",slate:"Slate",lavender:"Lavender light",paper:"Warm paper",nord:"Nord",custom:"Custom theme"};
const colorKeys=["bg","sidebar","surface","surface2","text","muted","line","violet","cyan","mint","amber","blue","red"];
const media=window.matchMedia("(prefers-color-scheme: light)");
const resolve=(mode,colors)=>mode==="system"?palettes[media.matches?"light":"dark"]:mode==="custom"&&Array.isArray(colors)&&colors.length===13&&colors.every(v=>typeof v==="string"&&/^#[0-9a-f]{6}$/i.test(v))?colors:palettes[mode]||palettes.dark;
let current="dark",custom=null,density="standard";
function apply(mode,colors,spacing){current=mode;custom=colors;density=spacing;let vals=resolve(mode,colors);const root=document.documentElement;root.dataset.theme=mode;root.dataset.density=spacing||"standard";colorKeys.forEach((k,i)=>root.style.setProperty("--"+k,vals[i]));root.style.setProperty("--soft",vals[5]);let rgb=vals[0].slice(1).match(/../g).map(v=>parseInt(v,16));root.style.colorScheme=(rgb[0]*.299+rgb[1]*.587+rgb[2]*.114)>145?"light":"dark";return vals}
function populate(select){if(!select)return;let prev=select.value;select.replaceChildren();for(const [value,label] of Object.entries(names)){let op=document.createElement("option");op.value=value;op.textContent=label;select.append(op)}select.value=Object.hasOwn(names,prev)?prev:"dark";}
let p={};try{p=JSON.parse(localStorage.getItem("governarr.studio")||"{}")||{}}catch{}
if(!p||typeof p!=="object"||Array.isArray(p))p={};
if(!Object.hasOwn(names,p.theme))p.theme="dark";apply(p.theme,p.colors,p.density);
media.addEventListener?.("change",()=>{if(current==="system"){apply(current,custom,density);window.dispatchEvent(new Event("governarr-theme-changed"));}});
window.GovernarrTheme={palettes,names,colorKeys,resolve,apply,populate};
})();
