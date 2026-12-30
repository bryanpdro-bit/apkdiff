import {analyze,compare,MAX_APK} from "./core.mjs";
const $=x=>document.getElementById(x),status=s=>$("status").textContent=s;
let report=null,busy=false;
const el=(tag,text,cls)=>{const e=document.createElement(tag);if(text!==undefined)e.textContent=text;if(cls)e.className=cls;return e};
const labels={package:"Paquete",version:"Versión",versionCode:"Código de versión",targetSdk:"Android objetivo (SDK)",sha256:"SHA-256 del archivo"};
function identity(info,title){const c=el("div",undefined,"identity");c.append(el("h3",title));const dl=el("dl");for(const [k,v] of Object.entries(labels)){dl.append(el("dt",v),el("dd",info[k]??"No disponible"));}dl.append(el("dt","Firma digital"),el("dd","No comprobada en navegador"));c.append(dl);return c;}
function list(parent,heading,values,cls){const h=el("h3",heading+" · "+values.length),u=el("ul");for(const s of values)u.append(el("li",s,cls));if(!values.length)u.append(el("li","Ninguno","muted"));parent.append(h,u);}
function show(data){
 report=data;$("results").hidden=false;$("identities").replaceChildren();
 if(data.old)$("identities").append(identity(data.old,"Referencia"));
 $("identities").append(identity(data.new,"APK analizada"));
 const ch=$("changes");ch.replaceChildren();
 const desc={permissions:"Permisos declarados",components:"Componentes declarados",explicitlyExported:"Componentes explícitamente exportados"};
 if(data.comparison){$("summary").textContent=(data.demo?"Ejemplo ficticio · ":"")+(data.comparison.packageStatus==="same"?"Identificador de paquete coincidente":"Identificador diferente o desconocido; confirma que comparas la misma aplicación");
 for(const k of Object.keys(desc)){const div=el("div",undefined,"group");div.append(el("h2",desc[k]));list(div,"Añadidos",data.comparison[k].added,"add");list(div,"Eliminados",data.comparison[k].removed,"remove");ch.append(div);}}
 else{$("summary").textContent="Inspección de un único archivo; añade una referencia para comparar.";for(const k of Object.keys(desc)){const div=el("div",undefined,"group");list(div,desc[k],data.new[k],"");ch.append(div);}}
}
function reset(){report=null;$("results").hidden=true;$("identities").replaceChildren();$("changes").replaceChildren();}
function setBusy(v){busy=v;for(const id of ["old","new","run","demo","clear"])$(id).disabled=v;}
for(const id of ["old","new"])$(id).addEventListener("change",()=>{reset();status("Archivos modificados; analiza de nuevo.");});
$("clear").addEventListener("click",()=>{reset();$("old").value="";$("new").value="";status("Archivos y resultados eliminados de la página.");});
$("run").addEventListener("click",async()=>{
 if(busy)return;reset();const a=$("old").files[0],b=$("new").files[0];if(!b){status("Selecciona la APK a analizar.");return;}if([a,b].some(f=>f&&f.size>MAX_APK)){status("El límite es 128 MiB por archivo.");return;}
 setBusy(true);status("Analizando localmente…");
 try{const old=a?await analyze(a):null;const next=await analyze(b);show({old,new:next,comparison:old?compare(old,next):null});status("Análisis finalizado. Revisa el informe.");}catch(e){status("No se pudo analizar: "+e.message);}finally{setBusy(false);}
});
$("demo").addEventListener("click",()=>{
 reset();const base={package:"org.example.demo",version:"1.0",versionCode:"1",targetSdk:"35",sha256:null,permissions:["android.permission.INTERNET"],components:["activity: .Main"],explicitlyExported:[]};
 const next={...base,version:"1.1",versionCode:"2",permissions:[...base.permissions,"android.permission.CAMERA"],components:[...base.components,"service: .Demo"],explicitlyExported:["service: .Demo"]};show({demo:true,old:base,new:next,comparison:compare(base,next)});status("Informe ficticio de demostración; no se ha abierto ninguna APK.");
});
$("export").addEventListener("click",()=>{if(!report)return;const u=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:"application/json"}));const a=el("a");a.href=u;a.download="apkdiff-report.json";a.click();setTimeout(()=>URL.revokeObjectURL(u),1000);});
