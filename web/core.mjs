// APKDiff browser analyzer. Static inspection only; no Android package execution.
export const MAX_APK=128*1024*1024, MAX_MANIFEST=4*1024*1024;
const ANDROID="http://schemas.android.com/apk/res/android";
const dv=b=>new DataView(b.buffer,b.byteOffset,b.byteLength);
const decoder=new TextDecoder("utf-8",{fatal:true});
const asBytes=x=>x instanceof Uint8Array?x:new Uint8Array(x);
function requireOk(ok,message){if(!ok)throw new Error(message)}
function lengths(b,p,utf8,limit){
  requireOk(p+(utf8?1:2)<=limit,"Truncated string length");
  const d=dv(b),v=utf8?b[p]:d.getUint16(p,true),more=utf8?128:32768;
  if(!(v&more))return [v,p+(utf8?1:2)];
  const k=utf8?1:2;requireOk(p+2*k<=limit,"Truncated long string length");
  return [((v&(more-1))*(utf8?256:65536))+(utf8?b[p+k]:d.getUint16(p+k,true)),p+2*k];
}
function parseBinary(b){
  const d=dv(b);requireOk(b.length>=8&&d.getUint16(0,true)===3&&d.getUint32(4,true)===b.length,"Unsupported Android binary manifest");
  let pos=d.getUint16(2,true),strings=null,depth=0,nodes=[];
  requireOk(pos>=8&&pos<=b.length,"Invalid XML header");
  while(pos<b.length){
    requireOk(pos+8<=b.length,"Truncated XML chunk");
    const type=d.getUint16(pos,true),head=d.getUint16(pos+2,true),size=d.getUint32(pos+4,true);
    requireOk(head>=8&&size>=head&&pos+size<=b.length,"Invalid XML chunk");
    const c=b.subarray(pos,pos+size),v=dv(c),u16=p=>v.getUint16(p,true),u32=p=>v.getUint32(p,true);
    if(type===1){
      requireOk(strings===null&&head>=28,"Invalid string pool");
      const n=u32(8),styles=u32(12),flags=u32(16),start=u32(20),end=u32(24)||size;
      requireOk(n<=100000&&head+4*(n+styles)<=start&&start<=end&&end<=size,"Invalid string pool bounds");
      strings=[];
      for(let i=0;i<n;i++){
        let p=start+u32(head+i*4);requireOk(p<end,"Invalid string offset");
        const utf8=!!(flags&256);let len;
        if(utf8){[,p]=lengths(c,p,true,end);[len,p]=lengths(c,p,true,end);requireOk(p+len<end&&c[p+len]===0,"Invalid UTF-8 string");strings.push(decoder.decode(c.subarray(p,p+len)));}
        else{[len,p]=lengths(c,p,false,end);requireOk(p+len*2+2<=end&&u16(p+len*2)===0,"Invalid UTF-16 string");strings.push(new TextDecoder("utf-16le",{fatal:true}).decode(c.subarray(p,p+len*2)));}
      }
    } else if(type===0x102){
      requireOk(strings!==null&&head>=16&&head+20<=size,"Invalid XML element");
      const str=i=>{if(i===0xffffffff)return "";requireOk(i<strings.length,"Invalid string index");return strings[i]};
      const name=str(u32(head+4)),off=u16(head+8),step=u16(head+10),count=u16(head+12),attrs=new Map();
      requireOk(off>=20&&step>=20&&count<=4096&&head+off+step*count<=size,"Invalid XML attributes");
      for(let i=0;i<count;i++){
        const p=head+off+i*step,ns=str(u32(p)),key=str(u32(p+4)),raw=u32(p+8),kind=c[p+15],value=u32(p+16);
        requireOk(u16(p+12)===8,"Invalid typed value");
        const val=raw!==0xffffffff?str(raw):kind===3?str(value):[16,17].includes(kind)?String(value):kind===18?(value?"true":"false"):"@0x"+value.toString(16);
        attrs.set(ns+"\0"+key,val);
      }
      requireOk(depth<256&&nodes.length<100000,"Manifest too complex");nodes.push({depth:depth++,name,attrs});
    } else if(type===0x103){requireOk(depth>0,"Unbalanced manifest");depth--;}
    pos+=size;
  }
  requireOk(depth===0&&nodes.length,"Invalid XML root");
  return nodes;
}
function parseText(b){
  const s=decoder.decode(b);requireOk(!/<!\s*(?:DOCTYPE|ENTITY)/i.test(s),"DTD/entities not supported");
  if(typeof DOMParser==="undefined")throw new Error("Plain XML fixtures require a browser");
  const doc=new DOMParser().parseFromString(s,"application/xml");
  requireOk(!doc.querySelector("parsererror"),"Invalid XML");
  const nodes=[],stack=[[0,doc.documentElement]];
  while(stack.length){const [depth,e]=stack.pop();requireOk(depth<256&&nodes.length<100000,"Manifest too complex");const attrs=new Map();for(const a of e.attributes)attrs.set((a.namespaceURI||"")+"\0"+a.localName,a.value);nodes.push({depth,name:e.localName,attrs});for(let i=e.children.length-1;i>=0;i--)stack.push([depth+1,e.children[i]]);}
  return nodes;
}
export function parseManifest(input){
  const b=asBytes(input);requireOk(b.length<=MAX_MANIFEST,"Manifest too large");
  // Text fixtures may have a UTF-8 BOM or leading whitespace.
  const prefix=new TextDecoder().decode(b.subarray(0,64)).trimStart();
  const nodes=prefix.startsWith("<")?parseText(b):parseBinary(b);
  requireOk(nodes[0]?.name==="manifest"&&nodes[0].depth===0,"Missing manifest root");
  const root=nodes[0].attrs,val=(a,k)=>a.get(ANDROID+"\0"+k)??null;
  const permissions=new Set(),components=new Set(),exported=new Set();let inApp=false,targetSdk=null;
  for(const {depth,name,attrs} of nodes.slice(1)){
    const n=val(attrs,"name");
    if(depth===1)inApp=name==="application";
    if(depth===1&&name.startsWith("uses-permission")&&n)permissions.add(n);
    if(depth===1&&name==="uses-sdk")targetSdk=val(attrs,"targetSdkVersion");
    if(depth===2&&inApp&&["activity","activity-alias","service","receiver","provider"].includes(name)&&n){
      const key=name+": "+n;components.add(key);if(val(attrs,"exported")==="true")exported.add(key);
    }
  }
  return {package:root.get("\0package")??null,version:val(root,"versionName"),versionCode:val(root,"versionCode"),targetSdk,permissions:[...permissions].sort(),components:[...components].sort(),explicitlyExported:[...exported].sort()};
}
const CRC_TABLE=Uint32Array.from({length:256},(_,x)=>{for(let i=0;i<8;i++)x=x&1?0xedb88320^(x>>>1):x>>>1;return x>>>0});
function crc32(b){let c=0xffffffff;for(const x of b)c=CRC_TABLE[(c^x)&255]^(c>>>8);return (c^0xffffffff)>>>0;}
async function inflate(raw,expected){
  requireOk(typeof DecompressionStream==="function","This browser does not support raw DEFLATE");
  let stream;try{stream=new Blob([raw]).stream().pipeThrough(new DecompressionStream("deflate-raw"));}catch{throw new Error("Use a modern browser supporting deflate-raw");}
  const reader=stream.getReader(),parts=[];let total=0;
  try{while(true){const {done,value}=await reader.read();if(done)break;total+=value.byteLength;requireOk(total<=expected&&total<=MAX_MANIFEST,"Manifest decompression limit exceeded");parts.push(value);}}
  finally{await reader.cancel().catch(()=>{});reader.releaseLock();}
  requireOk(total===expected,"Manifest size mismatch");const out=new Uint8Array(total);let p=0;for(const v of parts){out.set(v,p);p+=v.length;}return out;
}
export async function extractManifest(input){
  const b=asBytes(input),d=dv(b),n=b.length;
  requireOk(n>=22&&n<=MAX_APK,"APK size invalid (max 128 MiB)");
  let e=-1;for(let p=n-22;p>=Math.max(0,n-65557);p--)if(d.getUint32(p,true)===0x06054b50&&p+22+d.getUint16(p+20,true)===n){e=p;break;}
  requireOk(e>=0,"ZIP end record not found");const u16=p=>d.getUint16(p,true),u32=p=>d.getUint32(p,true);
  requireOk(u16(e+4)===0&&u16(e+6)===0&&u16(e+8)===u16(e+10),"Multi-disk ZIP unsupported");
  const count=u16(e+10),size=u32(e+12),start=u32(e+16);requireOk(count!==65535&&start!==0xffffffff&&size!==0xffffffff&&start+size===e,"ZIP64 or invalid central directory");
  let pos=start,entry=null;
  for(let i=0;i<count;i++){
    requireOk(pos+46<=e&&u32(pos)===0x02014b50,"Invalid central directory");
    const flags=u16(pos+8),method=u16(pos+10),crc=u32(pos+16),compressed=u32(pos+20),expected=u32(pos+24),nl=u16(pos+28),xl=u16(pos+30),cl=u16(pos+32),local=u32(pos+42),end=pos+46+nl+xl+cl;
    requireOk(end<=e,"Invalid central entry length");
    const name=b.subarray(pos+46,pos+46+nl);
    if(name.length===19&&new TextDecoder().decode(name)==="AndroidManifest.xml"){
      requireOk(entry===null,"Duplicate manifest");entry={flags,method,crc,compressed,expected,local,name};
    }pos=end;
  }
  requireOk(pos===e&&entry,"Missing or malformed manifest archive");
  const {flags,method,crc,compressed,expected,local,name}=entry;
  requireOk(!(flags&1)&&[0,8].includes(method)&&expected<=MAX_MANIFEST&&compressed<=MAX_MANIFEST+65536,"Encrypted, unsupported or oversized manifest");
  requireOk(local+30<=start&&u32(local)===0x04034b50&&u16(local+6)===flags&&u16(local+8)===method,"Invalid local ZIP header");
  const nl=u16(local+26),xl=u16(local+28),dataStart=local+30+nl+xl;
  requireOk(nl===name.length&&dataStart+compressed<=start&&name.every((x,i)=>b[local+30+i]===x),"Local header mismatch");
  const raw=b.subarray(dataStart,dataStart+compressed);const out=method===0?raw.slice():await inflate(raw,expected);
  requireOk(out.length===expected&&crc32(out)===crc,"Manifest checksum mismatch");
  return out;
}
export async function analyze(file){
  requireOk(file.size<=MAX_APK,"APK exceeds 128 MiB limit");const bytes=new Uint8Array(await file.arrayBuffer());
  const data=await extractManifest(bytes),info=parseManifest(data);
  const hash=await crypto.subtle.digest("SHA-256",bytes);
  return {file:file.name,sha256:[...new Uint8Array(hash)].map(x=>x.toString(16).padStart(2,"0")).join(""),...info,signature:"not_checked_in_browser"};
}
export function compare(oldInfo,newInfo){
  const result={packageStatus:oldInfo.package&&oldInfo.package===newInfo.package?"same":"different_or_unknown"};
  for(const k of ["permissions","components","explicitlyExported"]){const a=new Set(oldInfo[k]),b=new Set(newInfo[k]);result[k]={added:[...b].filter(x=>!a.has(x)).sort(),removed:[...a].filter(x=>!b.has(x)).sort()};}
  return result;
}
