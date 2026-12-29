"""APKDiff v0.1 — read-only, local APK inspection. Never installs or executes APKs."""
from __future__ import annotations
import argparse, hashlib, json, re, shutil, struct, subprocess, sys, zipfile
from pathlib import Path
import xml.etree.ElementTree as ET
MAX_MANIFEST = 4 * 1024 * 1024
MAX_APK = 2 * 1024**3
ANDROID = "http://schemas.android.com/apk/res/android"

def u16(b,p): return struct.unpack_from("<H",b,p)[0]
def u32(b,p): return struct.unpack_from("<I",b,p)[0]
def utf8len(b,p):
    x=b[p]; return ((x&127)<<8|b[p+1],p+2) if x&128 else (x,p+1)
def utf16len(b,p):
    x=u16(b,p); return ((x&32767)<<16|u16(b,p+2),p+4) if x&32768 else (x,p+2)

def binary_manifest(data):
    """Bounded subset of Android binary XML: manifest, permissions and components."""
    if len(data)<8 or u16(data,0)!=3 or u32(data,4)!=len(data):
        raise ValueError("Not a supported binary Android manifest")
    pos=u16(data,2); strings=None; nodes=[]; depth=0
    if pos<8 or pos>len(data): raise ValueError("Invalid XML header")
    while pos<len(data):
        if pos+8>len(data): raise ValueError("Truncated XML")
        typ,head,size=struct.unpack_from("<HHI",data,pos)
        if head<8 or size<head or pos+size>len(data): raise ValueError("Invalid XML chunk")
        b=data[pos:pos+size]
        if typ==1:
            if strings is not None or head<28: raise ValueError("Invalid string pool")
            n,styles,flags,start,style_start=struct.unpack_from("<IIIII",b,8)
            end=style_start or len(b)
            if n>100000 or head+4*(n+styles)>start or not start<=end<=len(b): raise ValueError("Invalid string pool")
            strings=[]
            for i in range(n):
                p=start+u32(b,head+4*i)
                if p>=end: raise ValueError("Invalid string offset")
                if flags&256:
                    _,p=utf8len(b,p); length,p=utf8len(b,p); stop=p+length
                    if stop>=end or b[stop]!=0: raise ValueError("Invalid UTF-8 string")
                    strings.append(b[p:stop].decode("utf-8","strict"))
                else:
                    length,p=utf16len(b,p); stop=p+length*2
                    if stop+2>end or b[stop:stop+2]!=b"\0\0": raise ValueError("Invalid UTF-16 string")
                    strings.append(b[p:stop].decode("utf-16-le","strict"))
        elif typ == 0x102:
            if strings is None or head<16 or head+20>size: raise ValueError("Malformed XML element")
            def s(i):
                if i==0xffffffff: return ""
                if i>=len(strings): raise ValueError("Invalid string index")
                return strings[i]
            ext=head; name=s(u32(b,ext+4))
            off,step,count=struct.unpack_from("<HHH",b,ext+8)
            if off<20 or step<20 or count>4096 or ext+off+step*count>size: raise ValueError("Invalid attributes")
            attrs={}
            for i in range(count):
                a=ext+off+i*step
                ns,key,raw=struct.unpack_from("<III",b,a)
                kind=b[a+15]; value=u32(b,a+16)
                if u16(b,a+12)!=8: raise ValueError("Invalid typed value")
                val=s(raw) if raw!=0xffffffff else s(value) if kind==3 else str(value) if kind in (16,17) else ("true" if value else "false") if kind==18 else f"@0x{value:08x}"
                attrs[(s(ns),s(key))]=val
            nodes.append((depth,name,attrs)); depth+=1
            if depth>256 or len(nodes)>100000: raise ValueError("Manifest too complex")
        elif typ==0x103:
            depth-=1
            if depth<0: raise ValueError("Unbalanced XML")
        pos+=size
    if depth or not nodes or nodes[0][:2]!=(0,"manifest"): raise ValueError("Invalid root")
    return nodes

def manifest(data):
    if len(data)>MAX_MANIFEST: raise ValueError("Manifest exceeds limit")
    if data.lstrip().startswith(b"<") or data.startswith(b"\xef\xbb\xbf"):
        # Reject entities and DTD before passing to the XML parser.
        if b"<!doctype" in data.lower() or b"<!entity" in data.lower(): raise ValueError("DTD/Entity not supported")
        root=ET.fromstring(data)
        nodes=[]
        stack=[(0,root)]
        while stack:
            depth,e=stack.pop()
            if depth>256 or len(nodes)>100000: raise ValueError("Manifest too complex")
            attrs={}
            for k,v in e.attrib.items():
                ns,key=k[1:].split("}",1) if k.startswith("{") else ("",k)
                attrs[(ns,key)]=v
            nodes.append((depth,e.tag,attrs))
            stack.extend((depth+1,c) for c in reversed(list(e)))
    else: nodes=binary_manifest(data)
    if not nodes or nodes[0][:2]!=(0,"manifest"): raise ValueError("No manifest root")
    root=nodes[0][2]
    permissions=set(); components=set(); exported=set(); target=None
    in_app=False
    for depth,name,a in nodes[1:]:
        if depth==1: in_app=name=="application"
        val=lambda k:a.get((ANDROID,k))
        if depth==1 and name.startswith("uses-permission") and val("name"): permissions.add(val("name"))
        if depth==1 and name=="uses-sdk": target=val("targetSdkVersion")
        if depth==2 and in_app and name in {"activity","activity-alias","service","receiver","provider"} and val("name"):
            c=f"{name}: {val('name')}"; components.add(c)
            if val("exported")=="true": exported.add(c)
    return dict(package=root.get(("","package")),version=root.get((ANDROID,"versionName")),
                version_code=root.get((ANDROID,"versionCode")),target_sdk=target,
                permissions=sorted(permissions),components=sorted(components),explicitly_exported=sorted(exported))

def signature(path, tool="apksigner"):
    exe=shutil.which(tool)
    if not exe: return {"status":"not_checked","cert_sha256":[]}
    try:
        p=subprocess.run([exe,"verify","--print-certs",str(path.resolve())],capture_output=True,text=True,errors="replace",timeout=120,check=False)
    except (OSError,subprocess.TimeoutExpired): return {"status":"not_checked","cert_sha256":[]}
    if p.returncode: return {"status":"verification_failed","cert_sha256":[]}
    certs=sorted(set(x.lower().replace(":","") for x in re.findall(r"Signer #\d+ certificate SHA-256 digest:\s*([a-fA-F0-9:]+)",p.stdout) if len(x.replace(":",""))==64))
    return {"status":"verified" if certs else "not_checked","cert_sha256":certs}

def inspect(path, tool="apksigner"):
    path=Path(path)
    if not path.is_file() or path.stat().st_size>MAX_APK: raise ValueError("Select an APK file up to 2 GiB")
    with path.open("rb") as f: digest=hashlib.file_digest(f,"sha256").hexdigest()
    with zipfile.ZipFile(path) as z:
        entries=[x for x in z.infolist() if x.filename=="AndroidManifest.xml"]
        if len(entries)!=1 or entries[0].file_size>MAX_MANIFEST: raise ValueError("Missing, ambiguous or oversized manifest")
        with z.open(entries[0]) as f: data=f.read(MAX_MANIFEST+1)
        info=manifest(data)
    return {"file":path.name,"sha256":digest,**info,"signature":signature(path,tool)}

def compare(a,b):
    if not a["package"] or a["package"]!=b["package"]: package_status="different_or_unknown"
    else: package_status="same"
    sa,sb=a["signature"],b["signature"]
    comparison="not_checked"
    if sa["status"]==sb["status"]=="verified":
        comparison="same_current_certificates" if sa["cert_sha256"]==sb["cert_sha256"] else "changed_review_rotation"
    out={"package_status":package_status,"certificate_comparison":comparison,"old_version":a["version"],"new_version":b["version"]}
    for k in ("permissions","components","explicitly_exported"):
        out["added_"+k]=sorted(set(b[k])-set(a[k]))
        out["removed_"+k]=sorted(set(a[k])-set(b[k]))
    return out

def gui():
    import tkinter as tk
    from tkinter import ttk,filedialog,messagebox
    import threading
    root=tk.Tk(); root.title("APKDiff · inspección local"); root.geometry("860x650")
    paths=[tk.StringVar(),tk.StringVar()]; tool=tk.StringVar(value="apksigner")
    panel=ttk.Frame(root,padding=18); panel.pack(fill="both",expand=True)
    ttk.Label(panel,text="APKDiff",font=("TkDefaultFont",24,"bold")).pack(anchor="w")
    ttk.Label(panel,text="Compara APK sin instalarlas. No es un antivirus.").pack(anchor="w",pady=(2,12))
    for i,label in enumerate(("APK anterior o de referencia","APK nueva")):
        ttk.Label(panel,text=label).pack(anchor="w"); row=ttk.Frame(panel); row.pack(fill="x",pady=4)
        ttk.Entry(row,textvariable=paths[i]).pack(side="left",fill="x",expand=True)
        ttk.Button(row,text="Elegir",command=lambda i=i:paths[i].set(filedialog.askopenfilename(filetypes=[("Android package","*.apk"),("All files","*")]))).pack(side="right")
    ttk.Label(panel,text="apksigner (opcional, Android SDK Build Tools)").pack(anchor="w")
    ttk.Entry(panel,textvariable=tool).pack(fill="x",pady=4)
    output=tk.Text(panel,wrap="word",font=("TkFixedFont",11)); output.pack(fill="both",expand=True,pady=10)
    last={}
    def finish(result,error):
        output.delete("1.0","end")
        if error: output.insert("end","No se pudo analizar: "+error); last.clear()
        else: last.update(result); output.insert("end",json.dumps(result,ensure_ascii=False,indent=2))
        run.state(["!disabled"])
    def task():
        p=[x.get() for x in paths]; t=tool.get(); run.state(["disabled"]); last.clear()
        output.delete("1.0","end"); output.insert("end","Analizando localmente…")
        def worker():
            try:
                a,b=[inspect(x,t) for x in p]; result={"comparison":compare(a,b),"old":a,"new":b}; root.after(0,finish,result,None)
            except Exception as e: root.after(0,finish,None,str(e))
        threading.Thread(target=worker,daemon=True).start()
    def export():
        if not last: messagebox.showinfo("APKDiff","Primero completa un análisis."); return
        dest=filedialog.asksaveasfilename(defaultextension=".json",filetypes=[("JSON","*.json")])
        if dest:
            try: Path(dest).write_text(json.dumps(last,ensure_ascii=False,indent=2),encoding="utf-8")
            except OSError as e: messagebox.showerror("APKDiff",str(e))
    row=ttk.Frame(panel); row.pack(fill="x")
    run=ttk.Button(row,text="Comparar",command=task); run.pack(side="left")
    ttk.Button(row,text="Exportar JSON",command=export).pack(side="right")
    root.mainloop()

def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument("apk",nargs="*"); p.add_argument("--apksigner",default="apksigner"); p.add_argument("--gui",action="store_true"); args=p.parse_args()
    if args.gui or not args.apk: gui(); return 0
    if len(args.apk)>2: p.error("Provide one or two APKs")
    try:
        data=[inspect(x,args.apksigner) for x in args.apk]
        print(json.dumps(data[0] if len(data)==1 else {"comparison":compare(*data),"old":data[0],"new":data[1]},indent=2,ensure_ascii=False))
        return 0
    except (OSError,ValueError,zipfile.BadZipFile,struct.error,UnicodeError,ET.ParseError,IndexError) as e:
        print(f"Analysis failed: {e}",file=sys.stderr); return 2
if __name__=="__main__": sys.exit(main())
