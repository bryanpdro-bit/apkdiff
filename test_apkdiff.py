import unittest, tempfile, zipfile, struct
from pathlib import Path
from apkdiff import inspect,compare,manifest
A='http://schemas.android.com/apk/res/android'
def xml(version,permission):
    return f'<manifest xmlns:android="{A}" package="org.example.demo" android:versionName="{version}"><uses-permission android:name="{permission}"/><application><service android:name=".Demo" android:exported="true"/></application></manifest>'.encode()
def binary_fixture():
    # Minimal AXML with real chunk headers and a UTF-8 string pool.
    ss=["manifest","package","org.example.demo","uses-permission",A,"name","android.permission.CAMERA"]
    strings=b""; offsets=[]
    for s in ss:
        raw=s.encode(); offsets.append(len(strings)); strings+=bytes([len(s),len(raw)])+raw+b"\0"
    pool=struct.pack("<HHIIIIII",1,28,28+4*len(ss)+len(strings),len(ss),0,256,28+4*len(ss),0)+struct.pack("<"+"I"*len(ss),*offsets)+strings
    def start(name,ns,key,val):
        return struct.pack("<HHIII",0x102,16,56,1,0xffffffff)+struct.pack("<IIHHHHHH",0xffffffff,name,20,20,1,0,0,0)+struct.pack("<IIIHBBI",ns,key,val,8,0,3,val)
    def end(name): return struct.pack("<HHIIIII",0x103,16,24,1,0xffffffff,0xffffffff,name)
    body=pool+start(0,0xffffffff,1,2)+start(3,4,5,6)+end(3)+end(0)
    return struct.pack("<HHI",3,8,8+len(body))+body
class Test(unittest.TestCase):
    def test_diff(self):
        with tempfile.TemporaryDirectory() as d:
            paths=[Path(d)/f"{i}.apk" for i in range(2)]
            for i,p in enumerate(paths):
                with zipfile.ZipFile(p,"w") as z:z.writestr("AndroidManifest.xml",xml(str(i),["android.permission.INTERNET","android.permission.CAMERA"][i]))
            a,b=[inspect(p,"nonexistent-apksigner") for p in paths]; self.assertEqual(compare(a,b)["added_permissions"],["android.permission.CAMERA"]); self.assertEqual(a["signature"]["status"],"not_checked"); self.assertEqual(len(a["sha256"]),64)
    def test_binary(self):
        data=binary_fixture(); self.assertEqual(manifest(data)["permissions"],["android.permission.CAMERA"])
    def test_truncated(self):
        with self.assertRaises(ValueError):manifest(binary_fixture()[:-1])
    def test_duplicate(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"bad.apk"
            with zipfile.ZipFile(p,"w") as z:
                z.writestr("AndroidManifest.xml",xml("1","one")); z.writestr("AndroidManifest.xml",xml("2","two"))
            with self.assertRaises(ValueError):inspect(p)
if __name__=="__main__":unittest.main()
