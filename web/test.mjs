import test from 'node:test';
import assert from 'node:assert/strict';
import {extractManifest,parseManifest,analyze,compare} from './core.mjs';
const STORED=Uint8Array.from(Buffer.from("UEsDBBQAAAAAAHGYnV284418agEAAGoBAAATAAAAQW5kcm9pZE1hbmlmZXN0LnhtbAMACABqAQAAAQAcAMIAAAAHAAAAAAAAAAABAAA4AAAAAAAAAAAAAAALAAAAFQAAACgAAAA6AAAAZwAAAG4AAAAICG1hbmlmZXN0AAcHcGFja2FnZQAQEG9yZy5leGFtcGxlLmRlbW8ADw91c2VzLXBlcm1pc3Npb24AKipodHRwOi8vc2NoZW1hcy5hbmRyb2lkLmNvbS9hcGsvcmVzL2FuZHJvaWQABARuYW1lABkZYW5kcm9pZC5wZXJtaXNzaW9uLkNBTUVSQQACARAAOAAAAAEAAAD//////////wAAAAAUABQAAQAAAAAAAAD/////AQAAAAIAAAAIAAADAgAAAAIBEAA4AAAAAQAAAP//////////AwAAABQAFAABAAAAAAAAAAQAAAAFAAAABgAAAAgAAAMGAAAAAwEQABgAAAABAAAA//////////8DAAAAAwEQABgAAAABAAAA//////////8AAAAAUEsBAhQDFAAAAAAAcZidXbzjjXxqAQAAagEAABMAAAAAAAAAAAAAAIABAAAAAEFuZHJvaWRNYW5pZmVzdC54bWxQSwUGAAAAAAEAAQBBAAAAmwEAAAAA","base64"));
const DEFLATED=Uint8Array.from(Buffer.from("UEsDBBQAAAAIAHGYnV284418zAAAAGoBAAATAAAAQW5kcm9pZE1hbmlmZXN0LnhtbG2PzYrCMBSFT221BRd2oaAwDzAIJtvBnQwu3fgGob3Wqvmh6YDP54vN3AwRQXrCxw2HnMtJigKXBEjwgQeAHFHsfeGlKbNgPpkt0zCGKQqtTHsi3yPPnaquqiGUpe0aQXel3Y1ETdpiNvvx5DeOOt1631qD9frc924rpa/OpJUXytSdbWtRWS2Vu8qOvIwesswoTVitno9ei8T37rA/7jBKyv/GXBy/UaH5nE8SfxG8cB+F5kAa5lAufctlzJiZxFyYKeeWA7khP+z4A1BLAQIUAxQAAAAIAHGYnV284418zAAAAGoBAAATAAAAAAAAAAAAAACAAQAAAABBbmRyb2lkTWFuaWZlc3QueG1sUEsFBgAAAAABAAEAQQAAAP0AAAAAAA==","base64"));
test("binary Android manifest in stored and compressed ZIP",async()=>{
 for(const data of [STORED,DEFLATED]){
  const info=parseManifest(await extractManifest(data));
  assert.equal(info.package,"org.example.demo");assert.deepEqual(info.permissions,["android.permission.CAMERA"]);
  const file=new File([data],"example.apk");const r=await analyze(file);assert.equal(r.sha256.length,64);assert.equal(r.signature,"not_checked_in_browser");
 }
});
test("malformed archive and damaged checksum fail",async()=>{
 await assert.rejects(extractManifest(STORED.slice(0,-1)));
 const bad=STORED.slice();bad[50]^=1;await assert.rejects(extractManifest(bad));
});
test("different permissions and package",()=>{
 const a={package:"org.example.a",permissions:["a"],components:[],explicitlyExported:[]};
 const r=compare(a,{...a,package:"org.example.b",permissions:["b"]});
 assert.equal(r.packageStatus,"different_or_unknown");assert.deepEqual(r.permissions,{added:["b"],removed:["a"]});
});
