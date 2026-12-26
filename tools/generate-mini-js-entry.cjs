const fs=require('fs'),path=require('path');
const js=fs.readFileSync(path.join(__dirname,'mini-js-entry-probe.js'),'utf8');
const source='package com.pecker.payload;\n// Generated from tools/mini-js-entry-probe.js.\nfinal class MiniJsEntryScript {\n static final String SOURCE = '+JSON.stringify(js)+';\n}\n';
fs.writeFileSync(path.join(__dirname,'../app/src/main/java/com/pecker/payload/MiniJsEntryScript.java'),source);
