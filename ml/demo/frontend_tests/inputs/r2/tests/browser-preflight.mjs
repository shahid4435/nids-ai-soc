import {createRequire} from 'node:module';import {existsSync} from 'node:fs';
const require=createRequire(import.meta.url);
try{const {chromium}=require('playwright');const executable=process.env.CHROMIUM_PATH||chromium.executablePath();if(!existsSync(executable)){console.log('BLOCKED: existing Chromium executable unavailable. No installation attempted.');process.exitCode=2}else{console.log('Existing Chromium candidate present; sandboxed launch still required.')}}catch{console.log('BLOCKED: existing Playwright not available. No installation attempted.');process.exitCode=2}
