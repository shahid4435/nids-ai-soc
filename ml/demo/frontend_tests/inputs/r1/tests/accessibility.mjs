import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
const read=p=>readFileSync(new URL(p,import.meta.url),'utf8');
const html=read('../subjects/u03/index.html'),css=read('../subjects/u03/style.css');
const mon=read('../subjects/monitoring/ml/demo/static/monitoring-ui.mjs');
const upload=read('../subjects/l06/pcap-ui.mjs'), quality=read('../subjects/quality/frontend-quality.css');
test('dashboard landmarks, skip target, dialog names and announcements present (static)',()=>{
 for(const pattern of [/href="#main"/, /id="main"/, /aria-label="Main navigation"/, /role="alert"/, /role="status"/, /<dialog id="inspector"[^>]*aria-labelledby="inspect-title"/, /<dialog id="review-confirm"[^>]*aria-labelledby="confirm-title"/]) assert.match(html,pattern);
});
test('monitoring selector named; status live region; server messages use textContent (static)',()=>{assert.match(mon,/<label for="monitoring-interface">/);assert.match(mon,/aria-live="polite"/);assert.match(mon,/get\("message"\)\.textContent/);});
test('upload valid labels for native file input and two progress bars; status is atomic (static)',()=>{for(const id of ['pcap-file','pcap-up-progress','pcap-run-progress'])assert(upload.includes('for="'+id+'"'));assert.match(upload,/aria-atomic="true"/);assert.match(upload,/q\('pcap-status'\)\.textContent/);});
test('responsive rules, wrapping, focus and print stylesheet exist (static only)',()=>{for(const marker of ['max-width:767px','focus-visible','overflow-wrap:anywhere'])assert(css.includes(marker));for(const marker of ['max-width:1024px','max-width:520px','@media print','overflow-wrap:anywhere'])assert(quality.includes(marker));});
function luminance(hex){const [r,g,b]=hex.match(/../g).map(x=>parseInt(x,16)/255).map(x=>x<=.04045?x/12.92:((x+.055)/1.055)**2.4);return .2126*r+.7152*g+.0722*b;}
function contrast(a,b){const [lo,hi]=[luminance(a),luminance(b)].sort((a,b)=>a-b);return (hi+.05)/(lo+.05);}
test('U03 text/muted vs base and surface token contrast >= 4.5:1 (computed from CSS, not full audit)',()=>{
 const themes=[css.match(/^:root\{([^}]+)/)[1],css.match(/:root\[data-theme="light"\]\{([^}]+)/)[1]];
 for(const [i,theme] of themes.entries()){const token=name=>theme.match(new RegExp('--'+name+':#([a-f0-9]{6})','i'))[1];for(const fg of ['text','muted'])for(const bg of ['bg','surface']){const ratio=contrast(token(fg),token(bg));console.log((i?'light':'dark')+' '+fg+'/'+bg+' '+ratio.toFixed(2)+':1');assert(ratio>=4.5);}}
});
