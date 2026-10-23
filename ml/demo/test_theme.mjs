import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';

const source=readFileSync(new URL('./static/theme.js',import.meta.url),'utf8');
function browser({stored=null,light=false,blocked=false,hasMedia=true}={}){
  const events={},documentEvents={},root={dataset:{}},meta={setAttribute(name,value){this[name]=value;}};
  let storage=stored,writes=0;
  const media={matches:light,addEventListener(name,fn){this.change=fn;}};
  const window={localStorage:{getItem(){if(blocked)throw Error('Unavailable');return storage;},setItem(key,value){if(blocked)throw Error('Unavailable');storage=value;writes++;}},addEventListener(name,fn){events[name]=fn;}};
  if(hasMedia)window.matchMedia=()=>media;
  const document={documentElement:root,readyState:'loading',querySelector:()=>meta,querySelectorAll:()=>[],addEventListener(name,fn){documentEvents[name]=fn;}};
  vm.runInNewContext(source,{window,document});
  return {window,root,meta,events,get writes(){return writes;},get storage(){return storage;},system(value){media.matches=value;media.change?.();}};
}

test('Dark is the fallback without a usable system preference',()=>{
  const b=browser({hasMedia:false});assert.equal(b.root.dataset.theme,'dark');assert.equal(b.writes,0);assert.equal(b.meta.content,'#0b1117');
});
test('An unselected theme follows system preference without persisting it',()=>{
  const b=browser({light:true});assert.equal(b.root.dataset.theme,'light');assert.equal(b.window.PeelSightTheme.preference,null);assert.equal(b.writes,0);b.system(false);assert.equal(b.root.dataset.theme,'dark');
});
test('A saved explicit choice wins over the system and survives reload',()=>{
  const b=browser({stored:'dark',light:true});assert.equal(b.root.dataset.theme,'dark');b.window.PeelSightTheme.set('light');assert.equal(b.storage,'light');assert.equal(b.meta.content,'#f4f7f8');const reload=browser({stored:b.storage});assert.equal(reload.root.dataset.theme,'light');
});
test('System changes cannot overwrite an explicit choice',()=>{
  const b=browser();b.window.PeelSightTheme.set('dark');b.system(true);assert.equal(b.root.dataset.theme,'dark');assert.equal(b.writes,1);
});
test('Invalid saved preferences are ignored and invalid new values rejected',()=>{
  const b=browser({stored:'invalid',light:true});assert.equal(b.root.dataset.theme,'light');assert.throws(()=>b.window.PeelSightTheme.set('sepia'),/light or dark/);assert.equal(b.writes,0);
});
test('Storage restrictions keep theme selection usable for the session',()=>{
  const b=browser({blocked:true});assert.equal(b.root.dataset.theme,'dark');assert.doesNotThrow(()=>b.window.PeelSightTheme.set('light'));assert.equal(b.root.dataset.theme,'light');b.system(false);assert.equal(b.root.dataset.theme,'light');
});
test('Other-tab preference changes apply and clearing returns to system',()=>{
  const b=browser({stored:'dark',light:true});b.events.storage({key:'unrelated',newValue:'light'});assert.equal(b.root.dataset.theme,'dark');b.events.storage({key:'peelsight.theme',newValue:'light'});assert.equal(b.root.dataset.theme,'light');b.events.storage({key:'peelsight.theme',newValue:null});assert.equal(b.window.PeelSightTheme.preference,null);b.system(false);assert.equal(b.root.dataset.theme,'dark');
});

const css=readFileSync(new URL('./static/style.css',import.meta.url),'utf8');
const blocks=[...css.matchAll(/:root(?:\[data-theme="light"\])?\{([^}]+)\}/g)];
const palettes=blocks.map(match=>Object.fromEntries([...match[1].matchAll(/--([a-z-]+):(#[0-9a-f]+);/gi)].map(m=>[m[1],m[2]])));
const luminance=hex=>{let value=hex.slice(1);if(value.length===3)value=value.split('').map(c=>c+c).join('');const c=[0,2,4].map(i=>parseInt(value.slice(i,i+2),16)/255).map(v=>v<=.04045?v/12.92:((v+.055)/1.055)**2.4);return c[0]*.2126+c[1]*.7152+c[2]*.0722;};
const ratio=(a,b)=>{const values=[luminance(a),luminance(b)].sort((a,b)=>a-b);return (values[1]+.05)/(values[0]+.05);};

test('Both themes define the same semantic tokens; components contain no fixed colors',()=>{
  assert.equal(palettes.length,2);assert.deepEqual(Object.keys(palettes[0]).sort(),Object.keys(palettes[1]).sort());const components=css.replace(/:root(?:\[data-theme="light"\])?\{[^}]+\}/g,'');assert.doesNotMatch(components,/#[0-9a-f]{3,8}\b/i);
});
for(const [index,name] of ['Dark','Light'].entries())test(name+' text, badges and control boundaries meet contrast targets',()=>{
  const colors=palettes[index];
  const checks=[['text','bg'],['text','surface'],['text','raised'],['muted','surface'],['dim','surface'],['dim','raised'],['dim','hero-start'],['accent','hero-start'],['blue','surface'],['primary-text','primary-bg'],['primary-text','primary-hover'],['accent','positive-bg'],['amber','warning-bg'],['red','negative-bg'],['blue','evidence-bg'],['muted','badge-bg'],['dim','mode-bg'],['accent','mode-active-bg'],['callout-text','callout-bg'],['error-text','error-bg'],['notice-text','notice-bg'],['disabled-text','disabled-bg'],['text','input-bg']];
  for(const [fg,bg] of checks)assert(ratio(colors[fg],colors[bg])>=4.5,`${name}: ${fg} on ${bg}: ${ratio(colors[fg],colors[bg])}`);
  for(const bg of ['surface','input-bg','secondary-bg','mode-bg'])assert(ratio(colors['control-border'],colors[bg])>=3,`${name} control border on ${bg}`);
});
