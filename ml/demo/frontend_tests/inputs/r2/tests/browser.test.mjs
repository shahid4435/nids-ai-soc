import test,{before,after} from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {readFile,mkdir} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
const require=createRequire(import.meta.url);
const {chromium}=require('playwright'); // optional existing tool; never installs anything
const root=path.resolve(fileURLToPath(new URL('..',import.meta.url)));
const origin='https://peelsight-r2.invalid';
let browser,context,page,errors=[],external=[];
before(async()=>{
 browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH||undefined,headless:true,chromiumSandbox:true});
 context=await browser.newContext({viewport:{width:1440,height:900},offline:true,serviceWorkers:'block'});
 await context.route('**/*',async route=>{
  const u=new URL(route.request().url());
  if(u.origin!==origin||route.request().method()!=='GET'){external.push(u.origin);return route.abort()}
  const f=path.resolve(root,'.'+decodeURIComponent(u.pathname));
  if(!f.startsWith(root+path.sep))return route.abort();
  try{const body=await readFile(f);await route.fulfill({status:200,contentType:f.endsWith('.html')?'text/html':f.endsWith('.css')?'text/css':'text/javascript',body})}catch{await route.abort()}
 });
 page=await context.newPage();page.on('pageerror',e=>errors.push(e.message));
 await page.goto(origin+'/preview/index.html');await page.locator('#mount h3').first().waitFor();
 await mkdir(path.join(root,'screenshots'),{recursive:true});
});
after(async()=>{if(browser)await browser.close()});
async function select(component,fixture='diagnostics'){
 await page.locator('#fixture').selectOption(fixture);await page.locator('#component').selectOption(component);
 if(component==='evidence')await page.locator('[role=status]').filter({hasText:/loaded|failed|Empty|unavailable/i}).waitFor();
}
async function screenshot(name){await page.screenshot({path:path.join(root,'screenshots',name),fullPage:false})}
async function noOverflow(){return page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1)}
test('summary shows supplied measures and separate categories',async()=>{await select('summary');const t=await page.locator('#mount').innerText();for(const s of ['378','Validated alerts','Existing incidents','Experimental candidates','Network diagnostics','DNS_FAILURE'])assert(t.includes(s));assert(await noOverflow());await screenshot('01-summary-desktop-dark.png')});
test('analytics text equivalents and original nanoseconds',async()=>{await select('analytics');const t=await page.locator('#mount').innerText();assert(t.includes('1767225600000000000'));assert(t.includes('2001:db8::1'));assert(t.includes('Protocol distribution — text equivalent'));assert(await page.locator('th[scope=col]').count()>10);await screenshot('02-analytics-desktop-dark.png')});
test('empty vs unavailable visually distinct',async()=>{await select('summary','empty');const zero=await page.locator('#mount').innerText();assert.match(zero,/Packets in scope\s+0/);await select('summary','unavailable');assert.match(await page.locator('#mount').innerText(),/Packets in scope\s+Unavailable/)});
test('large fixture review_limit not rendered as zero',async()=>{await select('summary','large');const t=await page.locator('#mount').innerText();assert(t.includes('100,000'));assert(t.includes('6,400,000'));assert(t.includes('Unavailable — review limit (review_limit)'))});
test('keyboard pagination, focus and announcements',async()=>{await select('evidence');let next=page.getByRole('button',{name:'Next page'}),prev=page.getByRole('button',{name:'Previous page'});assert(await prev.isDisabled());await next.focus();assert(await next.evaluate(el=>getComputedStyle(el).outlineStyle!=='none'));await page.keyboard.press('Enter');await page.getByRole('status').filter({hasText:'loaded'}).waitFor();assert(await next.isDisabled());assert(await prev.isEnabled());assert((await page.locator('tbody').innerText()).includes('#packet=4'));assert.equal(await page.evaluate(()=>document.activeElement.getAttribute('role')),'status');await prev.focus();await page.keyboard.press('Enter');await page.getByRole('status').filter({hasText:'loaded'}).waitFor();assert((await page.locator('tbody').innerText()).includes('#packet=1'));await screenshot('03-evidence-desktop-dark.png')});
test('failure recovery and retry announces status',async()=>{await page.locator('#fail').check();await page.getByRole('status').filter({hasText:'failed'}).waitFor();assert(await page.getByRole('button',{name:'Retry page'}).isEnabled());await page.getByRole('button',{name:'Retry page'}).click();await page.getByRole('status').filter({hasText:'loaded'}).waitFor();assert(await page.getByRole('button',{name:'Retry page'}).isDisabled());await page.locator('#fail').uncheck();await page.getByRole('status').filter({hasText:'loaded'}).waitFor()});
test('switch investigation clears evidence and stale responses',async()=>{await page.locator('#fixture').selectOption('large');await page.locator('#fixture').selectOption('empty');await page.getByRole('status').filter({hasText:'Empty'}).waitFor();await new Promise(r=>setTimeout(r,200));assert.equal(await page.locator('#mount tbody').count(),0);assert(await page.getByRole('button',{name:'Next page'}).isDisabled())});
test('long evidence and mobile scroll contained',async()=>{await page.setViewportSize({width:390,height:844});await select('evidence','large');assert.equal(await page.locator('#mount tbody tr').count(),25);assert(await noOverflow());assert(await page.locator('.psr2-scroll').evaluate(x=>x.scrollWidth>=x.clientWidth));await screenshot('04-evidence-mobile-dark.png')});
test('tablet and light theme responsive analytics',async()=>{await page.setViewportSize({width:768,height:1024});await page.locator('#theme').click();await select('analytics');assert.equal(await page.locator('html').getAttribute('data-theme'),'light');assert(await noOverflow());await screenshot('05-analytics-tablet-light.png')});
test('mobile light summary layout',async()=>{await page.setViewportSize({width:390,height:844});await select('summary');assert(await noOverflow());await screenshot('06-summary-mobile-light.png')});
test('200% text size and equivalent half-width layout',async()=>{await page.setViewportSize({width:640,height:900});await page.evaluate(()=>document.documentElement.style.fontSize='28px');await select('analytics');assert(await noOverflow());assert(await page.locator('#fixture').isVisible());await screenshot('07-analytics-200-percent-text.png');await page.evaluate(()=>document.documentElement.style.removeProperty('font-size'))});
test('all diagnostic coverage states and partial zero wording',async()=>{await page.setViewportSize({width:1440,height:900});await select('diagnostic');const t=await page.locator('#mount').innerText();for(const k of ['Measured zero','Measured zero in examined subset','Empty batch','Partial coverage','Unavailable','Insufficient evidence','Inconclusive','retained DNS/ICMP integration pending'])assert(t.includes(k),k);await screenshot('08-diagnostic-light.png')});
test('untrusted text rendered literally, no event handler execution',async()=>{const result=await page.evaluate(async()=>{const {investigationSummary}=await import('/src/components.mjs');const examples=(await import('/fixtures/examples.mjs')).default;const payload='<img src=x onerror="window.__injected=1">';const root=document.querySelector('#mount');root.replaceChildren(investigationSummary(document,examples.diagnostics,{source:payload,alerts:{count:1,items:[{description:payload,ref:payload}]}}));return {literal:root.innerText.includes(payload),images:root.querySelectorAll('img').length,executed:window.__injected===1}});assert.deepEqual(result,{literal:true,images:0,executed:false})});
test('print preview CSS and real Chromium PDF render',async()=>{await select('report');await page.emulateMedia({media:'print'});assert.equal(await page.getByRole('button',{name:'Print displayed report'}).isVisible(),false);assert.equal(await page.locator('.psr2-report thead').first().evaluate(e=>getComputedStyle(e).display),'table-header-group');const b=await page.pdf({path:path.join(root,'screenshots','09-report-print-preview.pdf'),format:'A4',printBackground:false,margin:{top:'12mm',bottom:'12mm',left:'12mm',right:'12mm'}});assert(b.subarray(0,4).toString()==='%PDF');await screenshot('09-report-print-layout.png');await page.emulateMedia({media:'screen'})});
test('no external network routes or uncaught page errors',()=>{assert.deepEqual(external,[]);assert.deepEqual(errors,[])});
