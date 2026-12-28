// Additive presentation helper. Never requests API data or changes record state.
export function visibleReport(doc){
  const page=doc.getElementById('page-report');
  if(!page||page.hidden||page.closest('[hidden]'))return null;
  const report=page.querySelector('.report-reader:not([hidden])');
  return report&&!report.closest('[hidden]')?report:null;
}
export function printSession(doc){
  let saved=null;
  function begin(){
    if(saved)return true;
    const report=visibleReport(doc);if(!report)return false;
    const details=[...report.querySelectorAll('details')].filter(d=>!d.querySelector('#report-preview'));
    saved=details.map(d=>[d,d.open]);
    for(const d of details)d.open=true;
    doc.body.classList.add('quality-print-report');return true;
  }
  function end(){
    for(const [detail,wasOpen] of saved??[])detail.open=wasOpen;
    saved=null;doc.body.classList.remove('quality-print-report');
  }
  return {begin,end};
}
export function updateScrollableTables(doc){
  for(const wrap of doc.querySelectorAll('.table-wrap')){
    const overflow=wrap.clientWidth>0&&wrap.scrollWidth>wrap.clientWidth+1;
    if(overflow&&!wrap.hasAttribute('tabindex')){
      wrap.setAttribute('tabindex','0');wrap.dataset.qualityScroll='true';
    }
    if(overflow&&!wrap.hasAttribute('role')&&!wrap.hasAttribute('aria-label')&&!wrap.hasAttribute('aria-labelledby')){
      wrap.setAttribute('role','region');wrap.setAttribute('aria-label','Scrollable evidence table');wrap.dataset.qualityRegion='true';
    }
    if(!overflow&&wrap.dataset.qualityScroll==='true'){
      wrap.removeAttribute('tabindex');delete wrap.dataset.qualityScroll;
    }
    if(!overflow&&wrap.dataset.qualityRegion==='true'){
      wrap.removeAttribute('role');wrap.removeAttribute('aria-label');delete wrap.dataset.qualityRegion;
    }
  }
}
export function mountQuality(doc,win){
  const print=printSession(doc),main=doc.getElementById('main');
  const toggle=doc.getElementById('menu-toggle'),side=doc.getElementById('sidebar');
  function update(){
    updateScrollableTables(doc);
    const report=visibleReport(doc);
    if(report&&!report.querySelector('.quality-print-button')){
      const header=report.querySelector('header');if(!header)return;
      const button=doc.createElement('button');button.type='button';button.className='secondary quality-print-button';button.textContent='Print displayed investigation';
      button.addEventListener('click',()=>{if(!print.begin())return;try{win.print();}catch(error){print.end();throw error;}});
      const note=doc.createElement('p');note.className='quality-print-note';note.textContent='Printout of the displayed investigation. Not a replacement for the original saved report export.';
      header.append(note,button);
    }
  }
  const connection=doc.getElementById('connection-state');
  if(connection&&!connection.hasAttribute('role'))connection.setAttribute('role','status');
  function mobile(){return win.matchMedia('(max-width:1024px)').matches;}
  function onClick(event){
    if(event.target.closest?.('#menu-toggle')&&mobile()&&side?.classList.contains('open')){
      side.querySelector('nav button:not([disabled])')?.focus();
    }
  }
  function onKey(event){
    if(event.key==='Escape'&&mobile()&&side?.classList.contains('open')&&
       (side.contains(doc.activeElement)||doc.activeElement===toggle)){
      // Existing app.js owns closing the menu; return focus after its key handler.
      win.setTimeout(()=>toggle?.focus(),0);
    }
  }
  const observer=new win.MutationObserver(update);
  if(main)observer.observe(main,{subtree:true,childList:true,attributes:true,attributeFilter:['hidden']});
  doc.addEventListener('click',onClick);doc.addEventListener('keydown',onKey,true);
  win.addEventListener('resize',update);win.addEventListener('beforeprint',print.begin);win.addEventListener('afterprint',print.end);
  update();
  return ()=>{observer.disconnect();doc.removeEventListener('click',onClick);doc.removeEventListener('keydown',onKey,true);
    win.removeEventListener('resize',update);win.removeEventListener('beforeprint',print.begin);win.removeEventListener('afterprint',print.end);print.end();};
}
if(typeof document!=='undefined'&&typeof window!=='undefined'){
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',()=>mountQuality(document,window),{once:true});
  else mountQuality(document,window);
}
