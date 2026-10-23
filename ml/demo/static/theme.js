/* Preference-only controller. Runs before CSS; never touches SOC records or APIs. */
(function () {
  'use strict';
  const key='peelsight.theme';
  const root=document.documentElement;
  const media=typeof window.matchMedia==='function'?window.matchMedia('(prefers-color-scheme: light)'):null;
  const valid=value=>value==='dark'||value==='light';
  let preference=null;
  try { const stored=window.localStorage.getItem(key); if(valid(stored))preference=stored; } catch (_) { /* Browser storage can be unavailable. */ }
  let theme='dark';
  function updateControls(){
    const next=theme==='dark'?'Light':'Dark';
    for(const button of document.querySelectorAll('[data-theme-toggle]')){
      button.setAttribute('aria-label','Switch to '+next+' theme');
      button.setAttribute('title','Switch to '+next+' theme');
      button.setAttribute('aria-pressed',String(theme==='light'));
      button.setAttribute('data-current-theme',theme);
      const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');
      svg.setAttribute('viewBox','0 0 24 24');svg.setAttribute('class','icon');svg.setAttribute('aria-hidden','true');
      const path=document.createElementNS(svg.namespaceURI,'path');
      path.setAttribute('d',theme==='dark'?'M20 14.5A8.5 8.5 0 0 1 9.5 4 8.5 8.5 0 1 0 20 14.5Z':'M12 3v2 M12 19v2 M3 12h2 M19 12h2 M5.6 5.6 7 7 M17 17l1.4 1.4 M5.6 18.4 7 17 M17 7l1.4-1.4 M16 12a4 4 0 1 1-8 0 4 4 0 0 1 8 0');
      svg.append(path);
      const label=document.createElement('span');label.textContent=theme==='dark'?'Dark':'Light';
      button.replaceChildren(svg,label);
    }
  }
  function apply(){
    theme=preference??(media?.matches?'light':'dark');
    root.dataset.theme=theme;
    const meta=document.querySelector('meta[name="theme-color"]');
    if(meta)meta.setAttribute('content',theme==='dark'?'#0b1117':'#f4f7f8');
    updateControls();
  }
  function set(value){
    if(!valid(value))throw new TypeError('Theme must be light or dark');
    preference=value;
    try{window.localStorage.setItem(key,value);}catch(_){/* Keep this session usable without storage. */}
    apply();
  }
  apply();
  if(media?.addEventListener)media.addEventListener('change',()=>{if(preference===null)apply();});
  else if(media?.addListener)media.addListener(()=>{if(preference===null)apply();});
  window.addEventListener('storage',event=>{
    if(event.key!==key&&event.key!==null)return;
    preference=valid(event.newValue)?event.newValue:null;
    apply();
  });
  document.addEventListener('click',event=>{
    if(event.target.closest('[data-theme-toggle]'))set(theme==='dark'?'light':'dark');
  });
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',updateControls,{once:true});
  else updateControls();
  window.PeelSightTheme=Object.freeze({set,get theme(){return theme;},get preference(){return preference;}});
}());
