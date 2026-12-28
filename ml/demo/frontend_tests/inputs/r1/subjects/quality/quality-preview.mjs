// Offline fixture only, no original app.js and no API calls.
const q=id=>document.getElementById(id);
const menu=q('menu-toggle'),side=q('sidebar');
function close(){side.classList.remove('open');menu.setAttribute('aria-expanded','false');}
menu.addEventListener('click',()=>{menu.setAttribute('aria-expanded',String(side.classList.toggle('open')));});
document.addEventListener('keydown',e=>{if(e.key==='Escape')close();});
for(const button of document.querySelectorAll('[data-preview-page]')){
  button.addEventListener('click',()=>{
    const page=button.dataset.previewPage;
    for(const name of ['overview','report'])q('page-'+name).hidden=name!==page;
    q('breadcrumb').textContent=page==='report'?'Reports':'Overview';
    for(const b of document.querySelectorAll('[data-preview-page]')){if(b===button)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current');}
    close();q('main').focus();
  });
}
for(const button of document.querySelectorAll('[data-preview-theme]')){
  button.addEventListener('click',()=>{
    const light=document.documentElement.dataset.theme!=='light';
    document.documentElement.dataset.theme=light?'light':'dark';
    for(const b of document.querySelectorAll('[data-preview-theme]')){b.textContent=light?'Switch to Dark theme':'Switch to Light theme';b.setAttribute('aria-pressed',String(light));}
  });
}
