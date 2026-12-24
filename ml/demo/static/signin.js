'use strict';
document.getElementById('signin-form').addEventListener('submit',async event=>{
  event.preventDefault();
  const button=document.getElementById('signin-submit'),error=document.getElementById('signin-error');
  button.disabled=true;error.hidden=true;
  try{
    const response=await fetch('/api/auth/login',{method:'POST',headers:{
      'Content-Type':'application/json','X-PeelSight-Login':document.querySelector('meta[name="peelsight-login"]').content
    },body:JSON.stringify({username:document.getElementById('username').value,password:document.getElementById('password').value})});
    document.getElementById('password').value='';
    const result=await response.json();
    if(!response.ok)throw new Error(result.error??'Sign-in failed. Please try again.');
    const target=new URL(result.redirect,location.origin);
    if(target.origin!==location.origin||target.pathname!=='/')throw new Error('Invalid workspace address.');
    location.replace(target.href);
  }catch(reason){
    document.getElementById('password').value='';
    error.textContent=reason.message;error.hidden=false;document.getElementById('password').focus();
  }finally{button.disabled=false;}
});
