(function(){var b=document.querySelector('.toggle');if(!b)return;function cur(){return document.documentElement.getAttribute('data-theme')}
function set(t){document.documentElement.setAttribute('data-theme',t);b.setAttribute('aria-pressed',t==='dark'?'true':'false');b.setAttribute('aria-label',t==='dark'?'Switch to light theme':'Switch to dark theme')}
set(cur()||'light');b.addEventListener('click',function(){var t=cur()==='dark'?'light':'dark';set(t);try{localStorage.setItem('theme',t)}catch(e){}});
try{window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change',function(e){if(!localStorage.getItem('theme'))set(e.matches?'dark':'light')})}catch(e){}})();
