(function(){'use strict';
var path=window.location.pathname.replace(/\/+$/,'')||'/';
if(['/','/about','/login','/register'].indexOf(path)===-1)return;
if(!window.matchMedia('(hover: hover) and (pointer: fine)').matches||window.matchMedia('(prefers-reduced-motion: reduce)').matches)return;
var ring=document.createElement('div'),glow=document.createElement('div');
ring.id='signal-cursor-ring';ring.className='signal-cursor-ring';ring.setAttribute('aria-hidden','true');
glow.id='signal-cursor-glow';glow.className='signal-cursor-glow';glow.setAttribute('aria-hidden','true');
document.body.append(glow,ring);
var tx=window.innerWidth/2,ty=window.innerHeight/2,rx=tx,ry=ty,gx=tx,gy=ty;
var isHov=false,isInput=false,isIdle=false,idleTimer=null,rafId=null;
var isScroll=false,scrollT=null,pendingTarget=null,dirtyTarget=false,magTargets=[];
function cacheMag(){
  magTargets=[];
  document.querySelectorAll('.btn-primary,.btn-ghost,.nav-cta-btn,.btn-hero,.cmd-palette-trigger').forEach(function(b){
    var r=b.getBoundingClientRect();
    magTargets.push({el:b,cx:r.left+r.width/2+window.scrollX,cy:r.top+r.height/2+window.scrollY,p:false});
  });
}
if(document.readyState==='loading'){document.addEventListener('DOMContentLoaded',cacheMag,{once:true});}
else{cacheMag();}
window.addEventListener('resize',cacheMag,{passive:true});
window.addEventListener('scroll',function(){
  isScroll=true;if(rafId){cancelAnimationFrame(rafId);rafId=null;}
  clearTimeout(scrollT);scrollT=setTimeout(function(){isScroll=false;},80);
},{passive:true});
function animLoop(){
  if(isScroll){rafId=null;return;}
  rx+=(tx-rx)*0.22;ry+=(ty-ry)*0.22;gx+=(tx-gx)*0.07;gy+=(ty-gy)*0.07;
  if(dirtyTarget&&pendingTarget){
    dirtyTarget=false;
    var h=!!pendingTarget.closest('a,button,[role="button"],input[type="submit"],input[type="button"]');
    var inp=!!pendingTarget.closest('input:not([type="submit"]):not([type="button"]),textarea,select');
    if(h!==isHov||inp!==isInput){
      isHov=h;isInput=inp;
      ring.classList.toggle('is-hovering',isHov);
      ring.classList.toggle('is-input',isInput);
      ring.style.opacity=isInput?'0.2':'1';
    }
  }
  var sc=isHov?1.4:(isInput?0.75:1.0);
  ring.style.transform='translate3d('+rx.toFixed(2)+'px,'+ry.toFixed(2)+'px,0) scale('+sc+')';
  glow.style.transform='translate3d('+gx.toFixed(2)+'px,'+gy.toFixed(2)+'px,0)';
  var px=rx+window.scrollX,py=ry+window.scrollY;
  for(var k=0;k<magTargets.length;k++){
    var it=magTargets[k],dx=px-it.cx,dy=py-it.cy,d=Math.sqrt(dx*dx+dy*dy);
    if(d<70&&d>0.1){
      var pull=(1-d/70)*6;
      it.el.style.transform='translate3d('+((dx/d)*pull).toFixed(1)+'px,'+((dy/d)*pull).toFixed(1)+'px,0)';
      it.p=true;
    }else if(it.p){
      it.el.style.transform='';it.p=false;
    }
  }
  var settled=Math.abs(tx-rx)<0.15&&Math.abs(ty-ry)<0.15&&Math.abs(tx-gx)<0.2&&Math.abs(ty-gy)<0.2;
  if(settled){
    rx=tx;ry=ty;gx=tx;gy=ty;
    ring.style.transform='translate3d('+rx.toFixed(2)+'px,'+ry.toFixed(2)+'px,0) scale('+sc+')';
    glow.style.transform='translate3d('+gx.toFixed(2)+'px,'+gy.toFixed(2)+'px,0)';
    rafId=null;return;
  }
  rafId=requestAnimationFrame(animLoop);
}
function startLoop(){if(!rafId&&!isScroll)rafId=requestAnimationFrame(animLoop);}
function resetIdle(){
  if(isIdle){isIdle=false;ring.style.opacity=isInput?'0.2':'1';glow.style.opacity='1';startLoop();}
  clearTimeout(idleTimer);
  idleTimer=setTimeout(function(){isIdle=true;ring.style.opacity=glow.style.opacity='0';},2500);
}
window.addEventListener('pointermove',function(e){
  if(isScroll||(e.clientX===tx&&e.clientY===ty))return;
  tx=e.clientX;ty=e.clientY;pendingTarget=e.target;dirtyTarget=true;
  resetIdle();startLoop();
},{passive:true});
window.addEventListener('click',function(e){
  resetIdle();
  var p=document.createElement('div');
  p.className='signal-cursor-ping';
  p.style.transform='translate3d('+e.clientX.toFixed(1)+'px,'+e.clientY.toFixed(1)+'px,0)';
  document.body.appendChild(p);
  setTimeout(function(){p.remove();},600);
},{passive:true});
resetIdle();startLoop();
})();
