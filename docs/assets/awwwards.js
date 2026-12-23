/* Preloader, pointer parallax, drag sequence. Transform/opacity only. */
(function(){
"use strict";
var reduced=matchMedia("(prefers-reduced-motion: reduce)").matches;
var loader=document.querySelector(".loader"),num=document.querySelector(".loader-num");
function done(){document.body.classList.add("loaded");if(loader)loader.classList.add("done");}
if(reduced||!loader){done();}
else{var t0=performance.now();(function tick(t){var p=Math.min(1,(t-t0)/420);if(num)num.textContent=String(Math.round(p*100)).padStart(3,"0");if(p<1)requestAnimationFrame(tick);else setTimeout(done,120);})(t0);setTimeout(done,1600);}
/* hero stage parallax, lerped */
var stage=document.querySelector(".stage");
if(stage&&!reduced&&matchMedia("(pointer:fine)").matches){
 var tx=0,ty=0,x=0,y=0,raf=0;
 function loop(){x+=(tx-x)*.06;y+=(ty-y)*.06;stage.style.transform="translateY(-52%) rotate(2deg) translate("+x.toFixed(1)+"px,"+y.toFixed(1)+"px)";if(Math.abs(tx-x)>.1||Math.abs(ty-y)>.1)raf=requestAnimationFrame(loop);else raf=0;}
 addEventListener("pointermove",function(e){if(scrollY>innerHeight)return;tx=(e.clientX/innerWidth-.5)*18;ty=(e.clientY/innerHeight-.5)*14;if(!raf)raf=requestAnimationFrame(loop);},{passive:true});
}
/* drag horizontal cards */
document.querySelectorAll(".cards").forEach(function(el){
 var down=false,sx=0,sl=0;
 el.addEventListener("pointerdown",function(e){down=true;sx=e.clientX;sl=el.scrollLeft;el.setPointerCapture(e.pointerId);});
 el.addEventListener("pointermove",function(e){if(down)el.scrollLeft=sl-(e.clientX-sx);});
 ["pointerup","pointercancel"].forEach(function(ev){el.addEventListener(ev,function(){down=false;});});
});
/* reveal fallback if main runtime absent */
var io=new IntersectionObserver(function(es){es.forEach(function(e){if(e.isIntersecting){e.target.classList.add("in");io.unobserve(e.target);}});},{threshold:.12});
document.querySelectorAll(".rv").forEach(function(el){io.observe(el);});
})();
