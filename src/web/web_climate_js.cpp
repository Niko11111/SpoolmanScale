#include "web/web_climate_js.h"

#include <Arduino.h>
#include <pgmspace.h>

#include "web/web_access.h"
// Last on purpose: T() is a macro and ArduinoJson uses T as a template
// parameter, so lang.h has to come after anything that pulls it in.
#include "lang.h"

// The script as one literal in flash; adjacent literals are joined by the
// compiler, so the comments between them cost nothing. It runs inside an
// arrow function: the drying page has its own script with short global
// names, and nothing here may collide with them.
//
// Both charts are drawn as SVG by hand, the way the status page drew its
// curve before: a chart library would weigh more than the whole page.
// The texts come from the page as CLS (webClimateCard), so this file is the
// same in every language and can be cached for as long as the firmware stays.
static const char CLIMATE_JS[] PROGMEM =
      "(()=>{\n"
      "const $=id=>document.getElementById(id);\n"
      "const DAY_MS=86400000,MIN_MS=60000,DAYS_EVERY_MS=600000;\n"
      "const H=150,L=44,R=10,TP=18,B=22;\n"
      // The 24 hour axis grows with the history in these steps (minutes), the day
      // axis labels every n-th day so that at most five labels stand.
      "const STEPS=[60,180,360,720,1440],TICKS=[1,2,7,14,30,61,91,182,365];\n"
      "let live=null,liveAt=0,days=null,daysAt=0;\n"
      "const fmt=(s,o)=>s.replace(/\\{(\\w+)\\}/g,(m,k)=>k in o?o[k]:m);\n"
      "const fx=v=>v.toFixed(1);\n"
      "const dur=m=>{m=Math.round(m);const h=Math.floor(m/60),r=m%60;return h?h+' h'+(r?' '+r+' min':''):r+' min';};\n"
      "const span=m=>m>=60?(m/60)+' h':m+' min';\n"
      "const clock=ms=>new Date(ms).toLocaleTimeString(CLS.loc,{hour:'2-digit',minute:'2-digit'});\n"
      // A day number is the scale's local calendar day, so it is shown as UTC.
      "const dayDate=(d,o)=>new Date(d*DAY_MS).toLocaleDateString(CLS.loc,Object.assign({timeZone:'UTC'},o));\n"
      "const dShort=d=>dayDate(d,{day:'numeric',month:'short'});\n"
      "const dLong=d=>dayDate(d,{weekday:'short',day:'numeric',month:'short'});\n"
      "function frame(s){const W=s.clientWidth||600;s.setAttribute('viewBox','0 0 '+W+' '+H);return W;}\n"
      // Grid lines on round values: a step of 1, 2 or 5 times a power of ten, the
      // range widened to whole steps, humidity kept inside 0..100.
      "function nice(lo,hi,minSpan,clamp){\n"
      "  if(hi-lo<minSpan){const m=(hi+lo)/2;lo=m-minSpan/2;hi=m+minSpan/2;}\n"
      "  const raw=(hi-lo)/4,p=Math.pow(10,Math.floor(Math.log10(raw)));\n"
      "  const step=[1,2,5,10].map(k=>k*p).find(v=>v>=raw-1e-9);\n"
      "  lo=Math.floor(lo/step+1e-9)*step;hi=Math.ceil(hi/step-1e-9)*step;\n"
      "  if(clamp){lo=Math.max(0,lo);hi=Math.min(100,hi);}\n"
      "  const vals=[];for(let v=hi;v>=lo-step/2;v-=step)vals.push(v);\n"
      "  return {lo:lo,hi:hi,vals:vals};\n"
      "}\n"
      "const grid=(W,y,vals,dec)=>vals.map(v=>{const py=y(v);\n"
      "  return '<line x1=\"'+L+'\" x2=\"'+(W-R)+'\" y1=\"'+py.toFixed(1)+'\" y2=\"'+py.toFixed(1)+'\" stroke=\"var(--line-soft)\"/>'\n"
      "    +'<text x=\"'+(L-6)+'\" y=\"'+(py+4).toFixed(1)+'\" text-anchor=\"end\">'+v.toFixed(dec)+'</text>';}).join('');\n"
      "const xt=(px,t,a)=>'<text x=\"'+px.toFixed(1)+'\" y=\"'+(H-6)+'\" text-anchor=\"'+a+'\">'+t+'</text>';\n"
      "const vline=px=>'<line x1=\"'+px.toFixed(1)+'\" x2=\"'+px.toFixed(1)+'\" y1=\"'+TP+'\" y2=\"'+(H-B)+'\" stroke=\"var(--line-soft)\" stroke-dasharray=\"2 4\"/>';\n"
      "const cross=id=>'<line id=\"'+id+'X\" y1=\"'+TP+'\" y2=\"'+(H-B)+'\" stroke=\"var(--ink-soft)\" visibility=\"hidden\"/>';\n"
      "const curve=d=>'<path d=\"'+d+'\" fill=\"none\" stroke=\"var(--accent)\" stroke-width=\"2\" stroke-linejoin=\"round\" stroke-linecap=\"round\"/>';\n"
      "const dot=(px,py,r,hollow)=>'<circle cx=\"'+px.toFixed(1)+'\" cy=\"'+py.toFixed(1)+'\" r=\"'+r+'\" fill=\"'\n"
      "  +(hollow?'var(--surface)\" stroke=\"var(--accent)\" stroke-width=\"2\"':'var(--accent)\"')+'/>';\n"
      // The low and the high marked on the curve: the high above its point, the
      // low beside it, because below it runs the time axis.
      "function mark(W,px,py,label,above){\n"
      "  const right=px<W-70,tx=above?px:right?px+8:px-8,ty=above?py-8:py-6;\n"
      "  const a=above?(px>W-40?'end':px<L+36?'start':'middle'):right?'start':'end';\n"
      "  return dot(px,py,3.5,true)+'<text x=\"'+tx.toFixed(1)+'\" y=\"'+ty.toFixed(1)+'\" text-anchor=\"'+a\n"
      "    +'\" style=\"fill:var(--ink);font-weight:600;paint-order:stroke;stroke:var(--surface);stroke-width:4px\">'+label+'</text>';\n"
      "}\n"
      "function hover(s,id,xs,text){\n"
      "  s.onpointermove=e=>{const mx=e.clientX-s.getBoundingClientRect().left;let bi=0,bd=1e9;\n"
      "    xs.forEach((px,i)=>{const d=Math.abs(px-mx);if(d<bd){bd=d;bi=i;}});\n"
      "    const c=$(id+'X');c.setAttribute('x1',xs[bi]);c.setAttribute('x2',xs[bi]);c.setAttribute('visibility','visible');\n"
      "    $(id+'Tip').textContent=text(bi);};\n"
      "  s.onpointerleave=()=>{$(id+'X').setAttribute('visibility','hidden');$(id+'Tip').innerHTML='&nbsp;';};\n"
      "}\n"
      // ---- the last 24 hours ----
      // Minutes ago per point: a closed slot at its middle, counted back from the
      // edge of the open slot, then the open slot's single readings.
      "function pts24(d,k,ki){const n=d[k].length,e=d.edge/60;\n"
      "  const p=d[k].map((v,i)=>({a:e+(n-1-i)*10+5,v:v}));\n"
      "  d.rr.forEach(r=>p.push({a:r[0]/60,v:r[ki]}));\n"
      "  return p.filter(q=>q.a<=1440);}\n"
      // A slot without a reading breaks the line; a reading alone is a dot.
      "function path24(pts,x,y){let d='',dots='',pen=false;const n=pts.length;\n"
      "  pts.forEach((q,i)=>{if(q.v===null){pen=false;return;}\n"
      "    const lone=(i===0||pts[i-1].v===null)&&(i===n-1||pts[i+1].v===null);\n"
      "    if(lone)dots+=dot(x(q.a),y(q.v),3,false);\n"
      "    d+=(pen?'L':'M')+x(q.a).toFixed(1)+' '+y(q.v).toFixed(1);pen=true;});\n"
      "  return curve(d)+dots;}\n"
      // Time marks as on the scale's own screen: three parts at 3 and 6 hours,
      // four otherwise.
      "function axis24(W,SP,x){const div=(SP===180||SP===360)?3:4;\n"
      "  let s=xt(L,'-'+span(SP),'start')+xt(W-R,CLS.now,'end');\n"
      "  for(let k=1;k<div;k++){const a=SP*k/div;s+=vline(x(a))+xt(x(a),'-'+span(a),'middle');}\n"
      "  return s;}\n"
      "function draw24(id,pts,unit,minSpan,dec){\n"
      "  const s=$(id),st=$(id+'St');if(!s)return;const W=frame(s);\n"
      "  const ok=pts.filter(q=>q.v!==null);\n"
      "  if(!ok.length){s.innerHTML='';st.innerHTML='&nbsp;';s.onpointermove=s.onpointerleave=null;return;}\n"
      "  let lo=ok[0],hi=ok[0],sum=0;\n"
      "  ok.forEach(q=>{if(q.v<lo.v)lo=q;if(q.v>hi.v)hi=q;sum+=q.v;});\n"
      "  const g=nice(lo.v,hi.v,minSpan,unit==='%');\n"
      "  const SP=STEPS.find(v=>v>=Math.max(...pts.map(q=>q.a)))||1440;\n"
      "  const x=a=>W-R-a*(W-L-R)/SP,y=v=>TP+(g.hi-v)*(H-TP-B)/(g.hi-g.lo);\n"
      "  const val=v=>v.toFixed(dec)+'\\u00a0'+unit,at=a=>liveAt-a*MIN_MS;\n"
      "  const marks=hi.v>lo.v?mark(W,x(hi.a),y(hi.v),val(hi.v),true)+mark(W,x(lo.a),y(lo.v),val(lo.v),false):'';\n"
      "  s.innerHTML=grid(W,y,g.vals,dec)+axis24(W,SP,x)+cross(id)+path24(pts,x,y)+marks;\n"
      "  st.innerHTML=fmt(CLS.stats,{lo:'<b>'+val(lo.v)+'</b>',lt:clock(at(lo.a)),hi:'<b>'+val(hi.v)+'</b>',\n"
      "    ht:clock(at(hi.a)),m:'<b>'+val(sum/ok.length)+'</b>'});\n"
      "  hover(s,id,pts.map(q=>x(q.a)),i=>{const q=pts[i];\n"
      "    return (q.a<1?CLS.now:clock(at(q.a))+' (-'+dur(q.a)+')')+': '+(q.v===null?'-':val(q.v));});\n"
      "}\n"
      "function drawLive(){const d=live;\n"
      "  const t=$('clT'),h=$('clRh');\n"
      "  if(t)t.textContent=d.t===null?'-':fx(d.t)+' '+d.unit;\n"
      "  if(h)h.textContent=d.rh===null?'-':Math.round(d.rh)+' %';\n"
      "  draw24('clRhC',pts24(d,'rhs',1),'%',10,0);\n"
      "  draw24('clTC',pts24(d,'ts',2),d.unit,d.unit==='°F'?3.6:2,1);}\n"
      // ---- all kept days ----
      // [day, minutes, t mean, t low, t high, rh mean, rh high], 1/100 and Celsius.
      "function dayRec(r,f){const t=v=>f?v/100*1.8+32:v/100;\n"
      "  return {d:r[0],min:r[1],tm:t(r[2]),tl:t(r[3]),th:t(r[4]),rm:r[5]/100,rx:r[6]/100};}\n"
      "const dayName=q=>q.today?CLS.soFar:dLong(q.d);\n"
      "const RH={lo:'rm',mid:'rm',hi:'rx',minSpan:10,spanF:10,dec:0,clamp:true,\n"
      "  tip:q=>fmt(CLS.tipRh,{d:dayName(q),m:q.rm.toFixed(0),x:q.rx.toFixed(0),t:dur(q.min)})};\n"
      "const TT={lo:'tl',mid:'tm',hi:'th',minSpan:2,spanF:3.6,dec:1,clamp:false,\n"
      "  tip:q=>fmt(CLS.tipT,{d:dayName(q),m:fx(q.tm),l:fx(q.tl),h:fx(q.th),u:days.unit})};\n"
      // Runs of consecutive days: a day without a record breaks line and band.
      "function bands(stored,f,x,y){const runs=[];let band='',line='',dots='';\n"
      "  stored.forEach((q,i)=>{if(!i||q.d-stored[i-1].d>1)runs.push([]);runs[runs.length-1].push(q);});\n"
      "  const P=(q,k)=>x(q.d).toFixed(1)+' '+y(q[k]).toFixed(1);\n"
      "  runs.forEach(r=>{\n"
      "    if(r.length===1){const q=r[0],px=x(q.d).toFixed(1);\n"
      "      band+='<line x1=\"'+px+'\" x2=\"'+px+'\" y1=\"'+y(q[f.hi]).toFixed(1)+'\" y2=\"'+y(q[f.lo]).toFixed(1)\n"
      "        +'\" stroke=\"var(--accent)\" stroke-opacity=\".3\" stroke-width=\"5\" stroke-linecap=\"round\"/>';\n"
      "      dots+=dot(x(q.d),y(q[f.mid]),3,false);return;}\n"
      "    band+='<path d=\"M'+r.map(q=>P(q,f.hi)).join('L')+'L'+r.slice().reverse().map(q=>P(q,f.lo)).join('L')\n"
      "      +'Z\" fill=\"var(--accent)\" fill-opacity=\".22\"/>';\n"
      "    line+='M'+r.map(q=>P(q,f.mid)).join('L');});\n"
      "  return band+curve(line)+dots;}\n"
      // The day still running: dashed on from yesterday, a hollow point.
      "function todayMark(list,stored,f,x,y){const t=list[list.length-1];if(!t.today)return '';\n"
      "  const p=stored[stored.length-1];let s='';\n"
      "  if(p&&t.d-p.d===1)s+='<path d=\"M'+x(p.d).toFixed(1)+' '+y(p[f.mid]).toFixed(1)+'L'+x(t.d).toFixed(1)+' '\n"
      "    +y(t[f.mid]).toFixed(1)+'\" stroke=\"var(--accent)\" stroke-width=\"2\" stroke-dasharray=\"3 3\" fill=\"none\"/>';\n"
      "  return s+dot(x(t.d),y(t[f.mid]),3.5,true);}\n"
      "function axisDays(first,last,isToday,x){const n=Math.max(1,last-first),step=TICKS.find(v=>n/v<=5)||365;\n"
      "  let s='';\n"
      "  for(let d=last;d>=first;d-=step){const px=x(d);if(d!==last&&px-L<24)break;\n"
      "    s+=xt(px,d===last&&isToday?CLS.today:dShort(d),d!==last?'middle':first===last?'start':'end');}\n"
      "  return s;}\n"
      "function drawDays(id,list,f){\n"
      "  const s=$(id);if(!s)return;const W=frame(s);\n"
      "  const g=nice(Math.min(...list.map(q=>q[f.lo])),Math.max(...list.map(q=>q[f.hi])),\n"
      "    days.unit==='°F'?f.spanF:f.minSpan,f.clamp);\n"
      "  const first=list[0].d,last=list[list.length-1].d,n=Math.max(1,last-first);\n"
      "  const x=d=>L+6+(d-first)*(W-L-R-12)/n,y=v=>TP+(g.hi-v)*(H-TP-B)/(g.hi-g.lo);\n"
      "  const stored=list.filter(q=>!q.today);\n"
      "  s.innerHTML=grid(W,y,g.vals,f.dec)+axisDays(first,last,!!list[list.length-1].today,x)+cross(id)\n"
      "    +bands(stored,f,x,y)+todayMark(list,stored,f,x,y);\n"
      "  hover(s,id,list.map(q=>x(q.d)),i=>f.tip(list[i]));\n"
      "}\n"
      "function summary(stored){const wet=stored.reduce((a,q)=>q.rx>a.rx?q:a);\n"
      "  const m=(stored.reduce((a,q)=>a+q.rm,0)/stored.length).toFixed(0),d0=dShort(stored[0].d);\n"
      "  return stored.length===1?fmt(CLS.sum1,{d:d0,m:m,x:wet.rx.toFixed(0)})\n"
      "    :fmt(CLS.sum,{n:stored.length,d:d0,m:m,x:wet.rx.toFixed(0),w:dShort(wet.d)});}\n"
      "function showDays(){\n"
      "  const empty=$('clEmpty'),charts=$('clDays'),sum=$('clSum');\n"
      "  if(!days||!days.days||!empty)return;\n"
      "  const f=days.unit==='°F',stored=days.days.map(r=>dayRec(r,f)),list=stored.slice();\n"
      "  if(days.today){const t=dayRec(days.today,f);t.today=true;list.push(t);}\n"
      "  if(!stored.length){\n"
      "    charts.style.display='none';empty.style.display='block';sum.textContent='';\n"
      "    const t=list[0];\n"
      "    empty.innerHTML=(t?fmt(CLS.todayFmt,{m:t.rm.toFixed(0),x:t.rx.toFixed(0),t:fx(t.tm)+' '+days.unit})+'<br>':'')+CLS.empty;\n"
      "    return;}\n"
      "  empty.style.display='none';charts.style.display='';\n"
      "  sum.textContent=summary(stored);\n"
      "  drawDays('clDRh',list,RH);drawDays('clDT',list,TT);\n"
      "}\n"
      // Every minute while the tab is in front; the days only every ten minutes,
      // they change once a day and the running one slowly.
      "function tick(){if(document.hidden)return;\n"
      "  fetch('/api/climate',{cache:'no-store'}).then(r=>r.json()).then(d=>{live=d;liveAt=Date.now();drawLive();}).catch(()=>{});\n"
      "  if(days&&Date.now()-daysAt<DAYS_EVERY_MS)return;\n"
      "  daysAt=Date.now();\n"
      "  fetch('/api/climate/days',{cache:'no-store'}).then(r=>r.json()).then(d=>{days=d;showDays();}).catch(()=>{});}\n"
      "tick();setInterval(tick,MIN_MS);\n"
      "document.addEventListener('visibilitychange',tick);\n"
      "window.addEventListener('resize',()=>{if(live)drawLive();showDays();});\n"
      "})();\n";

void webClimateScriptRoute(WebServer &srv) {
  srv.on("/climate.js", HTTP_GET, [&srv]() {
    if (!webRequire(srv, GATE_OPEN, T(STR_W_C_CLIMATE))) return;
    // Immutable: the page links it with the firmware version in the URL.
    srv.sendHeader("Cache-Control", "public, max-age=31536000, immutable");
    srv.send_P(200, "application/javascript", CLIMATE_JS);
  });
}
