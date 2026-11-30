#include "web/web_climate.h"

#include <stdio.h>

#include "hardware/climate_sensor.h"
#include "services/climate_store.h"
#include "web/web_access.h"
#include "web/web_shell.h"
// Last on purpose: T() is a macro and ArduinoJson uses T as a template
// parameter, so lang.h has to come after anything that pulls it in.
#include "lang.h"

// Room for 145 slots of two values ("-12.34," / "100.0,") plus the frame.
#define CLIMATE_JSON_RESERVE 2400

static void appendSeries(String &j, const char *key, bool humidity) {
  const ClimateHistory &h = climateStoreHistory();
  const uint16_t n = climateHistorySize(&h);
  j += ",\"";
  j += key;
  j += "\":[";
  for (uint16_t i = 0; i < n; i++) {
    if (i) j += ',';
    float t = 0, rh = 0;
    if (!climateHistoryAt(&h, i, &t, &rh)) {
      j += "null";
      continue;
    }
    // Temperature with two decimals: a room moves by a degree or two a day,
    // and at 0.1 C the curve over that span is drawn as a staircase.
    char b[12];
    if (humidity) snprintf(b, sizeof(b), "%.1f", rh);
    else          snprintf(b, sizeof(b), "%.2f", t);
    j += b;
  }
  j += ']';
}

static String climateApiJson() {
  String j;
  j.reserve(CLIMATE_JSON_RESERVE);
  float t = 0, rh = 0;
  char b[64];
  if (climateStoreSmoothed(&t, &rh)) {
    snprintf(b, sizeof(b), "{\"t\":%.1f,\"rh\":%.1f", t, rh);
  } else {
    snprintf(b, sizeof(b), "{\"t\":null,\"rh\":null");
  }
  j += b;
  j += climateSensorPresent() ? ",\"present\":true" : ",\"present\":false";
  appendSeries(j, "rhs", true);
  appendSeries(j, "ts", false);
  j += '}';
  return j;
}

// One curve: its title above, the drawing filled in by the script, the
// hover readout below.
static String chartBlock(const char *title, const char *id) {
  String h = F("<div class='clch'><div class='k'>");
  h += title;
  h += F(", 24 h</div><svg id='");
  h += id;
  h += F("' height='120' role='img' aria-label='");
  h += title;
  h += F("'></svg><div class='cltip' id='");
  h += id;
  h += F("Tip'>&nbsp;</div></div>");
  return h;
}

static String cardStyle() {
  return F("<style>"
           ".clnow{display:flex;gap:40px;flex-wrap:wrap;margin:4px 0 8px}"
           ".clnow b{display:block;font-size:30px;font-weight:600;color:var(--ink);line-height:1.2}"
           ".clch{margin-top:16px}"
           ".clch svg{display:block;width:100%;margin-top:6px;touch-action:none}"
           ".clch text{font-size:11px;fill:var(--ink-soft)}"
           ".cltip{font-size:12.5px;color:var(--ink-soft);min-height:18px;margin-top:2px}"
           "</style>");
}

// Draws both curves from /api/climate, again every minute while the tab is
// in front. A slot without a reading breaks the line instead of bridging it.
static String cardScript() {
  String h = F("<script>");
  h += "const CLN=" + jsStr(T(STR_W_CLIMATE_NOW)) + ";";
  h += F("const CLS=144;let clData=null;"
         "function clAgo(k){const m=k*10;if(!m)return CLN;"
         "const hh=Math.floor(m/60),mm=m%60;"
         "return '-'+(hh?hh+' h ':'')+(mm?mm+' min':'');}"
         "function clDraw(id,vals,unit,span,dec){"
         "const s=document.getElementById(id);if(!s)return;"
         "const W=s.clientWidth||600,H=120,L=44,R=10,TP=8,B=22;"
         "s.setAttribute('viewBox','0 0 '+W+' '+H);"
         "const n=vals.length,got=vals.filter(v=>v!==null);"
         "if(!got.length){s.innerHTML='';return;}"
         "let lo=Math.min(...got),hi=Math.max(...got);"
         "if(hi-lo<span){const m=(hi+lo)/2;lo=m-span/2;hi=m+span/2;}"
         "const x=i=>W-R-(n-1-i)*(W-L-R)/CLS;"
         "const y=v=>TP+(hi-v)*(H-TP-B)/(hi-lo);"
         "let d='',dots='',pen=false;"
         "vals.forEach((v,i)=>{if(v===null){pen=false;return;}"
         "const lone=(i===0||vals[i-1]===null)&&(i===n-1||vals[i+1]===null);"
         "if(lone)dots+='<circle cx=\"'+x(i).toFixed(1)+'\" cy=\"'+y(v).toFixed(1)+'\" r=\"3\" fill=\"var(--accent)\"/>';"
         "d+=(pen?'L':'M')+x(i).toFixed(1)+' '+y(v).toFixed(1);pen=true;});"
         "const g=v=>'<line x1=\"'+L+'\" x2=\"'+(W-R)+'\" y1=\"'+y(v).toFixed(1)+'\" y2=\"'+y(v).toFixed(1)+'\" stroke=\"var(--line-soft)\"/>'"
         "+'<text x=\"'+(L-6)+'\" y=\"'+(y(v)+4).toFixed(1)+'\" text-anchor=\"end\">'+v.toFixed(dec)+'</text>';"
         "const xt=(px,t,a)=>'<text x=\"'+px+'\" y=\"'+(H-6)+'\" text-anchor=\"'+a+'\">'+t+'</text>';"
         "s.innerHTML=g(hi)+g((hi+lo)/2)+g(lo)"
         "+xt(L,'-24 h','start')+xt(L+(W-L-R)/2,'-12 h','middle')+xt(W-R,CLN,'end')"
         "+'<line id=\"'+id+'X\" y1=\"'+TP+'\" y2=\"'+(H-B)+'\" stroke=\"var(--ink-soft)\" visibility=\"hidden\"/>'"
         "+'<path d=\"'+d+'\" fill=\"none\" stroke=\"var(--accent)\" stroke-width=\"2\" stroke-linejoin=\"round\" stroke-linecap=\"round\"/>'+dots;"
         "s.onpointermove=e=>{const r=s.getBoundingClientRect();"
         "const k=Math.round((W-R-(e.clientX-r.left))*CLS/(W-L-R));"
         "const i=Math.min(n-1,Math.max(0,n-1-k));"
         "const c=document.getElementById(id+'X'),tip=document.getElementById(id+'Tip');"
         "c.setAttribute('x1',x(i));c.setAttribute('x2',x(i));c.setAttribute('visibility','visible');"
         "tip.textContent=clAgo(n-1-i)+': '+(vals[i]===null?'-':vals[i].toFixed(dec)+' '+unit);};"
         "s.onpointerleave=()=>{const c=document.getElementById(id+'X');"
         "if(c)c.setAttribute('visibility','hidden');"
         "document.getElementById(id+'Tip').innerHTML='&nbsp;';};}"
         "function clShow(d){clData=d;"
         "const t=document.getElementById('clT'),h=document.getElementById('clRh');"
         "if(t)t.textContent=d.t===null?'-':d.t.toFixed(1)+' \\u00B0C';"
         "if(h)h.textContent=d.rh===null?'-':Math.round(d.rh)+' %';"
         "clDraw('clRhC',d.rhs,'%',10,0);clDraw('clTC',d.ts,'\\u00B0C',2,1);}"
         "function clTick(){if(document.hidden)return;"
         "fetch('/api/climate',{cache:'no-store'}).then(r=>r.json()).then(clShow).catch(()=>{});}"
         "clTick();setInterval(clTick,60000);"
         "document.addEventListener('visibilitychange',clTick);"
         "window.addEventListener('resize',()=>{if(clData)clShow(clData);});"
         "</script>");
  return h;
}

String webClimateCard() {
  if (!climateSensorPresent()) return String();
  String h;
  h.reserve(4200);
  h += F("<div class='card wide'><h2>");
  h += T(STR_W_C_CLIMATE);
  h += F("</h2>");
  h += cardStyle();
  h += F("<div class='clnow'><div><span class='k'>");
  h += T(STR_W_R_HUMIDITY);
  h += F("</span><b id='clRh'>-</b></div><div><span class='k'>");
  h += T(STR_LBL_TEMP);
  h += F("</span><b id='clT'>-</b></div></div>");
  h += chartBlock(T(STR_W_R_HUMIDITY), "clRhC");
  h += chartBlock(T(STR_LBL_TEMP), "clTC");
  h += F("<p class='note'>");
  h += T(STR_W_CLIMATE_NOTE);
  h += F("</p></div>");
  h += cardScript();
  return h;
}

void webClimateRoutes(WebServer &srv) {
  srv.on("/api/climate", HTTP_GET, [&srv]() {
    if (!webRequire(srv, GATE_OPEN, T(STR_W_NAV_STATUS))) return;
    srv.send(200, "application/json", climateApiJson());
  });
}
