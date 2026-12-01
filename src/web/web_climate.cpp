#include "web/web_climate.h"

#include <esp_heap_caps.h>
#include <stdio.h>

#include "hardware/climate_sensor.h"
#include "services/climate_days.h"
#include "services/climate_store.h"
#include "services/climate_units.h"
#include "web/web_access.h"
#include "web/web_shell.h"
// Last on purpose: T() is a macro and ArduinoJson uses T as a template
// parameter, so lang.h has to come after anything that pulls it in.
#include "lang.h"

// Room for 144 slots of two values ("-12.34," / "100.0,"), the single
// readings of the open slot and the frame.
#define CLIMATE_JSON_RESERVE 3000
#define MS_PER_S 1000UL

// The closed ten minute slots, oldest first, null for one without a reading.
// The newest of them ended "edge" seconds ago.
static void appendSeries(String &j, const char *key, bool humidity) {
  const ClimateHistory &h = climateStoreHistory();
  j += ",\"";
  j += key;
  j += "\":[";
  for (uint16_t i = 0; i < h.count; i++) {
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
    else          snprintf(b, sizeof(b), "%.2f", climateShowTemp(t));
    j += b;
  }
  j += ']';
}

// The open slot's readings one by one as [seconds ago, humidity,
// temperature], so the curve moves every minute and not every ten.
static void appendRecent(String &j) {
  const ClimateHistory &h = climateStoreHistory();
  const uint32_t now = millis();
  char b[48];
  snprintf(b, sizeof(b), ",\"edge\":%lu,\"rr\":[",
           h.open ? (unsigned long)((now - h.open_ms) / MS_PER_S) : 0UL);
  j += b;
  float t = 0, rh = 0;
  uint32_t at = 0;
  for (uint8_t i = 0; climateHistoryRecentAt(&h, i, &t, &rh, &at); i++) {
    snprintf(b, sizeof(b), "%s[%lu,%.1f,%.2f]", i ? "," : "",
             (unsigned long)((now - at) / MS_PER_S), rh, climateShowTemp(t));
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
    // Two decimals, so the page rounds the same number the device does.
    snprintf(b, sizeof(b), "{\"t\":%.2f,\"rh\":%.2f", climateShowTemp(t), rh);
  } else {
    snprintf(b, sizeof(b), "{\"t\":null,\"rh\":null");
  }
  j += b;
  j += climateSensorPresent() ? ",\"present\":true" : ",\"present\":false";
  // Every temperature in this answer is in the unit the scale is set to.
  j += ",\"unit\":\"";
  j += climateUnit();
  j += '"';
  appendSeries(j, "rhs", true);
  appendSeries(j, "ts", false);
  appendRecent(j);
  j += '}';
  return j;
}

// One curve: its title above, the drawing filled in by the script, the
// hover readout below.
static String chartBlock(const char *title, const char *id) {
  String h = F("<div class='clch'><div class='k'>");
  h += title;
  h += F("</div><svg id='");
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
  // The time axis grows with the history in these steps, so a scale that
  // started minutes ago does not show them as a sliver at the right edge.
  h += F("const CLM=1440,CLSTEP=[60,180,360,720,1440];let clData=null;"
         "function clSpanTxt(m){return m>=60?(m/60)+' h':m+' min';}"
         "function clAgo(m){m=Math.round(m);if(m<1)return CLN;"
         "const hh=Math.floor(m/60),mm=m%60;"
         "return '-'+(hh?hh+' h ':'')+(mm?mm+' min':'');}"
         // Minutes ago per point: a closed slot at its middle, counted back
         // from the edge of the open slot, then the open slot's readings.
         "function clPts(d,k,ki){const n=d[k].length,e=d.edge/60;"
         "const p=d[k].map((v,i)=>({a:e+(n-1-i)*10+5,v:v}));"
         "d.rr.forEach(r=>p.push({a:r[0]/60,v:r[ki]}));"
         "return p.filter(q=>q.a<=CLM);}"
         "function clDraw(id,pts,unit,span,dec){"
         "const s=document.getElementById(id);if(!s)return;"
         "const W=s.clientWidth||600,H=120,L=44,R=10,TP=8,B=22;"
         "s.setAttribute('viewBox','0 0 '+W+' '+H);"
         "const n=pts.length,got=pts.filter(q=>q.v!==null).map(q=>q.v);"
         "if(!got.length){s.innerHTML='';return;}"
         "let lo=Math.min(...got),hi=Math.max(...got);"
         "if(hi-lo<span){const m=(hi+lo)/2;lo=m-span/2;hi=m+span/2;}"
         "if(unit==='%'){lo=Math.max(0,lo);hi=Math.min(100,hi);}"
         "const oldest=Math.max(...pts.map(q=>q.a));"
         "const SP=CLSTEP.find(v=>v>=oldest)||CLM;"
         "const x=a=>W-R-a*(W-L-R)/SP;"
         "const y=v=>TP+(hi-v)*(H-TP-B)/(hi-lo);"
         "let d='',dots='',pen=false;"
         "pts.forEach((q,i)=>{if(q.v===null){pen=false;return;}"
         "const lone=(i===0||pts[i-1].v===null)&&(i===n-1||pts[i+1].v===null);"
         "if(lone)dots+='<circle cx=\"'+x(q.a).toFixed(1)+'\" cy=\"'+y(q.v).toFixed(1)+'\" r=\"3\" fill=\"var(--accent)\"/>';"
         "d+=(pen?'L':'M')+x(q.a).toFixed(1)+' '+y(q.v).toFixed(1);pen=true;});"
         "const g=v=>'<line x1=\"'+L+'\" x2=\"'+(W-R)+'\" y1=\"'+y(v).toFixed(1)+'\" y2=\"'+y(v).toFixed(1)+'\" stroke=\"var(--line-soft)\"/>'"
         "+'<text x=\"'+(L-6)+'\" y=\"'+(y(v)+4).toFixed(1)+'\" text-anchor=\"end\">'+v.toFixed(dec)+'</text>';"
         "const xt=(px,t,a)=>'<text x=\"'+px+'\" y=\"'+(H-6)+'\" text-anchor=\"'+a+'\">'+t+'</text>';"
         "s.innerHTML=g(hi)+g((hi+lo)/2)+g(lo)"
         "+xt(L,'-'+clSpanTxt(SP),'start')+xt(L+(W-L-R)/2,'-'+clSpanTxt(SP/2),'middle')+xt(W-R,CLN,'end')"
         "+'<line id=\"'+id+'X\" y1=\"'+TP+'\" y2=\"'+(H-B)+'\" stroke=\"var(--ink-soft)\" visibility=\"hidden\"/>'"
         "+'<path d=\"'+d+'\" fill=\"none\" stroke=\"var(--accent)\" stroke-width=\"2\" stroke-linejoin=\"round\" stroke-linecap=\"round\"/>'+dots;"
         "s.onpointermove=e=>{const mx=e.clientX-s.getBoundingClientRect().left;"
         "let bi=0,bd=1e9;pts.forEach((q,i)=>{const dd=Math.abs(x(q.a)-mx);if(dd<bd){bd=dd;bi=i;}});"
         "const q=pts[bi],c=document.getElementById(id+'X'),tip=document.getElementById(id+'Tip');"
         "c.setAttribute('x1',x(q.a));c.setAttribute('x2',x(q.a));c.setAttribute('visibility','visible');"
         "tip.textContent=clAgo(q.a)+': '+(q.v===null?'-':q.v.toFixed(dec)+' '+unit);};"
         "s.onpointerleave=()=>{const c=document.getElementById(id+'X');"
         "if(c)c.setAttribute('visibility','hidden');"
         "document.getElementById(id+'Tip').innerHTML='&nbsp;';};}"
         "function clShow(d){clData=d;"
         "const t=document.getElementById('clT'),h=document.getElementById('clRh');"
         "if(t)t.textContent=d.t===null?'-':d.t.toFixed(1)+' '+d.unit;"
         "if(h)h.textContent=d.rh===null?'-':Math.round(d.rh)+' %';"
         "clDraw('clRhC',clPts(d,'rhs',1),'%',10,0);clDraw('clTC',clPts(d,'ts',2),d.unit,d.unit==='\\u00B0F'?3.6:2,1);}"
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

// The kept days for checking them: [day, minutes, t mean, t min, t max,
// rh mean, rh max] in 1/100 units and Celsius, day as days since 1970.
#define CLIMATE_DAYS_API_MAX   400
#define CLIMATE_DAY_JSON_BYTES 48

static void appendDay(String &j, const ClimateDayRec &r) {
  char b[CLIMATE_DAY_JSON_BYTES];
  snprintf(b, sizeof(b), "[%u,%u,%d,%d,%d,%u,%u]", (unsigned)r.day, (unsigned)r.minutes,
           r.t_mean_c, r.t_min_c, r.t_max_c, (unsigned)r.rh_mean, (unsigned)r.rh_max);
  j += b;
}

static String climateDaysJson() {
  ClimateDayRec *days = (ClimateDayRec *)heap_caps_malloc(CLIMATE_DAYS_API_MAX * sizeof(ClimateDayRec),
                                                          MALLOC_CAP_SPIRAM);
  if (!days) return F("{\"error\":\"no memory\"}");
  const uint16_t n = climateDaysRead(days, CLIMATE_DAYS_API_MAX);
  String j;
  j.reserve(n * CLIMATE_DAY_JSON_BYTES + CLIMATE_DAY_JSON_BYTES * 2);
  j += F("{\"today\":");
  ClimateDayRec today;
  if (climateDayToday(&today)) appendDay(j, today);
  else                         j += F("null");
  j += F(",\"days\":[");
  for (uint16_t i = 0; i < n; i++) {
    if (i) j += ',';
    appendDay(j, days[i]);
  }
  j += F("]}");
  heap_caps_free(days);
  return j;
}

void webClimateRoutes(WebServer &srv) {
  srv.on("/api/climate/days", HTTP_GET, [&srv]() {
    if (!webRequire(srv, GATE_OPEN, T(STR_W_NAV_STATUS))) return;
    srv.send(200, "application/json", climateDaysJson());
  });
  srv.on("/api/climate", HTTP_GET, [&srv]() {
    if (!webRequire(srv, GATE_OPEN, T(STR_W_NAV_STATUS))) return;
    srv.send(200, "application/json", climateApiJson());
  });
}
