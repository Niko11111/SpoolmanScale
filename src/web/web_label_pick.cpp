#include "web/web_label_pick.h"

#include "web/web_access.h"
#include "web/web_shell.h"
#include "web/web_spool_list.h"

// Last: T() is a macro, and ArduinoJson uses T as a template parameter.
#include "lang.h"

int webLabelPickId(WebServer& srv) {
  const long id = srv.arg("spool").toInt();
  return id > 0 ? (int)id : 0;
}

LabelPickState webLabelPickAsk(WebServer& srv, int spool_id) {
  return labelPickAsk(spool_id, srv.arg("new") == "1");
}

String webLabelPickJson(LabelPickState state, int kind) {
  const char* name = state == LPK_LOADING ? "loading"
                   : state == LPK_MISSING ? "missing"
                   : state == LPK_GONE    ? "gone" : "failed";
  return String("{\"kind\":") + kind + ",\"pick\":\"" + name + "\"}";
}

void webLabelPickField(String& h) {
  h += F("<style>"
         ".lb-find{position:relative}.lb-find input{width:100%;box-sizing:border-box}"
         ".lb-hits{margin-top:6px;border:1px solid var(--line);border-radius:8px;overflow:hidden}"
         ".lb-hits[hidden]{display:none}"
         ".lb-hits button{display:block;width:100%;min-height:44px;margin:0;padding:8px 12px;"
         "border:0;border-radius:0;background:none;color:var(--ink);text-align:left;"
         "font-weight:400;overflow-wrap:anywhere}"
         ".lb-hits button+button{border-top:1px solid var(--line)}"
         ".lb-hits button:hover,.lb-hits button:focus-visible{background:var(--line)}"
         ".lb-hits b{margin-right:8px}"
         "</style><div class='field lb-find'><label for='lbq'>");
  h += T(STR_W_L_PICK);
  h += F("</label><input type='text' id='lbq' autocomplete='off' placeholder='");
  h += htmlEsc(T(STR_W_L_PICK_HINT));
  h += F("'><div class='lb-hits' id='lbh' hidden></div>"
         "<span class='msg' id='lbq-s'></span>"
         "<div class='inrow' id='lbb' style='margin-top:10px' hidden>"
         "<button type='button' class='quiet' id='lbl' data-ic='back'>");
  h += T(STR_W_L_PICK_LAST);
  h += F("</button></div></div>");
}

void webLabelPickScript(String& h) {
  h += F("<script>const PT={load:");
  h += jsStr(T(STR_W_L_PICK_LOADING));
  h += F(",list:");
  h += jsStr(T(STR_W_TAG_NOLIST));
  h += F(",none:");
  h += jsStr(T(STR_W_L_PICK_NONE));
  h += F(",missing:");
  h += jsStr(T(STR_W_L_PICK_MISSING));
  h += F(",gone:");
  h += jsStr(T(STR_W_L_PICK_GONE));
  h += F(",failed:");
  h += jsStr(T(STR_W_L_PICK_FAILED));
  h += F("};"
         // PK: the picked spool, 0 for the last one scanned. PN: the next
         // request is a new pick. PW: looks spent waiting for it.
         // PE: a failure is on screen and stays until the next typing.
         "let PK=0,PN=0,PW=0,PE=0,pkL=null,pkT=0,pkB=0;"
         "const PK_HITS=8,PK_WAITS=25,PK_AGE=30000,PK_TRIES=40;"
         // Without case and accents: "creme" finds "Crème".
         "function pkFold(s){return String(s).normalize('NFD').replace(/[\\u0300-\\u036f]/g,'').toLowerCase();}"
         "function pkSay(t,bad){const m=$('lbq-s');m.textContent=t;m.classList.toggle('bad',!!bad);}"
         // Every word has to be in the spool's text. The typed id comes first,
         // also where the list has none: it may be new, archived or not in yet.
         "function pkHits(v){const id=/^#?[1-9]\\d{0,8}$/.test(v)?+v.replace('#',''):0;"
         "const w=pkFold(v).split(/\\s+/).filter(Boolean),out=[];"
         "(pkL||[]).forEach(function(s){if(s.id!==id&&w.every(function(x){return s.f.indexOf(x)>=0;}))out.push(s);});"
         "if(id)out.unshift((pkL||[]).find(function(s){return s.id===id;})||{id:id,label:''});"
         "return out.slice(0,PK_HITS);}"
         "function pkDraw(){const v=$('lbq').value.trim(),b=$('lbh'),r=v?pkHits(v):[];b.textContent='';"
         "r.forEach(function(s){const e=document.createElement('button'),n=document.createElement('b');"
         "e.type='button';e.dataset.id=s.id;n.textContent='#'+s.id;e.appendChild(n);"
         "e.appendChild(document.createTextNode(s.label));b.appendChild(e);});b.hidden=!r.length;"
         "if(PW||PE)return;pkSay(!v?'':pkB?PT.load:!pkL?PT.list:r.length?'':PT.none,v&&!pkB&&!pkL);}"
         // 202: the scale is still fetching. An old list is fetched again, so
         // a spool added a minute ago is found without reloading the page.
         "function pkList(n){if(!n){if(pkB||(pkL&&Date.now()-pkT<PK_AGE))return;pkB=1;}"
         "fetch('/api/label/spools',{cache:'no-store'}).then(function(r){"
         "if(r.status===202&&n<PK_TRIES){setTimeout(function(){pkList(n+1);},700);return null;}"
         "if(r.status!==200)throw 0;return r.json();}).then(function(d){if(!d)return;"
         "if(!Array.isArray(d))throw 0;"
         "d.forEach(function(s){s.f=pkFold('#'+s.id+' '+s.label);});"
         "pkL=d;pkT=Date.now();pkB=0;pkDraw();}).catch(function(){pkB=0;pkDraw();});}"
         "function pkSet(id){lpClear();shown='';PE=0;PK=id;PN=id?1:0;PW=id?1:0;$('lbq').value='';pkDraw();"
         "$('lbb').hidden=!id;pkSay(id?PT.load:'');$('lpb').disabled=true;load();}"
         "function pkQ(){return PK?'&spool='+PK:'';}"
         // The state of a pick that is not ready. True when the page has
         // nothing to paint; a failure leads back to the last spool scanned.
         "function pkWait(d){if(!d.pick){if(PW){PW=0;pkSay('');}return false;}"
         "if(d.pick==='loading'&&PW++<PK_WAITS){pkSay(PT.load);$('lpb').disabled=true;"
         "clearTimeout(timer);timer=setTimeout(load,700);return true;}"
         "const t=(d.pick==='missing'?PT.missing:d.pick==='gone'?PT.gone:PT.failed).replace('%d',PK);"
         "pkSet(0);PE=1;pkSay(t,true);return true;}"
         "function pkBind(){const i=$('lbq');"
         "i.addEventListener('focus',function(){pkList(0);});"
         "i.addEventListener('input',function(){PE=0;if(!pkL)pkList(0);pkDraw();});"
         "i.addEventListener('keydown',function(e){const f=$('lbh').querySelector('button');"
         "if(e.key==='Enter'&&f){e.preventDefault();pkSet(+f.dataset.id);}"
         "else if(e.key==='Escape'){i.value='';pkDraw();}});"
         "$('lbh').addEventListener('click',function(e){const b=e.target.closest('button');"
         "if(b)pkSet(+b.dataset.id);});"
         "$('lbl').addEventListener('click',function(){pkSet(0);});}</script>");
}

void webLabelPickRoutes(WebServer& srv) {
  srv.on("/api/label/spools", HTTP_GET, [&srv]() {
    if (!webRequire(srv, GATE_CONFIG, T(STR_W_NAV_LABEL))) return;
    webSpoolListSend(srv);
  });
}
