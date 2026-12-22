#include "web/web_label_print.h"

#include "ui/printer_screen.h"
#include "web/web_access.h"
#include "web/web_shell.h"

// Last: T() is a macro, and ArduinoJson uses T as a template parameter.
#include "lang.h"

void webLabelPrintPanel(String& h) {
  h += F("<style>"
         ".lb-res{display:flex;align-items:center;gap:12px;margin-top:12px;padding:12px 14px;"
         "border:1px solid var(--line);border-radius:10px}"
         ".lb-res[hidden]{display:none}"
         ".lb-res i{width:22px;height:22px;flex:none;display:grid;place-items:center;"
         "border-radius:50%;font:700 13px sans-serif;box-sizing:border-box}"
         ".lb-res.busy i{border:3px solid var(--line);border-top-color:var(--accent);"
         "animation:lbsp 1s linear infinite}@keyframes lbsp{to{transform:rotate(360deg)}}"
         ".lb-res.ok{border-color:var(--accent);background:var(--accent-dim)}"
         ".lb-res.ok i{background:var(--accent);color:var(--ground)}"
         ".lb-res.warn{border-color:var(--warn-line);background:var(--warn-bg)}"
         ".lb-res.warn i{background:var(--warn);color:var(--ground)}"
         ".lb-res.bad{border-color:var(--bad)}.lb-res.bad i{background:var(--bad);color:var(--ground)}"
         ".lb-res span{display:block;color:var(--ink-soft);font-size:12px;margin-top:2px}"
         ".lb-res span:empty{display:none}"
         "</style><div class='lb-res' id='lpr' role='status' hidden><i></i>"
         "<div><b></b><span></span></div></div>");
}

void webLabelPrintScript(String& h) {
  h += F("<script>const LT={busy:");
  h += jsStr(T(STR_W_L_PRINTING));
  h += F(",fail:");
  h += jsStr(T(STR_PRN_FAIL_TITLE));
  h += F(",quiet:");
  h += jsStr(T(STR_W_L_PRINT_QUIET));
  h += F("};"
         // LP: a print is under way. Its session takes 5 to 10 s, twice that
         // for two labels, a printer that is off up to half a minute.
         "let LP=false;const LP_WAIT_MS=90000;"
         "function lpShow(k,t,s){const e=$('lpr');e.className='lb-res '+k;e.hidden=false;"
         "e.querySelector('i').textContent=k==='ok'?'\u2713':k==='busy'?'':'!';"
         "e.querySelector('b').textContent=t;e.querySelector('span').textContent=s||'';"
         "$('llr').style.display='none';}"
         "function lpClear(){if(!LP)$('lpr').hidden=true;}"
         "function lpEnd(k,t,s){LP=false;lpShow(k,t,s);load();}"
         "function lpPoll(id,seq,end){getJson('/api/label/printed').then(function(d){"
         "if(d&&d.seq>seq&&d.id===id)lpEnd(d.tone,d.title+': #'+id,d.text);"
         "else if(Date.now()>end)lpEnd('warn','#'+id,LT.quiet);"
         "else setTimeout(function(){lpPoll(id,seq,end);},800);});}"
         "function lpStart(){if(LP||!S||!S.spool)return;const id=S.spool.id;LP=true;"
         "$('lpb').disabled=true;lpShow('busy',LT.busy.replace('%d',id));"
         "post('/api/label/print'+q()+(PK?'':'&expect='+id),'').then(function(r){"
         "if(r.json&&r.json.ok)lpPoll(id,r.json.seq,Date.now()+LP_WAIT_MS);"
         "else lpEnd('bad',LT.fail+': #'+id,r.text);});}</script>");
}

void webLabelPrintAccepted(WebServer& srv) {
  srv.send(200, "application/json",
           String("{\"ok\":true,\"seq\":") + printerLabelOutcome().seq + "}");
}

static const char* toneName(LabelPrintTone tone) {
  return tone == LPT_OK ? "ok" : tone == LPT_WARN ? "warn" : "bad";
}

void webLabelPrintRoutes(WebServer& srv) {
  srv.on("/api/label/printed", HTTP_GET, [&srv]() {
    if (!webRequire(srv, GATE_CONFIG, T(STR_W_NAV_LABEL))) return;
    const LabelPrintOutcome& o = printerLabelOutcome();
    if (!o.seq) { srv.send(200, "application/json", "{\"seq\":0}"); return; }
    String text = o.text_id < 0 ? "" : T(o.text_id);
    if (o.note[0]) { if (text.length()) text += ' '; text += o.note; }
    srv.send(200, "application/json",
             String("{\"seq\":") + o.seq + ",\"id\":" + o.spool_id +
             ",\"tone\":\"" + toneName(o.tone) + "\",\"title\":\"" + jsonEsc(T(o.title_id)) +
             "\",\"text\":\"" + jsonEsc(text.c_str()) + "\"}");
  });
}
