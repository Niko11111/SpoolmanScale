// The settings page's tag write options: what the scale does on its own after
// a link (ask, write, the format), the mismatch question and the remaining
// weight rows, with its script and its two routes. The same settings as
// Spools & scale > Write tags on the device. It sat on the tag page once, but
// that page is behind the maintenance gate and these routes behind the
// settings gate, so whoever had opened only one of the two saw a card that
// could not load or no card at all. The tag page now only starts its write
// selector from the format chosen here.
#include "web/pages/page_tags_opts.h"

#include <Arduino.h>
#include <WebServer.h>

#include "app/deferred_actions.h"
#include "hardware/nfc.h"
#include "hardware/sd_logger.h"
#include "services/prefs_store.h"
#include "services/tag_write.h"
#include "services/user_options.h"
#include "web/web_access.h"
#include "web/web_shell.h"
// Last on purpose: T() is a macro, see page_tags.cpp.
#include "lang.h"

// A labelled select, opened; its options follow, selectEnd() closes it.
static void selectBegin(String& h, const char* id, int label, bool first) {
  h += first ? F("<div class='field'><label>") : F("<div class='field' style='margin-top:14px'><label>");
  h += T(label);
  h += F("</label><div class='inrow'><select id='");
  h += id;
  h += F("' style='min-width:210px'>");
}

static void selectOption(String& h, int value, const char* text, bool selected = false) {
  h += F("<option value='");
  h += String(value);
  h += selected ? F("' selected>") : F("'>");
  h += text;
  h += F("</option>");
}

void tagFormatOptions(String& h, uint8_t selected) {
  // The device's order (tag_settings_screen.cpp), FilaMan last.
  for (uint8_t f : { TAG_FMT_OPENSPOOL, TAG_FMT_TIGERTAG, TAG_FMT_ACE, TAG_FMT_FILAMAN })
    selectOption(h, f, tagFormatLabel(f), f == selected);
}

static void selectEnd(String& h) { h += F("</select></div></div>"); }

// The hint is the line the device shows under the same row.
static void switchRow(String& h, const char* id, int label, int hint) {
  h += F("<label class='check' style='margin-top:14px'><span class='switch'><input id='");
  h += id;
  h += F("' type='checkbox'><i></i></span>");
  h += T(label);
  h += F("</label><span class='hint'>");
  h += T(hint);
  h += F("</span>");
}

static void hintLine(String& h, int hint) {
  h += F("<span class='hint'>");
  h += T(hint);
  h += F("</span>");
}

void tagOptsBody(String& h) {
  // What the scale does on its own after a link. Same settings as Spools &
  // scale > Write tags on the device; the row that folds this open carries
  // the title (page_config_scale.cpp).
  // The device's order: when to write, the format, the mismatch question,
  // then the rows that keep a spool's tag up to date under their heading.
  // Captions are the device's own ids, so the two cannot drift apart again.
  selectBegin(h, "to-ask", STR_TW_ROW_AFTER_LINK, true);
  selectOption(h, TAGWRITE_OFF, T(STR_TW_MODE_OFF));
  selectOption(h, TAGWRITE_ASK, T(STR_TW_MODE_ASK));
  selectOption(h, TAGWRITE_ALWAYS, T(STR_TW_MODE_ALWAYS));
  selectEnd(h);
  selectBegin(h, "to-fmt", STR_TW_OPT_FMT, false);
  tagFormatOptions(h, g_tagwrite_fmt);
  selectEnd(h);
  switchRow(h, "to-mism", STR_TW_OPT_MISM, STR_TW_OPT_MISM_SUB);
  h += F("<h3 style='margin:22px 0 0;font-size:13px;font-weight:600;color:var(--ink-soft)'>");
  h += T(STR_TW_SECT_KEEP);
  h += F("</h3>");
  selectBegin(h, "to-ttw", STR_TTW_ROW, false);
  selectOption(h, TIGER_WEIGHT_OFF, T(STR_TW_MODE_OFF));
  selectOption(h, TIGER_WEIGHT_OWN, T(STR_TTW_OWN));
  selectOption(h, TIGER_WEIGHT_ALL, T(STR_TTW_ALL));
  selectEnd(h);
  hintLine(h, STR_W_TAGOPT_TTW);
  // Only where a PN7160 can read an OpenPrintTag at all; the script below
  // leaves the field out of a save when the switch is not on the page.
  if (nfcChip() == NFC_CHIP_PN7160)
    switchRow(h, "to-optw", STR_TW_OPT_OPTW, STR_TW_OPT_OPTW_SUB);
  // No save button: each control writes when it is changed, the way the
  // switches on the config page do. A settings card that looks saved but is
  // not is the failure this avoids.
  h += F("<div class='inrow' style='margin-top:16px'>"
         "<span class='msg' id='to-s'></span></div>"
         "<p class='note' style='margin-top:10px'>");
  h += T(STR_W_TAGOPT_NOTE);
  h += F("</p>");
}

void tagOptsScript(String& h) {
  h += F("<script>const TO={saved:");
  h += jsStr(T(STR_W_SAVED));
  h += F(",err:");  h += jsStr(T(STR_W_LOAD_FAIL));
  h += F("};"
         // All values in one line, same shape as the tag page's /api/tag/write, so the
         // route stays a handful of lines and needs no JSON parser.
         // Until the scale's options are read, a save would send the controls'
         // defaults for the settings nobody touched: no save then, the read
         // is tried again and the controls show the scale's values.
         "let toRead=false;"
         "function loadTagOpts(){fetch('/api/tagopts').then(r=>r.json()).then(d=>{toRead=true;"
         "document.getElementById('to-ask').value=String(d.ask);"
         "document.getElementById('to-mism').checked=!!d.mism;"
         "const o=document.getElementById('to-optw');if(o)o.checked=!!d.optw;"
         "document.getElementById('to-ttw').value=String(d.ttw);"
         "document.getElementById('to-fmt').value=String(d.fmt);"
         "}).catch(()=>{});}"
         "function saveTagOpts(){"
         "const s=document.getElementById('to-s');"
         "if(!toRead){s.textContent=TO.err;loadTagOpts();return;}"
         "const a=document.getElementById('to-ask').value;"
         "const m=document.getElementById('to-mism').checked?1:0;"
         "const f=document.getElementById('to-fmt').value;"
         "const o=document.getElementById('to-optw');"
         // Positional, so the fourth field is always sent: empty without the
         // OpenPrintTag switch, which leaves that setting alone.
         "const w=document.getElementById('to-ttw').value;"
         "fetch('/api/tagopts',{method:'POST',body:a+','+f+','+m+','+(o?(o.checked?1:0):'')+','+w})"
         // A refusal (400, 403) is not a save, so it goes the failure way.
         ".then(r=>{if(!r.ok)throw r;return r.json();}).then(()=>{s.textContent=TO.saved;"
         // The fold's summary says the mode (scRows(), page_config_scale.cpp).
         "if(window.scRows)scRows();"
         "setTimeout(()=>{s.textContent='';},4000);})"
         // The controls already show what was asked for, so a failed write has
         // to put them back rather than leave a switch claiming a state the
         // scale is not in. Re-reading is the shortest way to the truth.
         ".catch(()=>{s.textContent=TO.err;loadTagOpts();});}"
         "['to-ask','to-mism','to-fmt','to-optw','to-ttw'].forEach(function(id){"
         "const e=document.getElementById(id);if(e)e.addEventListener('change',saveTagOpts);});"
         "loadTagOpts();"
         "</script>");
}

// The i-th comma-separated field of a body, false when the body is shorter
// or the field is empty: a field a page does not send leaves its setting alone.
static bool field(const String& body, int i, String* out) {
  int start = 0;
  for (int k = 0; k < i; k++) {
    start = body.indexOf(',', start) + 1;
    if (start <= 0) return false;
  }
  const int end = body.indexOf(',', start);
  *out = body.substring(start, end < 0 ? body.length() : end);
  return out->length() > 0;
}

// Positional, in the order the page sends: mode, format, mismatch question,
// OpenPrintTag switch (empty without a PN7160), TigerTag mode. A page from
// before a field existed sends fewer, which leaves the rest as it is.
static void applyTagOpts(const String& body) {
  String v;
  // 0 off, 1 ask, 2 write every time.
  if (field(body, 0, &v) && v.toInt() >= TAGWRITE_OFF && v.toInt() <= TAGWRITE_ALWAYS)
    g_tagwrite_mode = (uint8_t)v.toInt();
  // Only the formats the device can write after a link. Erase answers an
  // unlink and is not offered here, and an unknown number must not reach NVS.
  const int f = field(body, 1, &v) ? v.toInt() : -1;
  if (f == TAG_FMT_ACE || f == TAG_FMT_OPENSPOOL || f == TAG_FMT_FILAMAN || f == TAG_FMT_TIGERTAG)
    g_tagwrite_fmt = (uint8_t)f;
  if (field(body, 2, &v)) {
    g_tagmismatch_ask = v.toInt() == 1;
    prefsPutBool("tagmism_ask", g_tagmismatch_ask);
  }
  if (field(body, 3, &v)) {
    g_opt_write_weight = v.toInt() == 1;
    prefsPutBool("opt_wr_weight", g_opt_write_weight);
  }
  if (field(body, 4, &v) && v.toInt() >= TIGER_WEIGHT_OFF && v.toInt() <= TIGER_WEIGHT_ALL) {
    g_tiger_write_weight = (uint8_t)v.toInt();
    prefsPutUChar("tt_wr_weight", g_tiger_write_weight);
  }
  prefsPutUChar("tagwr_mode", g_tagwrite_mode);
  prefsPutUChar("tagwrite_fmt", g_tagwrite_fmt);
}

void tagOptsRoutes(WebServer& srv) {
  // GATE_CONFIG rather than GATE_MAINT: this changes what the device does
  // later, it does not write a tag now. The gate is a property of the route,
  // not of the page it happens to sit on.
  srv.on("/api/tagopts", HTTP_GET, [&srv]() {
    if (!webRequire(srv, GATE_CONFIG, T(STR_TW_OPT_ASK))) return;
    srv.send(200, "application/json",
             String("{\"ask\":") + String((int)g_tagwrite_mode) +
             ",\"mism\":" + (g_tagmismatch_ask ? "true" : "false") +
             ",\"optw\":" + (g_opt_write_weight ? "true" : "false") +
             ",\"ttw\":" + String((int)g_tiger_write_weight) +
             ",\"fmt\":" + String((int)g_tagwrite_fmt) + "}");
  });

  srv.on("/api/tagopts", HTTP_POST, [&srv]() {
    if (!webRequire(srv, GATE_CONFIG, T(STR_TW_OPT_ASK))) return;
    if (!srv.hasArg("plain")) { srv.send(400, "application/json", "{\"error\":\"no body\"}"); return; }
    applyTagOpts(srv.arg("plain"));
    // The Write tags row of the scale menu says the mode in its subtitle.
    web_settings_refresh_pending = true;
    logSDf("Web: tag write mode=%d mismatch ask=%d OpenPrintTag weight=%d TigerTag weight=%d format=%s",
           (int)g_tagwrite_mode, (int)g_tagmismatch_ask, (int)g_opt_write_weight,
           (int)g_tiger_write_weight, tagFormatLabel(g_tagwrite_fmt));
    srv.send(200, "application/json", "{\"ok\":true}");
  });
}
