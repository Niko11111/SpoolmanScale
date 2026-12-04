// Drying reminder. A spool that has been open for too long gets an amber or
// a red marker on its drying date. This page sets how: off, thresholds per
// material (PLA and PA do not age at the same rate), or two thresholds for
// every spool - the same three modes as the scale's own screen - and whether
// the room climate counts in. With a climate sensor the live room climate
// stands above it.
#include "web/web_pages.h"

#include <Arduino.h>
#include <ArduinoJson.h>
#include <WebServer.h>
#include <lvgl.h>

#include "app/app_state.h"
#include "app/deferred_actions.h"
#include "hardware/climate_sensor.h"
#include "hardware/sd_logger.h"
#include "services/drying_climate.h"
#include "services/drying_climate_rules.h"
#include "services/drying_config.h"
#include "services/prefs_store.h"
#include "web/web_access.h"
#include "web/web_climate.h"
#include "web/web_shell.h"
// Last on purpose: T() is a macro and ArduinoJson uses T as a template
// parameter, so lang.h has to come after anything that pulls it in.
#include "lang.h"

// The climate card and the reminder's settings with the material table.
#define DRYING_PAGE_RESERVE 13000
#define DRY_MANUAL_MAX_DAYS 999
#define DRY_MULT_MIN        1.0f
#define DRY_MULT_MAX        10.0f

static const char* label() { return T(STR_W_NAV_DRYING); }

// A part of the settings card that belongs to one mode (or to every mode but
// off), shown from the start so the page is right before its script runs.
static void openSection(String &h, const char *id, bool shown) {
  h += F("<div id='");
  h += id;
  h += F("' style='margin-top:18px");
  if (!shown) h += F(";display:none");
  h += F("'>");
}

static String modeField() {
  static const int names[] = { STR_DRY_MODE_OFF, STR_DRY_MODE_MATERIAL, STR_DRY_MODE_MANUAL };
  String h = F("<div class='field'><label for='dmode'>");
  h += T(STR_W_DRY_MODE);
  h += F("</label><div class='inrow'><select id='dmode' style='flex:0 0 200px;width:200px'>");
  for (int m = 0; m < 3; m++) {
    h += F("<option value='");
    h += String(m);
    h += g_dry_mode == m ? F("' selected>") : F("'>");
    h += T(names[m]);
    h += F("</option>");
  }
  h += F("</select><span class='hint' id='dmodeHint'></span></div></div>");
  return h;
}

// One manual threshold: its colour as a dot, the number, the unit.
static void manualInput(String &h, int label_id, const char *id, int value) {
  h += F("<div class='field' style='margin-top:0'><label for='");
  h += id;
  h += F("'><span class='ddot' style='background:var(--");
  h += label_id == STR_DRY_MAN_YELLOW_LBL ? F("warn") : F("bad");
  h += F(")'></span>");
  h += T(label_id);
  h += F("</label><div class='inrow'><input type='number' min='1' max='999' id='");
  h += id;
  h += F("' value='");
  h += String(value);
  h += F("'><span class='suffix'>");
  h += T(STR_W_DRY_DAYS);
  h += F("</span></div></div>");
}

static String manualSection() {
  String h;
  openSection(h, "dsMan", g_dry_mode == DRY_MODE_MANUAL);
  h += F("<div class='inrow' style='gap:22px;align-items:flex-start'>");
  manualInput(h, STR_DRY_MAN_YELLOW_LBL, "dmy", g_dry_man_yellow);
  manualInput(h, STR_DRY_MAN_RED_LBL, "dmr", g_dry_man_red);
  h += F("</div></div>");
  return h;
}

// One row of the material table. Built from the table in drying_config
// rather than one copy per material, so a new material needs no page edit.
static void materialRow(String &h, int i) {
  const String m = DRY_MAT_NAMES[i];
  h += F("<tr><td style='color:var(--ink)'>");
  h += m;
  h += F("</td><td><input type='number' min='1' max='999' name='y_");
  h += m;
  h += F("' value='");
  h += String(g_dry_mat_yellow[i]);
  h += F("'></td><td><input type='number' min='1' max='999' name='r_");
  h += m;
  h += F("' value='");
  h += String(g_dry_mat_red[i]);
  // The switch the settings pages use, not a pair of browser radio buttons.
  h += F("'></td><td><label class='check' style='white-space:nowrap'>"
         "<span class='switch'><input type='checkbox' name='s_");
  h += m;
  h += g_dry_mat_sealed[i] ? F("' checked>") : F("'>");
  h += F("<i></i></span>");
  h += T(STR_W_DRY_SEALED);
  h += F("</label></td></tr>");
}

static void headCell(String &h, int id, bool days) {
  h += F("<th>");
  h += T(id);
  if (days) {
    h += F(" (");
    h += T(STR_W_DRY_DAYS);
    h += ')';
  }
  h += F("</th>");
}

// Sealed storage multiplies both thresholds of a material. The switch says
// how the material is stored here, not what it is.
static String materialSection() {
  String h;
  openSection(h, "dsMat", g_dry_mode == DRY_MODE_MATERIAL);
  h += F("<div class='field' style='margin-bottom:10px'><label>");
  h += T(STR_W_C_DRYING);
  h += F("</label></div><div style='overflow-x:auto'><table><thead><tr>");
  headCell(h, STR_W_DRY_MATERIAL, false);
  // The device's own column heads, which carry the unit already.
  headCell(h, STR_DRY_MAT_HDR_YELLOW, false);
  headCell(h, STR_DRY_MAT_HDR_RED, false);
  headCell(h, STR_W_DRY_STORAGE, false);
  h += F("</tr></thead><tbody>");
  for (int i = 0; i < DRY_MAT_COUNT; i++) materialRow(h, i);
  h += F("</tbody></table></div><div class='field' style='margin-top:18px'><label for='dm'>");
  h += T(STR_W_DRY_MULT);
  h += F("</label><div class='inrow'><input id='dm' type='number' min='1' max='10' step='0.1' value='");
  h += String(g_dry_mult_sealed, 1);
  h += F("'><span class='suffix'>&times;</span><span class='hint' style='flex:1'>");
  h += T(STR_W_DRY_MULT_HINT);
  h += F("</span></div></div></div>");
  return h;
}

// Count the room climate in: offered with a climate sensor, and kept on
// show while switched on, so it can be switched off after the sensor went.
// Not in the off mode: there is nothing to count it into.
static String climateSection() {
  if (!climateSensorPresent() && !g_dry_climate) return String();
  char recent[96];
  dryingClimateRecentText(recent, sizeof(recent));
  String h;
  openSection(h, "dsCl", g_dry_mode != DRY_MODE_OFF);
  h += F("<label class='check'><span class='switch'><input type='checkbox' id='dcl'");
  if (g_dry_climate) h += F(" checked");
  h += F("><i></i></span>");
  h += T(STR_DRY_CLIMATE_SWITCH);
  h += F("</label><p class='note'><b>");
  h += recent;
  h += F("</b> ");
  h += T(STR_W_DRY_CLIMATE_NOTE);
  h += F("</p></div>");
  return h;
}

static String settingsCard() {
  String h = F("<div class='card wide'><h2>");
  h += T(STR_DRYING_REMINDER_TITLE);
  h += F("</h2>");
  h += modeField();
  h += manualSection();
  h += materialSection();
  h += climateSection();
  h += F("<div class='inrow' style='margin-top:18px'><button id='dsave' data-ic='ok'>");
  h += T(STR_W_SAVE);
  h += F("</button><button class='danger' id='dreset' data-ic='back'>");
  h += T(STR_W_DEFAULTS);
  h += F("</button><span class='msg' id='dry-s'></span></div></div>");
  return h;
}

// Shows the parts of the card that belong to the chosen mode, and saves
// everything in one request. Sections a page does not carry stay out of the
// body, and the server keeps what it was not sent.
static String pageScript() {
  String h = F("<script>");
  h += webShellJsStrings();
  h += F("const M={hint:[");
  h += jsStr(T(STR_W_DRY_MODE_OFF_HINT));
  h += F(",");
  h += jsStr(T(STR_W_DRY_MODE_MAT_HINT));
  h += F(",");
  h += jsStr(T(STR_W_DRY_MODE_MAN_HINT));
  h += F("],mats:[");
  for (int i = 0; i < DRY_MAT_COUNT; i++) {
    if (i) h += F(",");
    h += jsStr(DRY_MAT_NAMES[i]);
  }
  h += F("]};"
         "function dryMode(){const m=+$('dmode').value;$('dmodeHint').textContent=M.hint[m];"
         "const show=(id,on)=>{const e=$(id);if(e)e.style.display=on?'':'none';};"
         "show('dsMan',m===2);show('dsMat',m===1);show('dsCl',m!==0);}"
         "$('dmode').addEventListener('change',dryMode);dryMode();"
         // Quoted: a material name like PLA+ is not a valid unquoted selector.
         "const q=n=>document.querySelector('[name=\"'+n+'\"]');"
         "$('dsave').addEventListener('click',()=>{"
         "const arr=M.mats.map(m=>({name:m,yellow:parseInt(q('y_'+m).value)||1,"
         "red:parseInt(q('r_'+m).value)||1,sealed:q('s_'+m).checked}));"
         "const cl=$('dcl');"
         // The one route that takes a JSON body, so it builds its own fetch
         // rather than going through post(), which sends plain text.
         "fetch('/api/drying',{method:'POST',headers:{'Content-Type':'application/json'},"
         "body:JSON.stringify({mode:+$('dmode').value,man_yellow:parseInt($('dmy').value)||1,"
         "man_red:parseInt($('dmr').value)||1,mult_sealed:parseFloat($('dm').value)||1,"
         "materials:arr,climate:cl?cl.checked:undefined})})"
         ".then(r=>r.json()).then(d=>flash('dry-s',d.ok?WS.ok:WS.err,!d.ok,4000))"
         ".catch(()=>flash('dry-s',WS.err,true,4000));});"
         "$('dreset').addEventListener('click',()=>{"
         "postFlash('/api/drying/reset','','dry-s',4000)"
         ".then(r=>{if(r.ok)setTimeout(()=>location.reload(),900);});});"
         "</script>");
  return h;
}

static String body() {
  String h;
  h.reserve(DRYING_PAGE_RESERVE);
  h += F("<style>.ddot{display:inline-block;width:8px;height:8px;border-radius:50%;"
         "margin-right:7px;vertical-align:middle}</style><div class='grid'>");
  // The live room climate first, when a sensor is fitted: it is what the
  // page is opened for most. Then the settings it bears on.
  h += webClimateCard();
  h += settingsCard();
  h += F("</div>");
  h += pageScript();
  return h;
}

// Mode, manual thresholds, the sealed multiplier and the climate switch,
// each only when the body carries it.
static void applyGeneral(JsonDocument &doc) {
  if (!doc["mult_sealed"].isNull()) {
    g_dry_mult_sealed = doc["mult_sealed"].as<float>();
    g_dry_mult_sealed = constrain(g_dry_mult_sealed, DRY_MULT_MIN, DRY_MULT_MAX);
    prefsPutFloat("dry_mult_s", g_dry_mult_sealed);
  }
  if (doc["mode"].is<int>()) {
    const int m = doc["mode"].as<int>();
    if (m >= DRY_MODE_OFF && m < DRY_MODE_COUNT) {
      g_dry_mode = (uint8_t)m;
      prefsPutUChar("dry_mode", g_dry_mode);
    }
  }
  if (doc["man_yellow"].is<int>()) {
    g_dry_man_yellow = constrain(doc["man_yellow"].as<int>(), 1, DRY_MANUAL_MAX_DAYS);
    prefsPutInt("dry_man_y", g_dry_man_yellow);
  }
  if (doc["man_red"].is<int>()) {
    g_dry_man_red = constrain(doc["man_red"].as<int>(), 1, DRY_MANUAL_MAX_DAYS);
    prefsPutInt("dry_man_r", g_dry_man_red);
  }
  if (doc["climate"].is<bool>()) dryingSetClimate(doc["climate"].as<bool>());
}

// One material's thresholds and sealed flag, each only when given.
static void applyMaterial(JsonObject obj, int i) {
  char key[16];
  if (!obj["yellow"].isNull()) {
    g_dry_mat_yellow[i] = max(1, (int)obj["yellow"]);
    snprintf(key, sizeof(key), "dry_y_%s", DRY_MAT_NAMES[i]);
    prefsPutInt(key, g_dry_mat_yellow[i]);
  }
  if (!obj["red"].isNull()) {
    g_dry_mat_red[i] = max(1, (int)obj["red"]);
    snprintf(key, sizeof(key), "dry_r_%s", DRY_MAT_NAMES[i]);
    prefsPutInt(key, g_dry_mat_red[i]);
  }
  if (obj["sealed"].is<bool>()) {
    g_dry_mat_sealed[i] = obj["sealed"].as<bool>();
    snprintf(key, sizeof(key), "dry_s_%s", DRY_MAT_NAMES[i]);
    prefsPutBool(key, g_dry_mat_sealed[i]);
  }
}

static int materialIndex(const char *name) {
  for (int i = 0; i < DRY_MAT_COUNT; i++) {
    if (strcasecmp(name, DRY_MAT_NAMES[i]) == 0) return i;
  }
  return -1;
}

static void applyMaterials(JsonArray arr) {
  for (JsonObject obj : arr) {
    const int i = materialIndex(obj["name"] | "");
    if (i >= 0) applyMaterial(obj, i);
  }
}

// The scale's drying screen, when it is the one on display, is rebuilt from
// the loop so it does not show the old mode or switch; the scale menu's drying
// row says the mode as well (web_settings_refresh_pending).
static void redrawOpenScreen() {
  if (scr_drying_reminder && !lv_obj_has_flag(scr_drying_reminder, LV_OBJ_FLAG_HIDDEN)) {
    show_drying_reminder_pending = true;
  }
  web_settings_refresh_pending = true;
}

static void routes(WebServer &srv) {
  // The climate card's data and script; open like the status page, so the
  // values can be read without the settings switch.
  webClimateRoutes(srv);

  // ── Drying Reminder: Material-Schwellwerte lesen ──────────
  srv.on("/api/drying", HTTP_GET, [&srv]() {
    if (!webRequire(srv, GATE_CONFIG, T(STR_W_NAV_DRYING))) return;
    String json = "{";
    json += "\"mode\":" + String(g_dry_mode) + ",";
    json += "\"man_yellow\":" + String(g_dry_man_yellow) + ",";
    json += "\"man_red\":" + String(g_dry_man_red) + ",";
    json += "\"mult_sealed\":" + String(g_dry_mult_sealed, 1) + ",";
    json += String("\"climate\":") + (g_dry_climate ? "true" : "false") + ",";
    json += "\"materials\":[";
    for (int i = 0; i < DRY_MAT_COUNT; i++) {
      if (i > 0) json += ",";
      json += "{\"name\":\"" + String(DRY_MAT_NAMES[i]) + "\",";
      json += "\"yellow\":" + String(g_dry_mat_yellow[i]) + ",";
      json += "\"red\":" + String(g_dry_mat_red[i]) + ",";
      json += "\"sealed\":" + String(g_dry_mat_sealed[i] ? "true" : "false") + "}";
    }
    json += "]}";
    srv.send(200, "application/json", json);
  });

  // ── Drying Reminder: Material-Schwellwerte speichern ──────
  // Body: JSON {"mode":1,"man_yellow":30,"man_red":90,"mult_sealed":3.0,"climate":true,
  //              "materials":[{"name":"PLA","yellow":180,"red":365,"sealed":false},...]}
  // Every field is optional; what is not sent stays as it was.
  srv.on("/api/drying", HTTP_POST, [&srv]() {
    if (!webRequire(srv, GATE_CONFIG, T(STR_W_NAV_DRYING))) return;
    if (!srv.hasArg("plain")) {
      srv.send(400, "application/json", "{\"error\":\"no body\"}"); return;
    }
    JsonDocument doc;
    DeserializationError err = deserializeJson(doc, srv.arg("plain"));
    if (err) {
      srv.send(400, "application/json", "{\"error\":\"json parse\"}"); return;
    }
    applyGeneral(doc);
    if (!doc["materials"].isNull()) applyMaterials(doc["materials"].as<JsonArray>());
    logSDf("Webserver: drying settings updated (mode %u)", (unsigned)g_dry_mode);
    redrawOpenScreen();
    srv.send(200, "application/json", "{\"ok\":true}");
  });
  srv.on("/api/drying/reset", HTTP_POST, [&srv]() {
    if (!webRequire(srv, GATE_CONFIG, T(STR_W_NAV_DRYING))) return;
    g_dry_mult_sealed = 2.0f;
    dryingSetClimate(false);
    g_dry_man_yellow  = 30;
    g_dry_man_red     = 90;
    prefsPutFloat("dry_mult_s", g_dry_mult_sealed);
    prefsPutInt("dry_man_y",  g_dry_man_yellow);
    prefsPutInt("dry_man_r",  g_dry_man_red);
    char key[16];
    for (int i = 0; i < DRY_MAT_COUNT; i++) {
      g_dry_mat_yellow[i] = DRY_MAT_DEF_YELLOW[i];
      g_dry_mat_red[i]    = DRY_MAT_DEF_RED[i];
      g_dry_mat_sealed[i] = false;
      snprintf(key, sizeof(key), "dry_y_%s", DRY_MAT_NAMES[i]);
      prefsPutInt(key, g_dry_mat_yellow[i]);
      snprintf(key, sizeof(key), "dry_r_%s", DRY_MAT_NAMES[i]);
      prefsPutInt(key, g_dry_mat_red[i]);
      snprintf(key, sizeof(key), "dry_s_%s", DRY_MAT_NAMES[i]);
      prefsPutBool(key, false);
    }
    logSD("Webserver: drying thresholds reset to defaults");
    redrawOpenScreen();
    srv.send(200, "application/json", "{\"ok\":true,\"reset\":true}");
  });
}

extern const WebPage PAGE_DRYING;
const WebPage PAGE_DRYING = {
  "/drying", label, GATE_CONFIG, nullptr,
  body, routes
};
