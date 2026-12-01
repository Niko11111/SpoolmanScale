#include "web/web_climate.h"

#include <esp_heap_caps.h>
#include <math.h>
#include <stdio.h>

#include "hardware/climate_sensor.h"
#include "services/climate_days.h"
#include "services/climate_store.h"
#include "services/climate_units.h"
#include "web/web_access.h"
#include "web/web_climate_js.h"
#include "web/web_shell.h"
#include "web/web_static.h"
// Last on purpose: T() is a macro and ArduinoJson uses T as a template
// parameter, so lang.h has to come after anything that pulls it in.
#include "lang.h"

// Room for 144 slots of two values ("-12.34," / "100.0,"), the single
// readings of the open slot and the frame.
#define CLIMATE_JSON_RESERVE 3000
#define MS_PER_S 1000UL
// The card's markup and the texts for its script, without the script.
#define CLIMATE_CARD_RESERVE 4200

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

// One chart: its title and a line of figures above, the drawing filled in by
// /climate.js, the hover readout below. `key` explains a day chart's marks.
static String chartBlock(const char *title, const char *id, const char *key) {
  String h = F("<div class='clch'><div class='clhd'><span class='k'>");
  h += title;
  h += F("</span><span class='clst' id='");
  h += id;
  h += F("St'>");
  if (key) {
    h += F("<i class='ln'></i>");
    h += T(STR_W_CLIMATE_KEY_MEAN);
    h += F("<i class='ar'></i>");
    h += key;
  } else {
    h += F("&nbsp;");
  }
  h += F("</span></div><svg id='");
  h += id;
  h += F("' height='150' role='img' aria-label='");
  h += title;
  h += F("'></svg><div class='cltip' id='");
  h += id;
  h += F("Tip'>&nbsp;</div></div>");
  return h;
}

// Two columns from 760 px up, the last 24 hours beside all kept days; one
// below the other on a phone.
static String cardStyle() {
  return F("<style>"
           ".clnow{display:flex;gap:40px;flex-wrap:wrap;margin:4px 0 4px}"
           ".clnow b{display:block;font-size:30px;font-weight:600;color:var(--ink);line-height:1.2}"
           ".clcols{display:grid;grid-template-columns:1fr 1fr;gap:28px}"
           "@media(max-width:760px){.clcols{grid-template-columns:1fr;gap:0}}"
           ".clcols>div{min-width:0}"
           ".clsec{font-size:13px;font-weight:600;color:var(--ink-2);border-top:1px solid var(--line-soft);"
           "padding-top:14px;margin-top:16px}"
           ".clsum{display:block;font-weight:400;color:var(--ink-soft);font-size:12.5px;margin-top:4px}"
           ".clch{margin-top:14px}"
           ".clhd{display:flex;flex-direction:column;gap:2px}"
           ".clst{font-size:12.5px;color:var(--ink-soft)}"
           ".clst b{color:var(--ink);font-weight:600}"
           ".clst i{display:inline-block;vertical-align:middle;margin:0 5px 0 10px}"
           ".clst i:first-child{margin-left:0}"
           ".clst i.ln{width:14px;height:2px;background:var(--accent)}"
           ".clst i.ar{width:12px;height:10px;background:var(--accent);opacity:.25;border-radius:2px}"
           ".clch svg{display:block;width:100%;margin-top:6px;touch-action:none}"
           ".clch text{font-size:11px;fill:var(--ink-soft)}"
           ".cltip{font-size:12.5px;color:var(--ink-soft);min-height:18px;margin-top:2px}"
           ".clempty{font-size:13px;color:var(--ink-soft);line-height:1.55;margin-top:14px;display:none}"
           "</style>");
}

// The texts /climate.js needs, in the page's language, then the script itself.
static String cardScript() {
  // Dates and clock times in the scale's language, not the browser's: the
  // words around them are the scale's too.
  String h = F("<script>const CLS={loc:\"");
  h += (g_lang == LANG_DE) ? "de" : (g_lang == LANG_FR) ? "fr" : "en";
  h += F("\",now:");
  h += jsStr(T(STR_W_CLIMATE_NOW));
  h += F(",stats:");    h += jsStr(T(STR_W_CLIMATE_STATS_FMT));
  h += F(",sum:");      h += jsStr(T(STR_W_CLIMATE_SUM_FMT));
  h += F(",sum1:");     h += jsStr(T(STR_W_CLIMATE_SUM1_FMT));
  h += F(",today:");    h += jsStr(T(STR_W_CLIMATE_TODAY));
  h += F(",soFar:");    h += jsStr(T(STR_W_CLIMATE_SO_FAR));
  h += F(",tipRh:");    h += jsStr(T(STR_W_CLIMATE_TIP_RH_FMT));
  h += F(",tipT:");     h += jsStr(T(STR_W_CLIMATE_TIP_T_FMT));
  h += F(",todayFmt:"); h += jsStr(T(STR_W_CLIMATE_TODAY_FMT));
  h += F(",empty:");    h += jsStr(T(STR_W_CLIMATE_DAYS_EMPTY));
  h += F("};</script><script src='/climate.js?v=");
  h += webStaticVersion();
  h += F("'></script>");
  return h;
}

static String nowBlock() {
  String h = F("<div class='clnow'><div><span class='k'>");
  h += T(STR_W_R_HUMIDITY);
  h += F("</span><b id='clRh'>-</b></div><div><span class='k'>");
  h += T(STR_LBL_TEMP);
  h += F("</span><b id='clT'>-</b></div></div>");
  return h;
}

String webClimateCard() {
  if (!climateSensorPresent()) return String();
  String h;
  h.reserve(CLIMATE_CARD_RESERVE);
  h += F("<div class='card wide'><h2>");
  h += T(STR_W_C_CLIMATE);
  h += F("</h2>");
  h += cardStyle();
  h += nowBlock();
  h += F("<div class='clcols'><div><div class='clsec'>");
  h += T(STR_W_CLIMATE_24H);
  h += F("</div>");
  h += chartBlock(T(STR_W_R_HUMIDITY), "clRhC", nullptr);
  h += chartBlock(T(STR_LBL_TEMP), "clTC", nullptr);
  h += F("</div><div><div class='clsec'>");
  h += T(STR_W_CLIMATE_ALL_DAYS);
  h += F("<span class='clsum' id='clSum'></span></div><div class='clempty' id='clEmpty'></div><div id='clDays'>");
  h += chartBlock(T(STR_W_R_HUMIDITY), "clDRh", T(STR_W_CLIMATE_KEY_RH));
  h += chartBlock(T(STR_LBL_TEMP), "clDT", T(STR_W_CLIMATE_KEY_T));
  h += F("</div></div></div><p class='note'>");
  h += T(STR_W_CLIMATE_NOTE);
  h += F("</p></div>");
  h += cardScript();
  return h;
}

String webClimateStatusRow() {
  if (!climateSensorPresent()) return String();
  String h = F("<div class='row'><span class='k'>");
  h += T(STR_W_C_CLIMATE);
  h += F("</span><span class='v'>");
  float t = 0, rh = 0;
  if (climateStoreSmoothed(&t, &rh)) {
    char b[48];
    snprintf(b, sizeof(b), "%d %% &middot; %.1f %s", (int)lroundf(rh), climateShowTemp(t), climateUnit());
    h += b;
  } else {
    h += '-';
  }
  // The drying page sits behind the settings switch: without it the link
  // would only lead to the page that says it is switched off.
  if (webGateOpen(GATE_CONFIG)) {
    h += F(" &nbsp;<a class='go' href='/drying'>");
    h += T(STR_W_NAV_DRYING);
    h += F(" &rsaquo;</a>");
  }
  h += F("</span></div>");
  return h;
}

// The kept days for checking them: [day, minutes, t mean, t min, t max,
// rh mean, rh max] in 1/100 units and Celsius, day as days since 1970.
#define CLIMATE_DAY_JSON_BYTES 48
// Up to 1020 days are about 45 kB of JSON: sent in pieces of this size
// rather than built as one String on the internal heap.
#define CLIMATE_DAYS_SEND_CHUNK 1024

static void appendDay(String &j, const ClimateDayRec &r) {
  char b[CLIMATE_DAY_JSON_BYTES];
  snprintf(b, sizeof(b), "[%u,%u,%d,%d,%d,%u,%u]", (unsigned)r.day, (unsigned)r.minutes,
           r.t_mean_c, r.t_min_c, r.t_max_c, (unsigned)r.rh_mean, (unsigned)r.rh_max);
  j += b;
}

// The head: the unit (the days stay in Celsius, the unit tells the page what
// to show) and today so far.
static String daysHead() {
  String j = F("{\"unit\":\"");
  j += climateUnit();
  j += F("\",\"today\":");
  ClimateDayRec today;
  if (climateDayToday(&today)) appendDay(j, today);
  else                         j += F("null");
  j += F(",\"days\":[");
  return j;
}

// A day dated today or later was stored under a clock that ran ahead; it
// stays in the flash but not on the chart.
static bool dayShown(const ClimateDayRec &r, bool have_today, uint16_t today) {
  return !have_today || r.day < today;
}

static void sendDays(WebServer &srv) {
  ClimateDayRec *days = (ClimateDayRec *)heap_caps_malloc(CLIMATE_DAYS_CAPACITY * sizeof(ClimateDayRec),
                                                          MALLOC_CAP_SPIRAM);
  if (!days) {
    srv.send(503, "application/json", F("{\"error\":\"no memory\"}"));
    return;
  }
  bool complete = false;
  const uint16_t n = climateDaysRead(days, &complete);
  if (!complete) {
    heap_caps_free(days);
    srv.send(503, "application/json", F("{\"error\":\"reading the kept days failed\"}"));
    return;
  }
  uint16_t today = 0;
  const bool have_today = climateDayIndexToday(&today);
  srv.setContentLength(CONTENT_LENGTH_UNKNOWN);
  srv.send(200, "application/json", "");
  String j = daysHead();
  j.reserve(CLIMATE_DAYS_SEND_CHUNK + CLIMATE_DAY_JSON_BYTES * 2);
  bool first = true;
  for (uint16_t i = 0; i < n; i++) {
    if (!dayShown(days[i], have_today, today)) continue;
    if (!first) j += ',';
    first = false;
    appendDay(j, days[i]);
    if (j.length() >= CLIMATE_DAYS_SEND_CHUNK) { srv.sendContent(j); j = ""; }
  }
  heap_caps_free(days);
  j += F("]}");
  srv.sendContent(j);
  srv.sendContent("");
}

void webClimateRoutes(WebServer &srv) {
  webClimateScriptRoute(srv);
  srv.on("/api/climate/days", HTTP_GET, [&srv]() {
    if (!webRequire(srv, GATE_OPEN, T(STR_W_C_CLIMATE))) return;
    sendDays(srv);
  });
  srv.on("/api/climate", HTTP_GET, [&srv]() {
    if (!webRequire(srv, GATE_OPEN, T(STR_W_C_CLIMATE))) return;
    srv.send(200, "application/json", climateApiJson());
  });
}
