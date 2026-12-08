#include "ui/battery_popup.h"

#include <Arduino.h>
#include <cstdio>
#include <cstring>

#include "app/app_state.h"
#include "hardware/fuel_gauge.h"
#include "hardware/lvgl_mem.h"
#include "hardware/sd_logger.h"
#include "services/fuel_text.h"
#include "ui/header_battery.h"
#include "ui/theme.h"
#include "ui/ui_common.h"
#include "lang.h"

// A small box under the header battery, at the right edge, rather than one in
// the middle of the screen: it reads as belonging to the symbol that opened it.
// 260 wide holds the longest caption and value side by side in French.
#define BP_BOX_W         260
#define BP_EDGE_X          6   // from the right edge, under the battery
#define BP_TOP            30   // the header is 26 high
#define BP_PAD            14
#define BP_PCT_Y          12
#define BP_STATE_Y        46
#define BP_BAR_Y          70
#define BP_BAR_H           6
#define BP_BAR_W         (BP_BOX_W - 2 * BP_PAD)
#define BP_ROWS_Y         84
#define BP_ROW_H          28
#define BP_ROW_TEXT_DY     6   // the text under the divider line
#define BP_BOTTOM_PAD      6
#define BP_ROWS_MAX        5
// The gauge is read every 5 s; once a second is enough to follow it.
#define BP_REFRESH_MS   1000UL
#define BP_PCT_FULL      100

static lv_obj_t *s_popup = nullptr;
static lv_obj_t *s_pct = nullptr;
static lv_obj_t *s_state = nullptr;
static lv_obj_t *s_fill = nullptr;
static lv_obj_t *s_keys[BP_ROWS_MAX] = {};
static lv_obj_t *s_values[BP_ROWS_MAX] = {};
static int s_rows = 0;
static uint32_t s_last_ms = 0;
static int s_scan_count = 0;

// The lines the popup shows, in order. The time comes first and stays even
// without an estimate ("-"), so the box does not change height under the
// finger when a discharge is first measured.
static int popupLines(const FuelGaugeDetail &d, FuelLine *out) {
  int n = 0;
  fuelLineTime(d, &out[n++]);
  if (d.chip == FUEL_CHIP_BQ27Z746) {
    fuelLineTemp(d, &out[n++]);
    fuelLineCurrent(d, &out[n++]);
    fuelLineVoltage(d, &out[n++]);
    fuelLineHealth(d, &out[n++]);
  } else {
    fuelLineVoltage(d, &out[n++]);
    fuelLineRate(d, &out[n++]);
  }
  return n;
}

static void setTextIfChanged(lv_obj_t *label, const char *text) {
  if (strcmp(lv_label_get_text(label), text) != 0) lv_label_set_text(label, text);
}

static lv_obj_t *bpLabel(lv_obj_t *box, const lv_font_t *font, uint32_t col) {
  lv_obj_t *l = lv_label_create(box);
  lv_label_set_text(l, "");
  lv_obj_set_style_text_font(l, font, 0);
  lv_obj_set_style_text_color(l, lv_color_hex(col), 0);
  return l;
}

// A plain rectangle from the left margin: the bar's track and fill, and the
// line above each row.
static lv_obj_t *bpRect(lv_obj_t *box, int y, int w, int h, uint32_t col) {
  lv_obj_t *o = lv_obj_create(box);
  lv_obj_remove_style_all(o);
  lv_obj_set_pos(o, BP_PAD, y);
  lv_obj_set_size(o, w, h);
  lv_obj_set_style_bg_color(o, lv_color_hex(col), 0);
  lv_obj_set_style_bg_opa(o, LV_OPA_COVER, 0);
  lv_obj_clear_flag(o, LV_OBJ_FLAG_CLICKABLE);
  return o;
}

static void buildTop(lv_obj_t *box) {
  s_pct = bpLabel(box, UI_FONT_BIG_NUMBER, UI_COL_INK);
  lv_obj_set_pos(s_pct, BP_PAD, BP_PCT_Y);
  s_state = bpLabel(box, UI_FONT_SMALL, UI_COL_INK_SOFT);
  lv_obj_set_pos(s_state, BP_PAD, BP_STATE_Y);
  lv_obj_t *track = bpRect(box, BP_BAR_Y, BP_BAR_W, BP_BAR_H, UI_COL_DIVIDER);
  lv_obj_set_style_radius(track, UI_RADIUS_GAUGE, 0);
  s_fill = bpRect(box, BP_BAR_Y, 0, BP_BAR_H, UI_COL_GOOD);
  lv_obj_set_style_radius(s_fill, UI_RADIUS_GAUGE, 0);
}

static void buildRows(lv_obj_t *box, int rows) {
  for (int i = 0; i < rows; i++) {
    const int y = BP_ROWS_Y + i * BP_ROW_H;
    bpRect(box, y, BP_BAR_W, 1, UI_COL_DIVIDER);
    s_keys[i] = bpLabel(box, UI_FONT_SMALL, UI_COL_CAPTION);
    lv_obj_set_pos(s_keys[i], BP_PAD, y + BP_ROW_TEXT_DY);
    s_values[i] = bpLabel(box, UI_FONT_SMALL, UI_COL_INK);
    lv_obj_align(s_values[i], LV_ALIGN_TOP_RIGHT, -BP_PAD, y + BP_ROW_TEXT_DY);
  }
  s_rows = rows;
}

static void fillTop(const FuelGaugeDetail &d) {
  int pct = d.percent;
  if (pct < 0) pct = 0;
  if (pct > BP_PCT_FULL) pct = BP_PCT_FULL;
  const bool plugged = d.flow == FUEL_FLOW_CHARGING || d.flow == FUEL_FLOW_FULL;
  char b[48];
  snprintf(b, sizeof(b), "%s%d %%", plugged ? LV_SYMBOL_CHARGE " " : "", pct);
  setTextIfChanged(s_pct, b);
  // A bullet, not a middle dot: the device fonts have U+2022, not U+00B7.
  snprintf(b, sizeof(b), "%s \xE2\x80\xA2 %s", T(fuelFlowWord(d.flow)), fuelGaugeChipName(d.chip));
  setTextIfChanged(s_state, b);
  lv_obj_set_width(s_fill, BP_BAR_W * pct / BP_PCT_FULL);
  lv_obj_set_style_bg_color(s_fill, lv_color_hex(headerBatteryColour(pct)), 0);
}

static void fillPopup() {
  FuelGaugeDetail d;
  if (!fuelGaugeDetail(&d)) return;
  fillTop(d);
  FuelLine lines[BP_ROWS_MAX];
  const int n = popupLines(d, lines);
  for (int i = 0; i < n && i < s_rows; i++) {
    setTextIfChanged(s_keys[i], T(lines[i].key));
    setTextIfChanged(s_values[i], lines[i].value);
  }
}

void showBatteryPopup() {
  FuelGaugeDetail d;
  if (s_popup || !fuelGaugeDetail(&d)) return;
  const LvMemStats before = lvMemStats();
  FuelLine lines[BP_ROWS_MAX];
  const int rows = popupLines(d, lines);
  lv_obj_t *box = uiPopupBox(&s_popup, BP_BOX_W, BP_ROWS_Y + rows * BP_ROW_H + BP_BOTTOM_PAD);
  lv_obj_align(box, LV_ALIGN_TOP_RIGHT, -BP_EDGE_X, BP_TOP);
  buildTop(box);
  buildRows(box, rows);
  uiPopupCloseX(box, [](lv_event_t *) {
    logSD("BTN: BatteryPopup -> Close");
    closeBatteryPopup();
  }, nullptr);
  fillPopup();
  s_last_ms = millis();
  s_scan_count = scan_count;
  const LvMemStats after = lvMemStats();
  logSDf("UI: battery popup open (%s), LVGL +%d bytes, +%d blocks", fuelGaugeChipName(d.chip),
         (int)(after.int_used - before.int_used), (int)(after.blocks - before.blocks));
}

void closeBatteryPopup() {
  if (!s_popup) return;
  releaseScreen(&s_popup);
  s_pct = s_state = s_fill = nullptr;
  memset(s_keys, 0, sizeof(s_keys));
  memset(s_values, 0, sizeof(s_values));
  s_rows = 0;
}

bool isBatteryPopupOpen() {
  return s_popup != nullptr;
}

void batteryPopupTick() {
  if (!s_popup) return;
  if (!fuelGaugePresent()) {
    logSD("UI: battery popup closed, the fuel gauge is gone");
    closeBatteryPopup();
    return;
  }
  // A tag read while it is open: the spool's card or question comes next,
  // and an unknown spool is not asked about while the main screen is covered.
  if (scan_count != s_scan_count) {
    logSD("UI: battery popup closed, a tag was read");
    closeBatteryPopup();
    return;
  }
  if (millis() - s_last_ms < BP_REFRESH_MS) return;
  s_last_ms = millis();
  fillPopup();
}
