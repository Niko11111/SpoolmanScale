#include "climate_screen.h"

#include <Arduino.h>
#include <lvgl.h>
#include <math.h>
#include <stdio.h>

#include "app/app_state.h"
#include "app/deferred_actions.h"
#include "hardware/climate_sensor.h"
#include "hardware/sd_logger.h"
#include "services/climate_store.h"
#include "services/climate_units.h"
#include "ui/drying_reminder_screen.h"
#include "ui/header_climate.h"
#include "ui/theme.h"
#include "ui/ui_common.h"
#include "lang.h"

// ============================================================
//  CLIMATE SCREEN
//  Everything below the sub-header is one object that draws itself: the
//  values, the ranges and both curves change once a minute, and a redraw is
//  one invalidate rather than a dozen labels and two charts in the pool.
// ============================================================

// The content area below the sub-header, in screen pixels.
#define CL_TOP            48
#define CL_H             (320 - CL_TOP)

// Values row: caption, then the number. Columns for humidity, temperature
// and the ranges.
#define CL_CAP_Y          54
#define CL_VAL_Y          68
#define CL_COL_RH         16
#define CL_COL_T         160
#define CL_COL_RANGE     318
#define CL_RANGE_Y        72
#define CL_RANGE_LINE_H   20
#define CL_DROP_W         12
#define CL_DROP_H         17
#define CL_DROP_GAP        6
#define CL_DIVIDER_Y     116
#define CL_MARGIN_X       16

// The two curves share the time axis. Plot area from CL_PLOT_X0 to
// CL_PLOT_X1; value labels right-aligned left of it.
#define CL_PLOT_X0        56
#define CL_PLOT_X1       470
#define CL_LABEL_RIGHT    51
#define CL_CHART_H        58
#define CL_RH_TOP        142
#define CL_T_TOP         232
#define CL_CHART_CAP_DY   20     // chart caption above its plot
#define CL_CHART_CAP_DX    4
#define CL_AXIS_Y        298
#define CL_LINE_W          2
#define CL_DOT_D           4     // a reading with no neighbour on either side

#define CL_RH_MIN_SPAN    10.0f  // percent: a flat room still gets an axis
#define CL_T_MIN_SPAN      2.0f  // degrees Celsius, converted for Fahrenheit

static lv_obj_t *s_scr = nullptr;
static lv_obj_t *s_body = nullptr;
static ClimateScreenFrom s_from = CLIMATE_FROM_NONE;

// How a text is set: font, colour and which edge x names.
struct Ink {
  const lv_font_t *font;
  uint32_t col;
  lv_text_align_t align;
};

// Wide enough for any line this screen draws; x is its left edge, centre or
// right edge as the ink says.
#define CL_TEXT_BOX_W 200

static void text(lv_draw_ctx_t *ctx, const Ink &ink, lv_coord_t x, lv_coord_t y, const char *s) {
  lv_draw_label_dsc_t d;
  lv_draw_label_dsc_init(&d);
  d.font = ink.font;
  d.color = lv_color_hex(ink.col);
  d.align = ink.align;
  lv_coord_t x1 = x;
  if (ink.align == LV_TEXT_ALIGN_RIGHT) x1 = x - CL_TEXT_BOX_W;
  else if (ink.align == LV_TEXT_ALIGN_CENTER) x1 = x - CL_TEXT_BOX_W / 2;
  const lv_area_t a = { x1, y, (lv_coord_t)(x1 + CL_TEXT_BOX_W - 1),
                        (lv_coord_t)(y + lv_font_get_line_height(ink.font) - 1) };
  lv_draw_label(ctx, &d, &a, s, nullptr);
}

static void line(lv_draw_ctx_t *ctx, uint32_t col, lv_coord_t w, lv_point_t a, lv_point_t b) {
  lv_draw_line_dsc_t d;
  lv_draw_line_dsc_init(&d);
  d.color = lv_color_hex(col);
  d.width = w;
  d.round_start = 1;
  d.round_end = 1;
  lv_draw_line(ctx, &d, &a, &b);
}


// What the curves show: the span in minutes and each measure's extremes.
struct ClimateView {
  uint16_t span_min;
  bool any;
  float rh_min, rh_max, t_min, t_max;
};

static ClimateView viewOf(const ClimateHistory &h, uint32_t now) {
  ClimateView v = { CLIMATE_AXIS_STEPS_MIN[0], false, 0, 0, 0, 0 };
  float oldest = 0;
  const uint16_t n = climatePointCount(&h);
  for (uint16_t i = 0; i < n; i++) {
    const ClimatePoint p = climatePointAt(&h, i, now);
    if (!p.ok || p.age_min > CLIMATE_AXIS_STEPS_MIN[CLIMATE_AXIS_STEP_COUNT - 1]) continue;
    if (!v.any) {
      v = { 0, true, p.rh_pct, p.rh_pct, p.temp_c, p.temp_c };
    }
    oldest = fmaxf(oldest, p.age_min);
    v.rh_min = fminf(v.rh_min, p.rh_pct);
    v.rh_max = fmaxf(v.rh_max, p.rh_pct);
    v.t_min = fminf(v.t_min, p.temp_c);
    v.t_max = fmaxf(v.t_max, p.temp_c);
  }
  v.span_min = climateAxisSpanMin(oldest);
  return v;
}

static void spanText(char *buf, size_t len, uint16_t span_min) {
  snprintf(buf, len, "%u h", (unsigned)(span_min / CLIMATE_MIN_PER_HOUR));
}

static void drawValues(lv_draw_ctx_t *ctx, const ClimateView &v) {
  float t = 0, rh = 0;
  const bool have = climateStoreSmoothed(&t, &rh);
  char b[40];
  text(ctx, Ink{UI_FONT_CAPTION, UI_COL_CAPTION, LV_TEXT_ALIGN_LEFT}, CL_COL_RH, CL_CAP_Y, T(STR_W_R_HUMIDITY));
  text(ctx, Ink{UI_FONT_CAPTION, UI_COL_CAPTION, LV_TEXT_ALIGN_LEFT}, CL_COL_T, CL_CAP_Y, T(STR_LBL_TEMP));
  const lv_coord_t drop_top = CL_VAL_Y + (lv_font_get_line_height(UI_FONT_BIG_NUMBER) - CL_DROP_H) / 2;
  const lv_area_t drop = { CL_COL_RH, drop_top, CL_COL_RH + CL_DROP_W - 1, (lv_coord_t)(drop_top + CL_DROP_H - 1) };
  climateDrawDroplet(ctx, &drop, UI_COL_INK);
  if (have) snprintf(b, sizeof(b), "%d %%", (int)lroundf(rh));
  else      snprintf(b, sizeof(b), "-");
  text(ctx, Ink{UI_FONT_BIG_NUMBER, UI_COL_INK, LV_TEXT_ALIGN_LEFT}, CL_COL_RH + CL_DROP_W + CL_DROP_GAP, CL_VAL_Y, b);
  if (have) snprintf(b, sizeof(b), "%.1f %s", climateShowTemp(t), climateUnit());
  text(ctx, Ink{UI_FONT_BIG_NUMBER, UI_COL_INK, LV_TEXT_ALIGN_LEFT}, CL_COL_T, CL_VAL_Y, b);
  if (!v.any) return;

  char span[12];
  spanText(span, sizeof(span), v.span_min);
  snprintf(b, sizeof(b), T(STR_CLIMATE_SPAN_FMT), span);
  text(ctx, Ink{UI_FONT_CAPTION, UI_COL_CAPTION, LV_TEXT_ALIGN_LEFT}, CL_COL_RANGE, CL_CAP_Y, b);
  snprintf(b, sizeof(b), T(STR_CLIMATE_RH_RANGE_FMT), (int)lroundf(v.rh_min), (int)lroundf(v.rh_max));
  text(ctx, Ink{UI_FONT_SMALL, UI_COL_INK_2, LV_TEXT_ALIGN_LEFT}, CL_COL_RANGE, CL_RANGE_Y, b);
  snprintf(b, sizeof(b), T(STR_CLIMATE_T_RANGE_FMT), climateShowTemp(v.t_min), climateShowTemp(v.t_max), climateUnit());
  text(ctx, Ink{UI_FONT_SMALL, UI_COL_INK_2, LV_TEXT_ALIGN_LEFT}, CL_COL_RANGE, CL_RANGE_Y + CL_RANGE_LINE_H, b);
}

static lv_coord_t xAt(float age_min, uint16_t span_min) {
  return (lv_coord_t)lroundf(CL_PLOT_X1 - age_min * (CL_PLOT_X1 - CL_PLOT_X0) / span_min);
}

// One measure: three value lines with their labels, then the curve, broken
// where a slot had no reading.
struct ChartSpec {
  lv_coord_t top;
  bool humidity;
  ClimateRange range;
  int decimals;
  const char *unit;
};

static lv_coord_t yAt(const ChartSpec &c, float v) {
  return (lv_coord_t)lroundf(c.top + (c.range.hi - v) * CL_CHART_H / (c.range.hi - c.range.lo));
}

static void drawGrid(lv_draw_ctx_t *ctx, const ChartSpec &c) {
  const float marks[3] = { c.range.hi, (c.range.hi + c.range.lo) / 2, c.range.lo };
  const lv_coord_t half_line = lv_font_get_line_height(UI_FONT_CAPTION) / 2;
  char b[16];
  for (float m : marks) {
    const lv_coord_t y = yAt(c, m);
    line(ctx, UI_COL_LINE_SOFT, 1, {CL_PLOT_X0, y}, {CL_PLOT_X1, y});
    snprintf(b, sizeof(b), "%.*f %s", c.decimals, m, c.unit);
    text(ctx, Ink{UI_FONT_CAPTION, UI_COL_CAPTION, LV_TEXT_ALIGN_RIGHT}, CL_LABEL_RIGHT, y - half_line, b);
  }
}

// LVGL draws nothing for a line of zero length, so a reading without a
// neighbour (the first minute after boot, one between two gaps) is a dot.
static void dot(lv_draw_ctx_t *ctx, lv_coord_t x, lv_coord_t y) {
  lv_draw_rect_dsc_t d;
  lv_draw_rect_dsc_init(&d);
  d.bg_color = lv_color_hex(UI_COL_ACCENT);
  d.radius = LV_RADIUS_CIRCLE;
  const lv_area_t a = { (lv_coord_t)(x - CL_DOT_D / 2), (lv_coord_t)(y - CL_DOT_D / 2),
                        (lv_coord_t)(x + CL_DOT_D / 2 - 1), (lv_coord_t)(y + CL_DOT_D / 2 - 1) };
  lv_draw_rect(ctx, &d, &a);
}

static bool drawable(const ClimatePoint &p, uint16_t span_min) {
  return p.ok && p.age_min <= span_min;
}

static void drawCurve(lv_draw_ctx_t *ctx, const ChartSpec &c, uint16_t span_min, uint32_t now) {
  const ClimateHistory &h = climateStoreHistory();
  const uint16_t n = climatePointCount(&h);
  bool pen = false;
  lv_coord_t px = 0, py = 0;
  for (uint16_t i = 0; i < n; i++) {
    const ClimatePoint p = climatePointAt(&h, i, now);
    if (!drawable(p, span_min)) { pen = false; continue; }
    const lv_coord_t x = xAt(p.age_min, span_min);
    const lv_coord_t y = yAt(c, c.humidity ? p.rh_pct : climateShowTemp(p.temp_c));
    const bool next = i + 1 < n && drawable(climatePointAt(&h, i + 1, now), span_min);
    if (pen)        line(ctx, UI_COL_ACCENT, CL_LINE_W, {px, py}, {x, y});
    else if (!next) dot(ctx, x, y);
    px = x;
    py = y;
    pen = true;
  }
}

static void drawTimeAxis(lv_draw_ctx_t *ctx, uint16_t span_min) {
  const uint8_t divisions = climateAxisDivisions(span_min);
  char b[16];
  for (uint8_t k = 0; k < divisions; k++) {
    const uint16_t ago = climateAxisMarkAgo(span_min, k);
    const lv_coord_t x = xAt(ago, span_min);
    if (k) line(ctx, UI_COL_LINE_SOFT, 1, {x, CL_RH_TOP}, {x, CL_T_TOP + CL_CHART_H});
    climateAgoLabel(b, sizeof(b), ago);
    text(ctx, Ink{UI_FONT_CAPTION, UI_COL_CAPTION, (lv_text_align_t)(k ? LV_TEXT_ALIGN_CENTER : LV_TEXT_ALIGN_LEFT)}, x, CL_AXIS_Y, b);
  }
  text(ctx, Ink{UI_FONT_CAPTION, UI_COL_CAPTION, LV_TEXT_ALIGN_RIGHT}, CL_PLOT_X1, CL_AXIS_Y, T(STR_W_CLIMATE_NOW));
}

static void drawCharts(lv_draw_ctx_t *ctx, const ClimateView &v) {
  line(ctx, UI_COL_DIVIDER, 1, {CL_MARGIN_X, CL_DIVIDER_Y}, {480 - CL_MARGIN_X, CL_DIVIDER_Y});
  text(ctx, Ink{UI_FONT_CAPTION, UI_COL_CAPTION, LV_TEXT_ALIGN_LEFT}, CL_PLOT_X0 + CL_CHART_CAP_DX, CL_RH_TOP - CL_CHART_CAP_DY, T(STR_W_R_HUMIDITY));
  text(ctx, Ink{UI_FONT_CAPTION, UI_COL_CAPTION, LV_TEXT_ALIGN_LEFT}, CL_PLOT_X0 + CL_CHART_CAP_DX, CL_T_TOP - CL_CHART_CAP_DY, T(STR_LBL_TEMP));
  drawTimeAxis(ctx, v.span_min);
  if (!v.any) return;
  const ChartSpec rh = { CL_RH_TOP, true,
                         climateClampRange(climateChartRange(v.rh_min, v.rh_max, CL_RH_MIN_SPAN),
                                           CLIMATE_RH_AXIS_MIN, CLIMATE_RH_AXIS_MAX),
                         0, "%" };
  const ChartSpec t = { CL_T_TOP, false,
                        climateChartRange(climateShowTemp(v.t_min), climateShowTemp(v.t_max),
                                          climateShowSpan(CL_T_MIN_SPAN)),
                        1, climateUnit() };
  drawGrid(ctx, rh);
  drawGrid(ctx, t);
  const uint32_t now = millis();
  drawCurve(ctx, rh, v.span_min, now);
  drawCurve(ctx, t, v.span_min, now);
}

// The body covers the screen from CL_TOP down, but draws in screen
// coordinates: every position above is the one the mockup gave.
static void bodyDrawCb(lv_event_t *e) {
  lv_draw_ctx_t *ctx = lv_event_get_draw_ctx(e);
  const ClimateView v = viewOf(climateStoreHistory(), millis());
  drawValues(ctx, v);
  drawCharts(ctx, v);
}

void showClimateScreen(ClimateScreenFrom from) {
  logSDf("SHOW: ClimateScreen (from %s)", from == CLIMATE_FROM_DRYING ? "drying" : "main");
  closeClimateScreen();
  s_from = from;
  s_scr = buildOverlayScreen();
  buildSubHeader(s_scr, T(STR_W_C_CLIMATE), [](lv_event_t *e) {
    logSD("BTN: Back <- ClimateScreen");
    climate_back_pending = true;
  });
  // What is measured, how often, what is kept for how long, and what for.
  addHeaderHelp(s_scr, STR_W_C_CLIMATE, STR_CLIMATE_HELP);
  s_body = lv_obj_create(s_scr);
  lv_obj_remove_style_all(s_body);
  lv_obj_set_pos(s_body, 0, CL_TOP);
  lv_obj_set_size(s_body, 480, CL_H);
  lv_obj_clear_flag(s_body, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_clear_flag(s_body, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_add_event_cb(s_body, bodyDrawCb, LV_EVENT_DRAW_MAIN, nullptr);
  lv_obj_clear_flag(s_scr, LV_OBJ_FLAG_HIDDEN);
}

void closeClimateScreen() {
  if (!s_scr) return;
  lv_obj_del(s_scr);
  s_scr = nullptr;
  s_body = nullptr;
}

void climateScreenBack() {
  const ClimateScreenFrom from = s_from;
  closeClimateScreen();
  s_from = CLIMATE_FROM_NONE;
  // The drying reminder was deleted when this opened; it is built again in
  // this same pass, so the home screen never shows for a frame in between.
  if (from == CLIMATE_FROM_DRYING) show_drying_reminder_pending = true;
}

void climateScreenRefresh() {
  if (s_body) lv_obj_invalidate(s_body);
}

// Droplet, humidity and temperature in one object that draws itself: the
// numbers come from the store at every draw, so no text is kept that could
// outlive its screen. Right aligned in its box, so a wider number grows left.
#define CL_VAL_DROP_W      9
#define CL_VAL_DROP_H     13
#define CL_VAL_DROP_GAP    6
#define CL_VAL_W         124     // "100 %   100.4 °F" and the droplet: 120 px
#define CL_VAL_H          20

static void valuesText(char *buf, size_t len) {
  float t = 0, rh = 0;
  if (!climateStoreSmoothed(&t, &rh)) { snprintf(buf, len, "-"); return; }
  snprintf(buf, len, "%d %%   %.1f %s", (int)lroundf(rh), climateShowTemp(t), climateUnit());
}

static void valuesDrawCb(lv_event_t *e) {
  lv_draw_ctx_t *ctx = lv_event_get_draw_ctx(e);
  lv_area_t box;
  lv_obj_get_coords(lv_event_get_target(e), &box);
  char b[32];
  valuesText(b, sizeof(b));
  lv_point_t size;
  lv_txt_get_size(&size, b, UI_FONT_SMALL, 0, 0, LV_COORD_MAX, LV_TEXT_FLAG_NONE);
  const lv_coord_t text_x = box.x2 + 1 - size.x;
  const lv_coord_t mid = (box.y1 + box.y2) / 2;
  const lv_coord_t drop_x = text_x - CL_VAL_DROP_GAP - CL_VAL_DROP_W;
  const lv_area_t drop = { drop_x, (lv_coord_t)(mid - CL_VAL_DROP_H / 2),
                           (lv_coord_t)(drop_x + CL_VAL_DROP_W - 1), (lv_coord_t)(mid - CL_VAL_DROP_H / 2 + CL_VAL_DROP_H - 1) };
  climateDrawDroplet(ctx, &drop, UI_COL_CAPTION);
  text(ctx, Ink{UI_FONT_SMALL, UI_COL_INK_2, LV_TEXT_ALIGN_RIGHT}, box.x2 + 1,
       (lv_coord_t)(mid - lv_font_get_line_height(UI_FONT_SMALL) / 2), b);
}

lv_obj_t *climateValuesObj(lv_obj_t *parent, lv_coord_t right) {
  if (!climateSensorPresent()) return nullptr;
  lv_obj_t *o = lv_obj_create(parent);
  lv_obj_remove_style_all(o);
  lv_obj_set_size(o, CL_VAL_W, CL_VAL_H);
  lv_obj_clear_flag(o, LV_OBJ_FLAG_SCROLLABLE);
  lv_obj_clear_flag(o, LV_OBJ_FLAG_CLICKABLE);
  lv_obj_add_event_cb(o, valuesDrawCb, LV_EVENT_DRAW_MAIN, nullptr);
  lv_obj_align(o, LV_ALIGN_RIGHT_MID, -right, 0);
  return o;
}

// The way in from the drying reminder: one row with today's numbers.
#define CL_ROW_X          12
#define CL_ROW_W         456
#define CL_ROW_H          CLIMATE_ENTRY_ROW_H
#define CL_ROW_RADIUS     10
#define CL_ROW_PAD_X      14
#define CL_ROW_ARROW_GAP  36     // values end here, left of the arrow

// The button both forms share: the frame, the way in, the values and the
// arrow.
static lv_obj_t *entryButton(lv_obj_t *parent, lv_coord_t x, lv_coord_t y, lv_coord_t w) {
  lv_obj_t *row = lv_btn_create(parent);
  lv_obj_set_size(row, w, CL_ROW_H);
  lv_obj_set_pos(row, x, y);
  lv_obj_set_style_bg_color(row, lv_color_hex(UI_COL_ROW), 0);
  lv_obj_set_style_bg_color(row, lv_color_hex(UI_COL_ROW_PRESS_FILL), LV_STATE_PRESSED);
  lv_obj_set_style_radius(row, CL_ROW_RADIUS, 0);
  lv_obj_set_style_shadow_width(row, 0, 0);
  lv_obj_set_style_border_width(row, 1, 0);
  lv_obj_set_style_border_color(row, lv_color_hex(UI_COL_LINE), 0);
  lv_obj_set_style_pad_all(row, 0, 0);
  lv_obj_add_event_cb(row, [](lv_event_t *e) {
    logSD("BTN: Drying -> ClimateScreen");
    show_climate_pending = CLIMATE_FROM_DRYING;
  }, LV_EVENT_CLICKED, nullptr);

  climateValuesObj(row, CL_ROW_ARROW_GAP);
  lv_obj_t *arrow = lv_label_create(row);
  lv_label_set_text(arrow, LV_SYMBOL_RIGHT);
  lv_obj_set_style_text_font(arrow, UI_FONT_SMALL, 0);
  lv_obj_set_style_text_color(arrow, lv_color_hex(uiChevronColor(UI_COL_INK_2)), 0);
  lv_obj_align(arrow, LV_ALIGN_RIGHT_MID, -CL_ROW_PAD_X, 0);
  return row;
}

void climateEntryRow(lv_obj_t *parent, lv_coord_t y) {
  // With a sensor, reading or not: the drying reminder made room for it.
  if (!climateSensorPresent()) return;
  lv_obj_t *row = entryButton(parent, CL_ROW_X, y, CL_ROW_W);
  lv_obj_t *name = lv_label_create(row);
  lv_label_set_text(name, T(STR_W_C_CLIMATE));
  lv_obj_set_style_text_font(name, UI_FONT_BODY, 0);
  lv_obj_set_style_text_color(name, lv_color_hex(UI_COL_INK), 0);
  lv_obj_align(name, LV_ALIGN_LEFT_MID, CL_ROW_PAD_X, 0);
}

void climateEntryBox(lv_obj_t *parent, lv_coord_t x, lv_coord_t y, lv_coord_t w) {
  if (!climateSensorPresent()) return;
  entryButton(parent, x, y, w);
}

// Right of the title, before the arrow: room for the arrow glyph and a gap.
#define CL_TILE_VALUES_RIGHT 40

void climateTileValues(lv_obj_t *btn) {
  if (!btn) return;
  lv_obj_t *vals = climateValuesObj(btn, CL_TILE_VALUES_RIGHT);
  // The arrow stays the row's last child: callers reach for it there.
  if (vals) lv_obj_move_to_index(vals, (int32_t)lv_obj_get_child_cnt(btn) - 2);
}
